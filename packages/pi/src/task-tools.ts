// `task_start`, `task_output`, and `task_stop`: a command that keeps running
// after its tool call (a dev server, a watcher, a long test run). The start
// is decided exactly as the bash tool decides a command, and the task runs
// through the session's sandbox, which tracks and stops its process tree.
import {
  DEFAULT_MAX_BYTES,
  formatSize,
  getShellConfig,
  type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { printable, redact } from "@piship/contracts";
import {
  leadingPartial,
  type TaskEvent,
  TaskLimitError,
  TASK_LIMITS,
  TaskRegistry,
  type TaskReport,
} from "./background-tasks.js";
import type { GovernanceSession } from "./governance-session.js";
import {
  blocked,
  gateCommand,
  piBashSpawn,
  planRefusal,
  uncontainedEnvironment,
  uncontainedShellCommand,
} from "./governed-tools.js";
import { TaskRecorder } from "./task-records.js";

/** How long `task_start` waits for the first output before it returns. */
const FIRST_OUTPUT_MS = 1000;

/**
 * The session's task registry. Its tasks start through `gov.sandbox.exec`:
 * contained when the sandbox is enforced, and otherwise as a tracked local
 * process that the session and process exit stop.
 */
export function sessionTasks(gov: GovernanceSession): TaskRegistry {
  if (gov.backgroundTasks) return gov.backgroundTasks;
  const record = (
    event: "task.start" | "task.stop" | "task.exit",
    task: TaskEvent,
    decision?: "allowed" | "denied",
  ) =>
    gov.emit(event, {
      resource: "task_start",
      ...(decision ? { decision } : {}),
      detail: {
        task: task.id,
        status: task.status,
        commandBytes: Buffer.byteLength(task.command),
        durationMs: task.durationMs,
        ...(task.exitCode !== null ? { exitCode: task.exitCode } : {}),
        ...(task.reason ? { reason: task.reason } : {}),
      },
      content: { command: task.command },
    });
  const stateDir = gov.options?.stateDir;
  const recorder =
    process.platform === "win32" || !stateDir
      ? undefined
      : new TaskRecorder(stateDir);
  const tasks = new TaskRegistry({
    start: (task) => {
      recorder?.add(task.id);
      record("task.start", task, "allowed");
    },
    exit: (task) => {
      record("task.exit", task);
      // The person sees a task end on its own, not only the model.
      const code =
        task.exitCode !== null ? ` (exit code ${task.exitCode})` : "";
      gov.notice(
        `Background task ${task.id} ${task.status}${code}: ${printable(redact(task.command.split("\n")[0] ?? "")).slice(0, 60)}`,
        task.status === "exited" && task.exitCode === 0 ? "info" : "warning",
      );
    },
    stop: (task) => record("task.stop", task),
    // Only a settled runner proves the process is gone; a stop that is
    // still pending keeps the record for doctor.
    ended: (task) => recorder?.remove(task.id),
    spawned: (id, pid) => recorder?.spawned(id, pid),
    refused: (task) => record("task.start", task, "denied"),
  });
  gov.backgroundTasks = tasks;
  return tasks;
}

export function report(task: TaskReport, prefix = ""): string {
  // The model gets Pi's tool output limit of the newest output, on a
  // character boundary.
  const all = Buffer.from(task.output);
  const kept =
    all.length > DEFAULT_MAX_BYTES
      ? all.subarray(all.length - DEFAULT_MAX_BYTES)
      : all;
  const shown = kept.subarray(kept === all ? 0 : leadingPartial(kept));
  const output = shown.toString("utf8");
  const dropped = task.dropped + all.length - shown.length;
  const status =
    task.status === "timed-out"
      ? `${task.status} (its timeout passed, so it was stopped; task_start takes a timeout in seconds, at most ${TASK_LIMITS.maxTimeoutSeconds})`
      : task.status;
  return [
    `${prefix}Task ${task.id}: ${status}${task.exitCode !== null ? ` (exit code ${task.exitCode})` : ""}`,
    ...(dropped
      ? [`[${formatSize(dropped)} of earlier output not shown]`]
      : []),
    output || "(no new output)",
  ].join("\n");
}

const reply = (text: string, task: TaskReport) => ({
  content: [{ type: "text" as const, text }],
  details: { id: task.id, status: task.status, exitCode: task.exitCode },
});

const idParameter = {
  type: "object",
  properties: {
    id: { type: "string", description: "The id task_start returned." },
  },
  required: ["id"],
  additionalProperties: false,
} as never;

/** The background task tools of a top-level session. */
export function taskTools(
  gov: GovernanceSession,
  cwd: string,
  platform: NodeJS.Platform = process.platform,
): ToolDefinition[] {
  const tasks = sessionTasks(gov);
  const unknown = (id: string) => {
    const gone = tasks.gone(id);
    return blocked(
      gone === "read"
        ? `Task ${id} already ended, and its last output was already shown.`
        : gone === "dropped"
          ? `Task ${id} ended, and its output is no longer kept.`
          : `No background task ${id} in this session.`,
    );
  };
  return [
    {
      name: "task_start",
      label: "Start background task",
      description:
        "Run a shell command in the background (a dev server, a watcher, a long build) and return at once with its id and first output. It is decided like a bash command. Read its output with task_output and stop it with task_stop; it stops when its timeout passes or the session ends.",
      promptSnippet: "task_start: run a long-running command in the background",
      parameters: {
        type: "object",
        properties: {
          command: { type: "string", description: "The shell command." },
          timeout: {
            type: "number",
            minimum: 1,
            description:
              "Seconds before the task is stopped (default 1800, at most 7200).",
          },
        },
        required: ["command"],
        additionalProperties: false,
      } as never,
      async execute(id, params, _signal, _onUpdate, ctx) {
        const refusal = planRefusal(gov, "task_start");
        if (refusal) throw blocked(refusal);
        const input = params as { command: string; timeout?: number };
        // A remote workspace runs tasks in its sandbox (seeded first, checkpointed).
        if (gov.sandbox.report.isolation === "remote" && !gov.remote)
          throw blocked(
            `Background tasks run on this machine; the ${gov.sandbox.report.adapter} sandbox backend runs commands elsewhere. Use bash instead.`,
          );
        const enforced = gov.sandbox.report.level === "enforced";
        // Uncontained Windows commands use the same Pi Bash shell as
        // foreground commands, inside the existing kill-on-close Job Object.
        // Refused before the decision, so a full registry asks nothing.
        const full = tasks.refusal(input.command);
        if (full) throw blocked(`${full}.`);
        // Decided as the bash tool decides it: the command Pi would spawn.
        const spawn = await piBashSpawn(
          cwd,
          id,
          { command: input.command },
          ctx,
        );
        // The prompt tells a task from a one-off bash call: it keeps running.
        const { defaultTimeoutSeconds, maxTimeoutSeconds } = tasks.limits;
        const seconds =
          typeof input.timeout === "number" &&
          Number.isFinite(input.timeout) &&
          input.timeout > 0
            ? Math.min(input.timeout, maxTimeoutSeconds)
            : defaultTimeoutSeconds;
        const commandRefusal = await gateCommand(
          gov,
          spawn.command,
          "bash",
          `background task, stopped after ${seconds % 60 ? `${seconds} s` : `${seconds / 60} min`}`,
        );
        if (commandRefusal) throw blocked(commandRefusal);
        let started: string;
        try {
          started = tasks.start(
            (command, options) => {
              // A remote workspace is seeded before its first command, and a
              // task that changes it is checkpointed. The task counts as
              // touching the sandbox only once the seed and its setup are done.
              return (
                gov.remote?.ensureSeeded(options.signal) ?? Promise.resolve()
              ).then(() => {
                // The sandbox narrows an environment it contains; an
                // uncontained task is narrowed as the bash tool narrows it.
                const env = enforced
                  ? spawn.env
                  : uncontainedEnvironment(spawn.env, "bash");
                const shellRun =
                  !enforced && platform === "win32"
                    ? uncontainedShellCommand(
                        command,
                        env ?? {},
                        getShellConfig(),
                      )
                    : undefined;
                const running = gov.sandbox.exec(
                  shellRun?.command ?? command,
                  spawn.cwd,
                  {
                    onData: options.onData,
                    onSpawn: options.onSpawn,
                    signal: options.signal,
                    timeout: options.timeout,
                    ...(env ? { env } : {}),
                    ...(shellRun
                      ? { env: shellRun.env, shell: shellRun.shell }
                      : {}),
                  },
                );
                return gov.remote?.track(running) ?? running;
              });
            },
            spawn.command,
            seconds,
          );
        } catch (error) {
          if (error instanceof TaskLimitError) throw blocked(error.message);
          throw error;
        }
        let timer: NodeJS.Timeout | undefined;
        await Promise.race([
          tasks.settled(started),
          new Promise((done) => {
            timer = setTimeout(done, FIRST_OUTPUT_MS);
          }),
        ]);
        clearTimeout(timer);
        const first = tasks.read(started) as TaskReport;
        return reply(report(first, "Started. "), first);
      },
    },
    {
      name: "task_output",
      label: "Background task output",
      description:
        "Show a background task's status, exit code, and the output it printed since the last task_output.",
      promptSnippet: "task_output: read a background task's new output",
      parameters: idParameter,
      async execute(_id, params) {
        const refusal = planRefusal(gov, "task_output");
        if (refusal) throw blocked(refusal);
        const { id } = params as { id: string };
        const task = tasks.read(id);
        if (!task) throw unknown(id);
        return reply(report(task), task);
      },
    },
    {
      name: "task_stop",
      label: "Stop background task",
      description:
        "Stop a background task and every process it started, and show its last output.",
      promptSnippet: "task_stop: stop a background task",
      parameters: idParameter,
      async execute(_id, params) {
        const refusal = planRefusal(gov, "task_stop");
        if (refusal) throw blocked(refusal);
        const { id } = params as { id: string };
        const task = await tasks.stop(id);
        if (!task) throw unknown(id);
        return reply(report(task), task);
      },
    },
  ];
}
