// Preloaded into chrome-devtools-mcp: records the start of its update check
// into UPDATE_CHECK_LOG instead of running it.
import childProcess from "node:child_process";
import { appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const spawn = childProcess.spawn;
childProcess.spawn = (command, args, options) => {
  if (!args?.some((arg) => String(arg).includes("check-latest-version")))
    return spawn(command, args, options);
  appendFileSync(process.env.UPDATE_CHECK_LOG, `${args.join(" ")}\n`);
  return { unref() {} };
};
syncBuiltinESMExports();
