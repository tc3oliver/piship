// The Windows system programs PiShip starts, by absolute path: a bare file
// name would be looked up in the current directory before `PATH`.

/** What `SystemRoot` must match: an absolute drive path. */
export const WINDOWS_ROOT_PATTERN = /^[A-Za-z]:[\\/]/;

/** Each program's path below the Windows directory. */
export const WINDOWS_SYSTEM_PROGRAMS = {
  cmd: "System32\\cmd.exe",
  icacls: "System32\\icacls.exe",
  powershell: "System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  rundll32: "System32\\rundll32.exe",
  taskkill: "System32\\taskkill.exe",
} as const;

/**
 * The Windows directory from `SystemRoot` (or `WINDIR`), without a trailing
 * separator; undefined when it is not an absolute drive path.
 */
export function windowsSystemRoot(
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const value = env.SystemRoot || env.WINDIR;
  if (!value || !WINDOWS_ROOT_PATTERN.test(value) || value.includes(".."))
    return undefined;
  let end = value.length;
  while (value[end - 1] === "\\" || value[end - 1] === "/") end--;
  return value.slice(0, end);
}

/**
 * The absolute path of a system program, or undefined without a usable
 * Windows directory. A caller then starts nothing; it never falls back to the
 * bare name.
 */
export function windowsSystemProgram(
  name: keyof typeof WINDOWS_SYSTEM_PROGRAMS,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const root = windowsSystemRoot(env);
  return root && `${root}\\${WINDOWS_SYSTEM_PROGRAMS[name]}`;
}
