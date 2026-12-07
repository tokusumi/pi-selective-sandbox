import { spawn, type ChildProcess } from "node:child_process";
import { join } from "node:path";
import { CommandInterrupted, CommandNotStarted } from "./types.js";

export function checkCommandTimeout(timeout: number | undefined): void {
  if (timeout !== undefined && (!Number.isFinite(timeout) || timeout <= 0 || timeout * 1000 > 2_147_483_647)) {
    throw new CommandNotStarted("Invalid timeout: must be a positive number of seconds within the timer range");
  }
}

type CommandProcessOptions = {
  signal?: AbortSignal;
  timeout?: number;
  onStdout: (chunk: Buffer) => void;
  onStderr: (chunk: Buffer) => void;
  input?: string;
  drainAfterExit?: boolean;
};

export async function waitForCommandProcess(child: ChildProcess, options: CommandProcessOptions): Promise<number | null> {
  const { signal, timeout } = options;
  let timedOut = false;
  const kill = () => {
    if (!child.pid) return;
    if (process.platform === "win32") {
      const taskkill = join(process.env.SystemRoot || "C:\\Windows", "System32", "taskkill.exe");
      try {
        spawn(taskkill, ["/F", "/T", "/PID", String(child.pid)], { stdio: "ignore", windowsHide: true })
          .once("error", () => child.kill("SIGKILL"));
      } catch { child.kill("SIGKILL"); }
      return;
    }
    try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
  };
  let idle: ReturnType<typeof setTimeout> | undefined;
  const timer = timeout === undefined ? undefined : setTimeout(() => { timedOut = true; kill(); }, timeout * 1000);
  signal?.addEventListener("abort", kill, { once: true });
  try {
    const exitCode = await new Promise<number | null>((resolve, reject) => {
      let exit: { code: number | null } | undefined;
      // Local shells can exit while their descendants still hold output pipes.
      // Traced processes must instead wait for close to collect all telemetry.
      const armIdle = () => {
        if (!exit) return;
        const { code } = exit;
        clearTimeout(idle);
        idle = setTimeout(() => resolve(code), 100);
      };
      if (options.drainAfterExit) child.once("exit", code => { exit = { code }; armIdle(); });
      child.once("close", resolve);
      child.once("error", error => reject(child.pid ? error : new CommandNotStarted(error.message)));
      child.stdout?.on("data", chunk => { options.onStdout(chunk); armIdle(); });
      child.stderr?.on("data", chunk => { options.onStderr(chunk); armIdle(); });
      if (options.input !== undefined) {
        child.stdin?.on("error", () => {});
        child.stdin?.end(options.input);
      }
      if (signal?.aborted) kill();
    });
    if (signal?.aborted) throw new CommandInterrupted("aborted", exitCode);
    if (timedOut) throw new CommandInterrupted(`timeout:${timeout}`, exitCode);
    return exitCode;
  } finally {
    clearTimeout(timer);
    clearTimeout(idle);
    signal?.removeEventListener("abort", kill);
    child.stdout?.destroy();
    child.stderr?.destroy();
  }
}
