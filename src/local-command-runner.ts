import { spawn } from "node:child_process";
import { access, realpath } from "node:fs/promises";
import { constants } from "node:os";
import { getShellConfig, type BashOperations } from "@earendil-works/pi-coding-agent";
import { checkCommandTimeout, waitForCommandProcess } from "./command-process.js";
import { CommandNotStarted } from "./types.js";

/** Pi supplies the shell environment and formats output. Own the last cancellation check before spawn. */
export async function runLocalCommand(
  command: string, cwd: string, { onData, signal, timeout, env }: Parameters<BashOperations["exec"]>[2],
  approvedCwd?: string
): Promise<{ exitCode: number }> {
  checkCommandTimeout(timeout);
  if (signal?.aborted) throw new CommandNotStarted("aborted");
  const { shell, args, commandTransport } = getShellConfig();
  if (approvedCwd !== undefined) {
    const currentCwd = await realpath(cwd).catch(() => undefined);
    if (currentCwd !== approvedCwd) throw new CommandNotStarted("Working directory changed after host authorization");
    // Launch in the authorized directory even if the original alias changes.
    cwd = approvedCwd;
  } else {
    try { await access(cwd); }
    catch { throw new CommandNotStarted(`Working directory does not exist: ${cwd}\nCannot execute bash commands.`); }
  }
  const fromStdin = commandTransport === "stdin";
  const windows = process.platform === "win32";
  if (signal?.aborted) throw new CommandNotStarted("aborted");
  const child = spawn(shell, fromStdin ? args : [...args, command], {
    cwd, env, detached: !windows, windowsHide: true,
    stdio: [fromStdin ? "pipe" : "ignore", "pipe", "pipe"]
  });
  const exitCode = await waitForCommandProcess(child, {
    signal, timeout, onStdout: onData, onStderr: onData,
    input: fromStdin ? command : undefined, drainAfterExit: true
  });
  return { exitCode: exitCode ?? (child.signalCode ? 128 + (constants.signals[child.signalCode] ?? 0) : 1) };
}
