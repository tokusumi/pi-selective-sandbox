import { spawn } from "node:child_process";
import type { BashOperations } from "@earendil-works/pi-coding-agent";
import { STRACE_ARGS, STRACE_BINARY } from "./strace-observer.js";
import { CommandNotStarted, type CommandResult } from "./types.js";
import { checkCommandTimeout, waitForCommandProcess } from "./command-process.js";

/** Runs bwrap under strace, keeping tracer stderr separate from workload output. */
export async function runTracedSandbox(
  wrapped: string,
  cwd: string,
  options: Parameters<BashOperations["exec"]>[2],
  onTrace: (chunk: Buffer) => void,
  binary = STRACE_BINARY
): Promise<CommandResult> {
  if (options.signal?.aborted) throw new CommandNotStarted("aborted");
  checkCommandTimeout(options.timeout);
  // strace writes its trace to its own stderr. The tracee redirects stderr to
  // stdout before execing bwrap, so sandboxed processes cannot write trace
  // lines. bwrap's PID namespace also hides the outer tracer's /proc/fd.
  const child = spawn(binary, [...STRACE_ARGS, "/bin/bash", "-c", `exec ${wrapped} 2>&1`], {
    cwd, env: options.env, detached: true,
    stdio: ["ignore", "pipe", "pipe"]
  });
  if (!child.stderr) throw new Error("strace telemetry pipe unavailable");
  const exitCode = await waitForCommandProcess(child, {
    signal: options.signal, timeout: options.timeout, onStdout: options.onData, onStderr: onTrace
  });
  return { exitCode: exitCode ?? 1, stdout: "", stderr: "" };
}
