import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { RegisteredCommand, ToolDefinition } from "@earendil-works/pi-coding-agent";
import selectiveSandboxExtension, { emitExecutorOutput, emitSandboxStatus, minimalWriteRoots, redactToolResult } from "../pi-extension.js";
import { DEFAULT_WRITE_PROFILES } from "../config.js";
import { isLocalMacOS } from "../macos-test-tool.js";
import { AnthropicSandboxRuntime } from "../runtime-adapter.js";
import { SandboxManager } from "@anthropic-ai/sandbox-runtime";
import { ProjectGrantStore } from "../project-grants.js";
import { resolveProjectIdentity } from "../project-identity.js";
import type { Capability, SandboxRuntime } from "../types.js";

test("Pi entrypoint registers a replacement bash tool", async () => {
  const tools: { name: string }[] = [];
  const events: string[] = [];
  const commands: string[] = [];
  await selectiveSandboxExtension({
    on: (event: string) => { events.push(event); },
    registerCommand: (name: string) => { commands.push(name); },
    registerTool: (value: { name: string }) => { tools.push(value); }
  } as never);
  assert.deepEqual(tools.map(tool => tool.name), ["bash", "write", "edit", ...(isLocalMacOS() ? ["macos_sandbox_test"] : [])]);
  assert.deepEqual(events, ["session_start", "tool_call", "tool_result", "session_shutdown"]);
  assert.deepEqual(commands, ["selective-sandbox"]);
});

test("the host test tool is registered only on local macOS, never on Linux or CI", async t => {
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  const env = { CI: process.env.CI, GITHUB_ACTIONS: process.env.GITHUB_ACTIONS };
  t.after(() => {
    Object.defineProperty(process, "platform", platform);
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
  });
  for (const [os, ci, actions, registered] of [
    ["linux", "", "", false], ["darwin", "true", "", false],
    ["darwin", "", "true", false], ["darwin", "", "", true]
  ] as const) {
    Object.defineProperty(process, "platform", { ...platform, value: os });
    process.env.CI = ci;
    process.env.GITHUB_ACTIONS = actions;
    const names: string[] = [];
    await selectiveSandboxExtension({ on: () => undefined, registerCommand: () => undefined,
      registerTool: (tool: { name: string }) => { names.push(tool.name); } } as never);
    assert.equal(names.includes("macos_sandbox_test"), registered);
    assert.deepEqual(names.slice(0, 3), ["bash", "write", "edit"]);
  }
});

test("package manifest exposes the compiled Pi extension", async () => {
  const manifest = await import("../../package.json", { with: { type: "json" } });
  assert.deepEqual(manifest.default.pi.extensions, ["./src/pi-extension.ts"]);
  assert.equal(manifest.default.private, true);
  assert.deepEqual(manifest.default.peerDependencies, {
    "@earendil-works/pi-ai": ">=1.4.0",
    "@earendil-works/pi-coding-agent": ">=1.4.0",
    "@earendil-works/pi-tui": ">=1.4.0"
  });
});

test("whole-result redaction protects a token split across streamed chunks", () => {
  const chunk1 = "ghp_";
  const chunk2 = "A".repeat(36);
  const original = { content: [{ type: "text", text: chunk1 + chunk2 }],
    structuredContent: { output: chunk1 + chunk2, exit_code: 7, truncated: false }, isError: true };
  const result = redactToolResult(original);
  const text = result.content[0].text ?? "";
  assert.doesNotMatch(JSON.stringify(result), /ghp_A/);
  assert.match(text, /\[REDACTED:GitHub Token\]/);
  assert.equal(result.structuredContent.output, text);
  assert.equal(result.structuredContent.exit_code, 7);
  assert.equal(result.structuredContent.truncated, false);
  assert.equal(result.isError, true);
  assert.equal(original.structuredContent.output, chunk1 + chunk2);
});

test("executor-generated fail-closed messages are emitted to Pi", () => {
  const chunks: string[] = [];
  emitExecutorOutput(
    { stdout: "", stderr: "Sandbox unavailable; host execution was not attempted." },
    chunk => chunks.push(chunk.toString())
  );
  assert.deepEqual(chunks, ["Sandbox unavailable; host execution was not attempted."]);
});

test("sandbox status markers stream as separate transcript lines", () => {
  const chunks = ["fatal: Read-only file system"];
  emitSandboxStatus("<sandbox: approval-required filesystem.write>", chunk => chunks.push(chunk.toString()));
  assert.equal(chunks.join(""), "fatal: Read-only file system\n<sandbox: approval-required filesystem.write>\n");
});

test("parent approval removes redundant nested mount points", () => {
  const write = (resource: string) => ({ kind: "filesystem.write" as const, resource });
  assert.deepEqual(minimalWriteRoots([
    write("/repo/.git/worktrees/child"), write("/repo"), write("/repo/.git"), write("/other")
  ]), [write("/repo"), write("/other")]);
});

test("write fails closed without an interactive approval UI", async t => {
  t.mock.method(AnthropicSandboxRuntime, "initialize", async () =>
    ({ logMonitorEnabled: true } as unknown as AnthropicSandboxRuntime));
  const tools: unknown[] = [];
  await selectiveSandboxExtension({ on: () => undefined, registerCommand: () => undefined, registerTool: (tool: unknown) => { tools.push(tool); } } as never);
  const write = tools.find((tool: any) => tool.name === "write") as any;
  await assert.rejects(write.execute("no-ui", { path: "/var/pi-selective-denied/file.txt", content: "no" }, new AbortController().signal, () => {}));
});

test("an explicitly false macOS SDK monitor flag forces all tools off and blocks on", async t => {
  const base = await mkdtemp(join(tmpdir(), "pi-selective-monitor-off-"));
  const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  process.env.PI_CODING_AGENT_DIR = base;
  Object.defineProperty(process, "platform", { ...platform, value: "darwin" });
  t.after(async () => {
    Object.defineProperty(process, "platform", platform);
    if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
    await rm(base, { recursive: true, force: true });
  });
  await mkdir(join(base, "pi-selective-sandbox"));
  await writeFile(join(base, "pi-selective-sandbox", "config.json"), JSON.stringify({
    filesystem: { disabledDefaultProfiles: DEFAULT_WRITE_PROFILES }
  }));
  let failInitialization = false;
  t.mock.method(SandboxManager, "initialize", async () => {
    if (failInitialization) throw new Error("SDK startup unavailable for this test");
  });
  const actualInitialize = AnthropicSandboxRuntime.initialize.bind(AnthropicSandboxRuntime);
  const initialize = t.mock.method(AnthropicSandboxRuntime, "initialize", (settings: Parameters<typeof actualInitialize>[0]) => actualInitialize(settings, false));
  const stderr = t.mock.method(console, "warn", () => {});
  for (const scenario of [{ hasUI: true, failure: false }, { hasUI: false, failure: false }, { hasUI: true, failure: true }, { hasUI: false, failure: true }]) {
    const hasUI = scenario.hasUI;
    failInitialization = scenario.failure;
    const initializations = initialize.mock.callCount(), warnings = stderr.mock.callCount();
    const tools = new Map<string, ToolDefinition>();
    const commands = new Map<string, Omit<RegisteredCommand, "name" | "sourceInfo">>();
    await selectiveSandboxExtension({
      on: () => undefined,
      registerCommand: (name: string, command: Omit<RegisteredCommand, "name" | "sourceInfo">) => { commands.set(name, command); },
      registerTool: (tool: ToolDefinition) => { tools.set(tool.name, tool); }
    } as never);
    const notices: { message: string; level: string }[] = [];
    const context = { cwd: process.cwd(), hasUI, ui: { notify: (message: string, level: string) => { notices.push({ message, level }); } } } as never;
    const signal = new AbortController().signal;
    const execute = (name: string, params: unknown) => tools.get(name)!.execute(name, params, signal, () => {}, context);
    const target = join(base, "file.txt");
    // Native calls can arrive together before bash initializes anything.
    await Promise.all([
      execute("write", { path: target, content: "before" }),
      execute("write", { path: join(base, "parallel.txt"), content: "parallel" })
    ]);
    await execute("edit", { path: target, edits: [{ oldText: "before", newText: "after" }] });
    assert.equal(await readFile(target, "utf8"), "after");
    const output = await execute("bash", { command: "printf monitor-disabled" });
    assert.match(JSON.stringify(output.content), /monitor-disabled/);
    assert.equal(initialize.mock.callCount(), initializations + 1);
    assert.equal(notices.length, hasUI ? 1 : 0);
    assert.equal(stderr.mock.callCount(), warnings + (hasUI ? 0 : 1));
    const message = hasUI ? notices[0].message : String(stderr.mock.calls.at(-1)!.arguments[0]);
    if (hasUI) assert.equal(notices[0].level, "warning");
    else assert.match(message, /^WARNING:/);
    assert.match(message, /log monitoring.*disabled/i);
    assert.match(message, /Bash runs on the host/);
    assert.match(message, /native mutation approvals are bypassed/);
    await commands.get("selective-sandbox")!.handler("on", context);
    if (hasUI) assert.equal(notices.at(-1)!.level, "warning");
    else assert.equal(stderr.mock.callCount(), warnings + 2);
    await execute("write", { path: target, content: "still off" });
    assert.equal(await readFile(target, "utf8"), "still off");
  }
});

test("headless bash result exposes actionable communication reports to the model, not only approval UI", async t => {
  const base = await mkdtemp(join(tmpdir(), "pi-denial-output-"));
  const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = base;
  t.after(async () => {
    if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
    await rm(base, { recursive: true, force: true });
  });
  let wraps = 0;
  const runtime: SandboxRuntime = {
    supportsNetworkWidening: true,
    // Harmless fixture command: no actual IPC, external networking, or host daemon.
    wrap: async () => { wraps++; return "printf fixture-error; exit 1"; },
    getViolationsForCommand: () => [
      { kind: "network", resource: "/fixture/tmux/default", message: "tmux(123) deny(1) network-outbound /fixture/tmux/default" },
      { kind: "network", resource: "api.example.com:443", message: "deny network-outbound api.example.com:443 (host is not on the allow list)" }
    ]
  };
  t.mock.method(AnthropicSandboxRuntime, "initialize", async () => runtime as AnthropicSandboxRuntime);
  const tools = new Map<string, ToolDefinition>();
  await selectiveSandboxExtension({ on: () => undefined, registerCommand: () => undefined,
    registerTool: (tool: ToolDefinition) => { tools.set(tool.name, tool); }
  } as never);
  const output = await tools.get("bash")!.execute("denial-output", { command: "fixture", retryOnSandboxDenial: true }, new AbortController().signal, () => {}, { cwd: process.cwd(), hasUI: false } as never);
  const text = output.content.filter(c => c.type === "text").map(c => c.text).join("");
  const match = text.match(/<sandbox-denial-report>\n([^\n]+)\n<\/sandbox-denial-report>/);
  assert.ok(match, "report must be in model-visible text, not only details/debug/UI");
  const report = JSON.parse(match[1]);
  assert.deepEqual(report.denials.map((d: { category: string }) => d.category), ["local-ipc", "external-network"]);
  assert.equal(report.denials[0].sandboxRetry, "unavailable");
  assert.equal(report.denials[1].sandboxRetry, "resource-approval");
  assert.equal(wraps, 1);
  assert.match(text, /approval-denied/);
});

for (const { interruption, sandbox } of [
  { interruption: "timeout", sandbox: true }, { interruption: "abort", sandbox: true },
  { interruption: "abort", sandbox: false }
] as const) {
  test(`${sandbox ? "sandboxed" : "direct host"} bash preserves Pi's ${interruption} message and partial output, then accepts another command`, async t => {
    const base = await mkdtemp(join(tmpdir(), "pi-bash-interruption-"));
    const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
    process.env.PI_CODING_AGENT_DIR = base;
    t.after(async () => {
      if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
      else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
      await rm(base, { recursive: true, force: true });
    });
    const forgotten: string[] = [];
    let observations = 0, approvals = 0;
    const slow = `printf 'partial ghp_'; sleep 0.05; printf '${"A".repeat(36)} ready\n'; sleep 10`;
    const runtime: SandboxRuntime = {
      // Separate writes exercise whole-output redaction across chunk boundaries.
      // Use the real local shell backend, with no nested OS sandbox required.
      wrap: async command => command === "slow fixture" ? slow : "printf recovered",
      getViolationsForCommand: () => { observations++; return []; },
      forgetCommand: id => { forgotten.push(id); }
    };
    const initialize = t.mock.method(AnthropicSandboxRuntime, "initialize", async () => runtime as AnthropicSandboxRuntime);
    const tools = new Map<string, ToolDefinition>();
    const commands = new Map<string, Omit<RegisteredCommand, "name" | "sourceInfo">>();
    await selectiveSandboxExtension({ on: () => undefined,
      registerCommand: (name: string, command: Omit<RegisteredCommand, "name" | "sourceInfo">) => { commands.set(name, command); },
      registerTool: (tool: ToolDefinition) => { tools.set(tool.name, tool); }
    } as never);
    const context = { cwd: process.cwd(), hasUI: true, ui: { notify: () => {}, select: async () => { approvals++; return "Deny"; } } } as never;
    if (!sandbox) await commands.get("selective-sandbox")!.handler("off", context);
    const controller = new AbortController();
    const updates: string[] = [];
    const pending = tools.get("bash")!.execute("interrupted", { command: sandbox ? "slow fixture" : slow, timeout: interruption === "timeout" ? 0.5 : 5,
      retryOnSandboxDenial: true }, controller.signal, update => {
      updates.push(JSON.stringify(update.content));
      if (interruption === "abort" && JSON.stringify(update.content).includes("ready")) controller.abort();
    }, context);
    await assert.rejects(pending, (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.match(error.message, /partial/);
      assert.match(error.message, /\[REDACTED:GitHub Token\]/);
      assert.match(error.message, interruption === "timeout" ? /Command timed out after 0\.5 seconds/ : /Command aborted/);
      assert.doesNotMatch(`${error.message}\n${error.stack}`, /Sandbox unavailable|code 126|ghp_A/);
      return true;
    });
    assert.doesNotMatch(updates.join(""), /ghp_A|Sandbox unavailable/);
    assert.deepEqual(forgotten, sandbox ? ["interrupted"] : []);
    assert.equal(observations + approvals, 0);
    const output = await tools.get("bash")!.execute("after-interruption", { command: sandbox ? "next fixture" : "printf recovered", timeout: 5 }, new AbortController().signal, () => {}, context);
    assert.match(JSON.stringify(output.content), /recovered/);
    assert.notEqual(output.isError, true);
    assert.equal(initialize.mock.callCount(), sandbox ? 1 : 0);
    assert.deepEqual(forgotten, sandbox ? ["interrupted", "after-interruption"] : []);
  });
}

test("a running extension refreshes project capabilities for each bash invocation", async t => {
  const base = await mkdtemp(join(tmpdir(), "pi-extension-grant-refresh-"));
  const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = base;
  t.after(async () => {
    if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
    await rm(base, { recursive: true, force: true });
  });
  const attempts: (readonly Capability[])[] = [];
  const runtime: SandboxRuntime = {
    wrap: async (command, options) => { attempts.push(options.extraCapabilities ?? []); return command; },
    getViolationsForCommand: () => []
  };
  t.mock.method(AnthropicSandboxRuntime, "initialize", async () => runtime as AnthropicSandboxRuntime);
  const tools = new Map<string, ToolDefinition>();
  await selectiveSandboxExtension({ on: () => undefined, registerCommand: () => undefined,
    registerTool: (tool: ToolDefinition) => { tools.set(tool.name, tool); }
  } as never);
  const cwd = process.cwd();
  const context = { cwd, hasUI: false } as never;
  const run = () => tools.get("bash")!.execute("check", { command: "printf sandbox" }, new AbortController().signal, () => {}, context);
  await run(); // Completes setup before the other session persists anything.
  assert.deepEqual(attempts.at(-1), []);
  const path = join(base, "pi-selective-sandbox", "project-grants.json");
  const store = new ProjectGrantStore(path);
  const capability: Capability = { kind: "filesystem.write", resource: join(base, "outside") };
  await store.grant((await resolveProjectIdentity(cwd))!, [capability]);
  await run();
  assert.deepEqual(attempts.at(-1), [capability]);
  await rm(path);
  await run();
  assert.deepEqual(attempts.at(-1), []);
  await writeFile(path, "{broken json");
  await run();
  assert.deepEqual(attempts.at(-1), []);
  assert.equal(attempts.length, 4);
});

test("on/off toggles all tool boundaries, retains redaction, and resets on reload", async t => {
  const base = await mkdtemp(join(tmpdir(), "pi-selective-off-"));
  const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = base;
  t.after(async () => {
    if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
    await rm(base, { recursive: true, force: true });
  });
  await mkdir(join(base, "pi-selective-sandbox"));
  await writeFile(join(base, "pi-selective-sandbox", "config.json"), JSON.stringify({
    filesystem: { disabledDefaultProfiles: DEFAULT_WRITE_PROFILES }
  }));
  const initialize = t.mock.method(AnthropicSandboxRuntime, "initialize", async () => {
    throw new Error("Sandbox unavailable for this test");
  });
  const tools = new Map<string, ToolDefinition>();
  const commands = new Map<string, Omit<RegisteredCommand, "name" | "sourceInfo">>();
  const api = {
    on: () => undefined,
    registerCommand: (name: string, command: Omit<RegisteredCommand, "name" | "sourceInfo">) => { commands.set(name, command); },
    registerTool: (tool: ToolDefinition) => { tools.set(tool.name, tool); }
  };
  const notices: string[] = [];
  const context = { cwd: process.cwd(), hasUI: false, ui: { notify: (message: string) => { notices.push(message); } } } as never;
  const signal = new AbortController().signal;
  const target = join(base, "file.txt");
  const execute = (name: string, params: unknown, onUpdate: Parameters<ToolDefinition["execute"]>[3] = () => {}) => tools.get(name)!.execute(name, params, signal, onUpdate, context);
  // Pi 1.4 returns nonzero shell exits as error results, not rejected promises.
  const expectBashFailure = async (command: string, message: RegExp) => {
    const result = await execute("bash", { command });
    assert.equal(result.isError, true);
    assert.match(JSON.stringify(result.content), message);
  };
  await selectiveSandboxExtension(api as never);
  const command = commands.get("selective-sandbox")!;
  for (const args of ["", "invalid", "off extra"]) {
    await command.handler(args, context);
    assert.match(notices.at(-1)!, /^Usage:.*network on\|off.*socket on\|off/);
    await assert.rejects(execute("write", { path: target, content: "before" }), /Permission denied/);
  }
  await assert.rejects(readFile(target));
  const blockedTarget = join(base, "must-not-run");
  await expectBashFailure(`printf sandbox-off; touch '${blockedTarget}'`, /host execution was not attempted/);
  await assert.rejects(readFile(blockedTarget));
  assert.equal(initialize.mock.callCount(), 1);

  await command.handler(" off ", context);
  assert.match(notices.at(-1)!, /disabled for bash, write, and edit/);
  await command.handler("off", context);
  await execute("write", { path: target, content: "before" });
  await execute("edit", { path: target, edits: [{ oldText: "before", newText: "after" }] });
  assert.equal(await readFile(target, "utf8"), "after");
  const updates: unknown[] = [];
  const output = await execute("bash", { command: `printf 'ghp_%s' '${"A".repeat(36)}'` }, update => { updates.push(update); });
  assert.match(JSON.stringify(output.content), /REDACTED:GitHub Token/);
  assert.doesNotMatch(JSON.stringify([output, ...updates]), /ghp_A/);
  await expectBashFailure("exit 7", /code 7/);
  assert.equal(initialize.mock.callCount(), 1);

  await command.handler("on", context);
  assert.match(notices.at(-1)!, /enabled for bash, write, and edit/);
  await assert.rejects(execute("write", { path: target, content: "no" }), /Permission denied/);
  await assert.rejects(execute("edit", { path: target, edits: [{ oldText: "after", newText: "no" }] }), /Permission denied/);
  await expectBashFailure("printf sandbox-on", /host execution was not attempted/);
  assert.equal(await readFile(target, "utf8"), "after");
  await command.handler("off", context);
  await selectiveSandboxExtension(api as never);
  await assert.rejects(execute("write", { path: target, content: "no" }), /Permission denied/);
  await assert.rejects(execute("edit", { path: target, edits: [{ oldText: "after", newText: "no" }] }), /Permission denied/);
  assert.equal(await readFile(target, "utf8"), "after");
});
