import assert from "node:assert/strict";
import test from "node:test";
import fsPromises from "node:fs/promises";
import childProcess from "node:child_process";
import { EventEmitter } from "node:events";
import { syncBuiltinESMExports } from "node:module";
import { PassThrough } from "node:stream";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ToolDefinition } from "@earendil-works/pi-coding-agent";
import selectiveSandboxExtension from "../pi-extension.js";
import { AnthropicSandboxRuntime } from "../runtime-adapter.js";
import { ProjectGrantStore } from "../project-grants.js";
import { ProjectHostCommandGrantStore } from "../project-host-command-grants.js";
import { resolveProjectIdentity } from "../project-identity.js";
import type { Capability, CommandResult, SandboxRuntime } from "../types.js";
import { commandOutcomeFixtures } from "./command-outcome-fixtures.js";

async function fixture(t: test.TestContext, prepareCwd?: (root: string) => Promise<string>) {
  const root = await mkdtemp(join(tmpdir(), "pi-bash-retry-intent-"));
  const environment = Object.fromEntries(["PI_CODING_AGENT_DIR", "PI_SELECTIVE_SANDBOX_SESSION_AUDIT", "PI_SELECTIVE_SANDBOX_APPROVAL_DIAGNOSTICS"].map(key => [key, process.env[key]]));
  const handlers = new Map<string, (...args: any[]) => any>();
  process.env.PI_CODING_AGENT_DIR = root;
  delete process.env.PI_SELECTIVE_SANDBOX_SESSION_AUDIT;
  delete process.env.PI_SELECTIVE_SANDBOX_APPROVAL_DIAGNOSTICS;
  t.after(async () => {
    await handlers.get("session_shutdown")?.();
    for (const [key, value] of Object.entries(environment)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
    await rm(root, { recursive: true, force: true });
  });
  let current: CommandResult = commandOutcomeFixtures[0].result;
  const spawned: string[] = [], wrapped: string[] = [], titles: string[] = [], forgotten: string[] = [];
  const answers: string[] = [], sessionEvents: unknown[] = [];
  const snapshots: (readonly Capability[])[] = [];
  const runtime: SandboxRuntime & { logMonitorEnabled: boolean; dispose(): Promise<void> } = {
    logMonitorEnabled: true, dispose: async () => {},
    wrap: async (command, context) => { wrapped.push(command); snapshots.push(context.extraCapabilities ?? []); return "fixture wrapped command"; },
    getViolationsForCommand: () => [{ kind: "network", resource: "unknown", message: "private denial fixture" }],
    forgetCommand: commandId => { forgotten.push(commandId); }
  };
  const initialize = t.mock.method(AnthropicSandboxRuntime, "initialize", async () => runtime as AnthropicSandboxRuntime);
  // Exercise the registered bash tool and executor with fixture streams/exits,
  // never spawning the command under test (gh, sandbox-exec or host replay).
  // Extension setup retains its ordinary read-only Git metadata discovery.
  const spawn = t.mock.method(childProcess, "spawn", (...args: unknown[]) => {
    const argv = args[1] as string[];
    spawned.push(argv.at(-1)!);
    const child = Object.assign(new EventEmitter(), { stdout: new PassThrough(), stderr: new PassThrough(), signalCode: null });
    queueMicrotask(() => {
      child.stdout.end(current.stdout);
      child.stderr.end(current.stderr);
      child.emit("exit", current.exitCode, null);
      child.emit("close", current.exitCode, null);
    });
    return child;
  });
  syncBuiltinESMExports();
  t.after(() => { spawn.mock.restore(); syncBuiltinESMExports(); });
  const tools = new Map<string, ToolDefinition>();
  await selectiveSandboxExtension({
    on: (event: string, handler: (...args: any[]) => any) => { handlers.set(event, handler); }, registerCommand: () => {},
    appendEntry: (_type: string, data: unknown) => { sessionEvents.push(data); },
    registerTool: (tool: ToolDefinition) => { tools.set(tool.name, tool); }
  } as never, { loadSubagentApi: async () => undefined });
  const context = { cwd: prepareCwd ? await prepareCwd(root) : process.cwd(), hasUI: true, sessionManager: { getSessionId: () => "fixture-session" },
    ui: { select: async (title: string, choices: string[]) => {
      titles.push(title);
      const answer = answers.shift();
      assert.ok(answer === undefined || choices.includes(answer));
      return answer;
    } } };
  await handlers.get("session_start")!({}, context);
  return {
    root, initialize, runtime, snapshots, context, tool: tools.get("bash")!, spawned, wrapped, titles, answers, forgotten, sessionEvents,
    run: (result: CommandResult, retryOnSandboxDenial?: unknown, command = "opaque application", signal = new AbortController().signal) => {
      current = result;
      return tools.get("bash")!.execute("fixture-call", { command, ...(retryOnSandboxDenial === undefined ? {} : { retryOnSandboxDenial }) },
        signal, () => {}, context as never);
    }
  };
}

test("registered bash permits explicit retry opt-out and preserves streamed command status", async t => {
  const f = await fixture(t);
  const schema = f.tool.parameters as { properties: Record<string, { type: string }>; required: string[] };
  assert.equal(schema.properties.retryOnSandboxDenial.type, "boolean");
  assert.ok(!schema.required.includes("retryOnSandboxDenial"));
  assert.match(f.tool.description, /Correlated denials can trigger approval by default/);
  assert.ok(f.tool.promptGuidelines?.some(rule => rule.includes("retryOnSandboxDenial")));
  // The executor tests cover the full outcome matrix. Exercise the three
  // output shapes exposed by Pi's tool adapter.
  for (const sample of commandOutcomeFixtures.filter(({ name }) => ["pending", "success", "API-error"].includes(name))) {
    const before = f.spawned.length;
    const output = await f.run(sample.result, false);
    const text = output.content.map(part => part.type === "text" ? part.text : "").join("");
    const structured = output.structuredContent as { exit_code: number; output: string };
    assert.equal(output.isError === true, sample.result.exitCode !== 0);
    assert.equal(structured.exit_code, sample.result.exitCode);
    assert.ok(structured.output.includes(sample.result.stdout));
    assert.ok(structured.output.includes(sample.result.stderr));
    assert.ok(text.includes(sample.result.stdout));
    assert.ok(text.includes(sample.result.stderr));
    assert.deepEqual((output.details as any).selectiveSandbox, {
      disposition: "sandbox", denialObserved: sample.result.exitCode !== 0, retryNotRequested: sample.result.exitCode !== 0
    });
    if (sample.result.exitCode !== 0) {
      assert.match(text, /denial-observed retry-not-requested/);
      const report = text.match(/<sandbox-denial-report>\n([^\n]+)\n<\/sandbox-denial-report>/);
      assert.ok(report, "default-off calls retain upstream's model-visible diagnosis");
      assert.equal(JSON.parse(report[1]).denials[0].sandboxRetry, "not-requested");
    }
    assert.doesNotMatch(JSON.stringify(output), /private denial fixture/);
    assert.equal(f.spawned.length, before + 1);
    assert.equal(f.spawned.at(-1), "fixture wrapped command");
    assert.equal(f.titles.length, 0);
  }
  assert.equal(f.forgotten.length, f.spawned.length);
  assert.ok(f.sessionEvents.some((event: any) => event.event === "retry" && event.reason === "not-requested" && event.outcome === "skipped"));
  assert.ok(!f.sessionEvents.some((event: any) => event.event === "provider.start"));
  assert.doesNotMatch(JSON.stringify(f.sessionEvents), /private denial fixture/);
});

test("Go install denial guides an explicit retry to host confirmation without silently replaying", async t => {
  const f = await fixture(t);
  const command = "command -v protoc && protoc --version && go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6 && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1";
  const failure = { exitCode: 1, stdout: "/opt/homebrew/bin/protoc\nlibprotoc 36.2\n", stderr: "open /Users/example/go/bin/protoc-gen-go: operation not permitted\n" };
  const initial = await f.run(failure, false, command);
  const text = initial.content.map(part => part.type === "text" ? part.text : "").join("");
  assert.match(text, /retryOnSandboxDenial: true/);
  assert.equal(f.titles.length, 0);
  assert.equal(f.spawned.length, 1);
  f.answers.push("Run outside sandbox…", "Once", "Deny");
  const denied = await f.run(failure, undefined, command);
  assert.equal((denied.details as any).selectiveSandbox.disposition, "denied");
  assert.match(f.titles.at(-1)!, /Sandbox protections will not apply/);
  assert.equal(f.spawned.length, 2, "denied confirmation must not replay on the host");
});

test("a saved host grant starts on the host even when retry is disabled", async t => {
  const f = await fixture(t);
  f.answers.push("Run outside sandbox…", "This session", "Run on host");
  await f.run(commandOutcomeFixtures[0].result, true);
  assert.equal(f.spawned.length, 2);
  const prompts = f.titles.length;
  const result = await f.run(commandOutcomeFixtures[0].result);
  assert.equal((result.details as any).selectiveSandbox.disposition, "host");
  assert.deepEqual(f.spawned.slice(2), ["opaque application"]);
  assert.equal(f.wrapped.length, 1);
  assert.equal(f.titles.length, prompts, "saved permission avoids a second prompt");
  const optedOut = await f.run(commandOutcomeFixtures[0].result, false);
  assert.equal((optedOut.details as any).selectiveSandbox.disposition, "host");
  assert.deepEqual(f.spawned.slice(2), ["opaque application", "opaque application"]);
  assert.equal(f.titles.length, prompts);
  assert.ok(f.sessionEvents.some((event: any) => event.event === "lookup" && event.authority === "host" && event.outcome === "hit"));
  const attempts = f.sessionEvents.filter((event: any) => event.event === "attempt.result") as any[];
  assert.deepEqual(attempts.map(({ execution, attempt }) => [execution, attempt]),
    [["sandbox", 0], ["host", 1], ["host", 0], ["host", 0]]);
});

test("a pre-existing Project Host Grant skips sandbox initialization", async t => {
  const f = await fixture(t);
  const cwd = await fsPromises.realpath(process.cwd());
  const project = await resolveProjectIdentity(cwd);
  assert.ok(project);
  const store = new ProjectHostCommandGrantStore(join(f.root, "pi-selective-sandbox", "host-command-grants.json"));
  await store.grant(project, { cwd, shellCommand: "opaque application", executionMode: "shell" });
  f.initialize.mock.mockImplementation(async () => { throw new Error("sandbox unavailable"); });
  const result = await f.run({ exitCode: 0, stdout: "host fixture", stderr: "" }, false);
  assert.equal(f.initialize.mock.callCount(), 0);
  assert.deepEqual(f.spawned, ["opaque application"]);
  assert.deepEqual(f.titles, []);
  assert.equal((result.details as any).selectiveSandbox.disposition, "host");
});

test("a failing startup Host Grant lookup records its outcome without launching", async t => {
  const f = await fixture(t);
  t.mock.method(ProjectHostCommandGrantStore.prototype, "covers", async () => { throw new Error("grant lookup failed"); });
  await assert.rejects(f.run(commandOutcomeFixtures[0].result), /grant lookup failed/);
  assert.equal(f.initialize.mock.callCount(), 0);
  assert.deepEqual(f.spawned, []);
  const lookup = f.sessionEvents.filter((event: any) => event.authority === "host") as any[];
  assert.deepEqual(lookup.map(({ event, duration, outcome }) => [event, duration, outcome]),
    [["lookup.start", "project", undefined], ["lookup", "project", "error"]]);
});

test("grants saved after the initial snapshot first apply on a later invocation", async t => {
  const f = await fixture(t);
  const cwd = await fsPromises.realpath(process.cwd());
  const project = await resolveProjectIdentity(cwd);
  assert.ok(project);
  const store = new ProjectGrantStore(join(f.root, "pi-selective-sandbox", "project-grants.json"));
  const capability = { kind: "filesystem.write" as const, resource: "/outside/late-grant" };
  const hosts = new ProjectHostCommandGrantStore(join(f.root, "pi-selective-sandbox", "host-command-grants.json"));
  const command = "opaque application";
  f.context.hasUI = false;
  f.initialize.mock.mockImplementation(async () => {
    await Promise.all([store.grant(project, [capability]), hosts.grant(project, { cwd, shellCommand: command, executionMode: "shell" })]);
    return f.runtime as AnthropicSandboxRuntime;
  });
  t.mock.method(f.runtime, "getViolationsForCommand", () => [capability]);
  const first = await f.run(commandOutcomeFixtures[0].result);
  assert.deepEqual(f.spawned, ["fixture wrapped command"]);
  assert.equal((first.details as any).selectiveSandbox.disposition, "denied");
  assert.deepEqual(f.snapshots, [[]]);

  await f.run(commandOutcomeFixtures[0].result, undefined, "different command");
  await f.run(commandOutcomeFixtures[0].result);
  assert.deepEqual(f.spawned, ["fixture wrapped command", "fixture wrapped command", command]);
  assert.deepEqual(f.snapshots, [[], [capability]]);
  assert.deepEqual(f.titles, []);
});

for (const phase of ["saved grant", "replay"] as const) {
  test(`host launch stops if the cwd alias changes after ${phase} authorization`, async t => {
    const f = await fixture(t, async root => {
      const target = join(root, "authorized");
      await fsPromises.mkdir(target);
      await fsPromises.mkdir(join(root, "other"));
      const alias = join(root, "cwd");
      await fsPromises.symlink(target, alias, "junction");
      return alias;
    });
    const cwd = await fsPromises.realpath(f.context.cwd);
    const retarget = async () => {
      await fsPromises.unlink(f.context.cwd);
      await fsPromises.symlink(join(f.root, "other"), f.context.cwd, "junction");
    };
    if (phase === "saved grant") {
      const project = await resolveProjectIdentity(cwd);
      assert.ok(project);
      const hosts = new ProjectHostCommandGrantStore(join(f.root, "pi-selective-sandbox", "host-command-grants.json"));
      await hosts.grant(project, { cwd, shellCommand: "opaque application", executionMode: "shell" });
      const covers = ProjectHostCommandGrantStore.prototype.covers;
      t.mock.method(ProjectHostCommandGrantStore.prototype, "covers", async function (this: ProjectHostCommandGrantStore, ...args: Parameters<typeof covers>) {
        const hit = await covers.apply(this, args);
        if (hit) await retarget();
        return hit;
      });
    } else {
      f.answers.push("Run outside sandbox…", "Once", "Run on host");
      const select = f.context.ui.select;
      t.mock.method(f.context.ui, "select", async (...args: Parameters<typeof select>) => {
        const answer = await select(...args);
        if (answer === "Run on host") await retarget();
        return answer;
      });
    }
    await assert.rejects(f.run(commandOutcomeFixtures[0].result), /Working directory changed after host authorization/);
    assert.deepEqual(f.spawned, phase === "saved grant" ? [] : ["fixture wrapped command"]);
    assert.ok(f.sessionEvents.some((event: any) => event.event === "attempt.result"
      && event.execution === "host" && event.processOutcome === "not-started"));
  });
}

test("cancellation during the replay runner's cwd check prevents spawn", async t => {
  const f = await fixture(t);
  const controller = new AbortController();
  const actualRealpath = fsPromises.realpath;
  const realpath = t.mock.method(fsPromises, "realpath", async (...args: Parameters<typeof actualRealpath>) => {
    const path = await actualRealpath(...args);
    if (f.spawned.length === 1) controller.abort();
    return path;
  });
  syncBuiltinESMExports();
  t.after(() => { realpath.mock.restore(); syncBuiltinESMExports(); });
  f.answers.push("Run outside sandbox…", "Once", "Run on host");
  await assert.rejects(f.run(commandOutcomeFixtures[0].result, true, "opaque application", controller.signal), /aborted/i);
  assert.deepEqual(f.spawned, ["fixture wrapped command"]);
  assert.ok(f.sessionEvents.some((event: any) => event.event === "attempt.result" && event.execution === "host"
    && event.attempt === 1 && event.processOutcome === "not-started"));
});

test("bash opt-in reaches unchanged explicit host confirmation, and later opt-out calls do not inherit it", async t => {
  const f = await fixture(t);
  // Malformed direct execute() inputs also cannot enable retry; normal Pi
  // schema validation happens before this method in production.
  await f.run(commandOutcomeFixtures[0].result, "true");
  assert.equal(f.titles.length, 0);
  f.answers.push("Run outside sandbox…", "Once", "Deny");
  const denied = await f.run(commandOutcomeFixtures[0].result, true);
  assert.equal((denied.structuredContent as any).exit_code, 8);
  assert.equal(f.spawned.length, 2, "denying exact-command confirmation cannot replay");
  assert.equal((denied.details as any).selectiveSandbox.disposition, "denied");
  f.answers.push("Run outside sandbox…", "Once", "Run on host");
  const requested = await f.run(commandOutcomeFixtures[0].result, true);
  assert.equal((requested.structuredContent as any).exit_code, 8);
  assert.equal(requested.isError, true);
  assert.equal((requested.details as any).selectiveSandbox.disposition, "host");
  assert.equal(f.spawned.length, 4);
  assert.equal(f.spawned.at(-1), "opaque application", "only the explicitly confirmed exact command is passed to the mocked host backend");
  assert.match(f.titles.at(-1)!, /Sandbox protections will not apply/);
  assert.match(f.titles.at(-1)!, /opaque application/);
  const prompts = f.titles.length;
  const last = await f.run(commandOutcomeFixtures[0].result, false);
  assert.equal((last.details as any).selectiveSandbox.retryNotRequested, true);
  assert.equal(f.titles.length, prompts);
  assert.equal(f.spawned.length, 5);
});
