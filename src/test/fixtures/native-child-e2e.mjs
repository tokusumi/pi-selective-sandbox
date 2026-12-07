import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai";
import { createAgentSession, DefaultResourceLoader, SessionManager } from "@earendil-works/pi-coding-agent";

const base = process.argv[2];
assert.ok(base, "the test runner must supply a fixture directory");
const cwd = join(base, "workspace");
const agentDir = join(base, "agent");
const target = join(base, "outside.txt");
const attempts = join(cwd, "attempts.txt");
const initial = "original\n";
const owner = "fixture-owner";
const sibling = "fixture-sibling";
const modelName = "qa-native-child";
const quote = path => "'" + path.replaceAll("'", "'\\''") + "'";
const command = `printf 'attempt\\n' >> ${quote(attempts)} && printf 'effect\\n' >> ${quote(target)}`;
const errors = [];
const outputs = new Map();
const childSessionIds = new Map();
let phase = owner;
let session;
let approvals = 0;
let denials = 0;
let sequence = 0;
const previousAgentDir = process.env.PI_CODING_AGENT_DIR;
process.env.PI_CODING_AGENT_DIR = agentDir;
try {
  await mkdir(cwd);
  await mkdir(agentDir);
  await writeFile(target, initial);
  const loader = new DefaultResourceLoader({
    cwd, agentDir, noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true,
    additionalExtensionPaths: [
      fileURLToPath(new URL("../../../dist/pi-extension.js", import.meta.url)),
      fileURLToPath(import.meta.resolve("pi-subagents"))
    ],
    extensionFactories: [pi => {
      pi.registerProvider(modelName, {
        baseUrl: "http://localhost.invalid", apiKey: "fixture", api: modelName,
        models: [{ id: "scripted", name: "Scripted QA", reasoning: false, input: ["text"],
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 }, contextWindow: 100000, maxTokens: 1024 }],
        streamSimple(model, context) {
          const userText = context.messages.filter(m => m.role === "user").map(m =>
            typeof m.content === "string" ? m.content : m.content.map(part => part.text ?? "").join("")).join("\n");
          const isChild = userText.includes(owner) || userText.includes(sibling);
          const isSibling = userText.includes(sibling);
          const results = context.messages.filter(m => m.role === "toolResult" && m.toolName === (isChild ? "bash" : "subagent"));
          const next = isChild
            ? results.length < (isSibling ? 1 : 2) ? ["bash", { command }] : undefined
            : results.length < 2 ? ["subagent", { agent: "worker", task: results.length ? sibling : owner,
              async: false, model: `${modelName}/scripted`, thinking: "off" }] : undefined;
          if (isChild) outputs.set(isSibling ? sibling : owner, results);
          if (!isChild && results.length >= 1) phase = sibling;
          const message = {
            role: "assistant", api: model.api, provider: model.provider, model: model.id,
            content: next ? [{ type: "toolCall", id: `fixture-${++sequence}`, name: next[0], arguments: next[1] }]
              : [{ type: "text", text: "fixture complete" }],
            stopReason: next ? "toolUse" : "stop", timestamp: Date.now(),
            usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2,
              cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } }
          };
          const stream = createAssistantMessageEventStream();
          stream.push({ type: "done", reason: message.stopReason, message });
          return stream;
        }
      });
    }]
  });
  await loader.reload();
  assert.deepEqual(loader.getExtensions().errors, []);
  ({ session } = await createAgentSession({ cwd, agentDir, resourceLoader: loader, sessionManager: SessionManager.inMemory(cwd) }));
  const bindings = {
    mode: "rpc",
    onError: error => { errors.push(error); },
    uiContext: {
      notify() {}, setToolsExpanded() {}, setWidget() {}, setStatus() {},
      async select(title, choices) {
        const sessionId = /^Child session: (.+)$/m.exec(title)?.[1];
        assert.ok(sessionId, "expected an approval forwarded by the child bridge");
        if (!childSessionIds.has(phase)) childSessionIds.set(phase, sessionId);
        assert.equal(sessionId, childSessionIds.get(phase));
        const isSibling = phase === sibling;
        const expectedTarget = isSibling ? initial + "effect\n".repeat(2) : initial;
        assert.equal(await readFile(target, "utf8"), expectedTarget);
        assert.equal(await readFile(attempts, "utf8"), "attempt\n".repeat(isSibling ? 4 : 1));
        if (choices.includes(target)) return target;
        if (choices.includes("This session")) return isSibling ? "Once" : "This session";
        assert.ok(choices.includes("Allow and retry") && choices.includes("Deny"), JSON.stringify({ title, choices }));
        if (isSibling) {
          denials++;
          return "Deny";
        }
        approvals++;
        return "Allow and retry";
      }
    }
  };
  await session.bindExtensions(bindings);
  const model = (await session.modelRuntime.getAvailable()).find(m => m.provider === modelName);
  assert.ok(model, "the scripted provider must be available");
  await session.setModel(model);
  await session.prompt("Run the QA fixture");
  assert.deepEqual(errors, []);
  assert.deepEqual(outputs.get(owner)?.map(result => result.isError === true), [false, false], JSON.stringify([...outputs]));
  assert.deepEqual(outputs.get(sibling)?.map(result => result.isError === true), [true], JSON.stringify([...outputs]));
  assert.equal(outputs.get(sibling)?.[0]?.details?.selectiveSandbox?.disposition, "denied");
  assert.deepEqual(outputs.get(owner)?.map(result => result.details?.selectiveSandbox?.disposition), ["sandbox", "sandbox"]);
  assert.equal(new Set(childSessionIds.values()).size, 2);
  assert.equal(approvals, 1);
  assert.equal(denials, 1);
  assert.equal(await readFile(target, "utf8"), initial + "effect\n".repeat(2));
  assert.equal(await readFile(attempts, "utf8"), "attempt\n".repeat(4));
  console.log("Native child Session Grant retry and sibling denial verified.");
} finally {
  try {
    if (session?.extensionRunner.hasHandlers("session_shutdown")) {
      await session.extensionRunner.emit({ type: "session_shutdown", reason: "quit" });
    }
  } finally {
    session?.dispose();
    if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
  }
}
