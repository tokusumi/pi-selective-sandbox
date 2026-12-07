import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);
const fixture = fileURLToPath(new URL("../../src/test/fixtures/native-child-e2e.mjs", import.meta.url));

test("native Pi child uses a Session Grant for real macOS retries without granting sibling access", {
  skip: process.platform !== "darwin",
  timeout: 75_000
}, async t => {
  const directory = await mkdtemp(join(process.cwd(), ".pi-native-child-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  try {
    const result = await exec(process.execPath, [fixture, await realpath(directory)], { timeout: 60_000 });
    assert.match(result.stdout, /Native child Session Grant retry and sibling denial verified/);
  } catch (error) {
    const failure = error as { message?: string; stdout?: string; stderr?: string };
    assert.fail([failure.message, failure.stdout, failure.stderr].filter(Boolean).join("\n"));
  }
});
