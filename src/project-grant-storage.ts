import { renameSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { chmod, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { basename, dirname, join } from "node:path";

export async function readProjectGrantFile(path: string, forUpdate: boolean): Promise<string | undefined> {
  try { return await readFile(path, "utf8"); }
  catch (error) {
    // A read error during an update must not erase an existing snapshot.
    if (forUpdate && (error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return undefined;
  }
}

export async function publishProjectGrants(path: string, store: object, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw new Error("aborted");
  const directory = dirname(path);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await chmod(directory, 0o700).catch(() => undefined);
  const temporary = join(directory, "." + basename(path) + "." + randomUUID() + ".tmp");
  const file = await open(temporary, "wx", 0o600);
  try {
    try { await file.writeFile(JSON.stringify(store, null, 2) + "\n", "utf8"); }
    finally { await file.close(); }
    await chmod(temporary, 0o600).catch(() => undefined);
    if (signal) {
      // The abort check and metadata publication share one event-loop turn.
      if (signal.aborted) throw new Error("aborted");
      renameSync(temporary, path);
    } else {
      await rename(temporary, path);
    }
  } finally {
    await rm(temporary, { force: true }).catch(() => undefined);
  }
}
