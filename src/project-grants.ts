import { publishProjectGrants, readProjectGrantFile } from "./project-grant-storage.js";
import { capabilityKey } from "./capability-key.js";
import type { Capability } from "./types.js";

type StoredCapability = { kind: Capability["kind"]; resource: string };
type StoredGrants = { version: 1; projects: Record<string, StoredCapability[]> };

const capabilityKinds = new Set<Capability["kind"]>(["filesystem.read", "filesystem.write", "network"]);

function isCapability(value: unknown): value is StoredCapability {
  return typeof value === "object" && value !== null
    && typeof (value as StoredCapability).kind === "string" && capabilityKinds.has((value as StoredCapability).kind)
    && typeof (value as StoredCapability).resource === "string" && (value as StoredCapability).resource.length > 0;
}

function emptyStore(): StoredGrants { return { version: 1, projects: Object.create(null) }; }

function parseStore(input: string): StoredGrants {
  try {
    const parsed: unknown = JSON.parse(input);
    if (typeof parsed !== "object" || parsed === null || (parsed as { version?: unknown }).version !== 1
      || typeof (parsed as { projects?: unknown }).projects !== "object" || (parsed as { projects?: unknown }).projects === null
      || Array.isArray((parsed as { projects: unknown }).projects)) return emptyStore();
    const projects: Record<string, StoredCapability[]> = Object.create(null);
    for (const [project, entries] of Object.entries((parsed as { projects: Record<string, unknown> }).projects)) {
      if (!Array.isArray(entries)) continue;
      const valid = entries.filter(isCapability).map(entry => ({ kind: entry.kind, resource: entry.resource }));
      if (valid.length) projects[project] = valid;
    }
    return { version: 1, projects };
  } catch { return emptyStore(); }
}

/** User-local, persistent, exact project/capability/resource grants.
 * Lookups always read disk: another live Pi session may add or revoke grants.
 */
export class ProjectGrantStore {
  constructor(readonly storagePath: string) {}

  /** Compatibility hook only; lookups never retain this snapshot. */
  async load(): Promise<void> { await this.readLatest(); }

  async covers(projectId: string, capabilities: readonly Capability[]): Promise<boolean> {
    if (capabilities.length === 0) return false;
    const store = await this.readLatest();
    const grants = store.projects[projectId];
    if (!grants) return false;
    const keys = new Set(grants.map(capabilityKey));
    return capabilities.every(capability => keys.has(capabilityKey(capability)));
  }

  async capabilities(projectId: string): Promise<readonly Capability[]> {
    const store = await this.readLatest();
    return (store.projects[projectId] ?? []).map(capability => ({ ...capability }));
  }

  async grant(projectId: string, capabilities: readonly Capability[], signal?: AbortSignal): Promise<void> {
    if (capabilities.length === 0) return;
    // Merge the latest snapshot, not a previous lookup. Overlapping writers
    // remain last-writer-wins; atomic replacement is not transaction isolation.
    const store = await this.readLatest(true);
    const current = store.projects[projectId] ?? [];
    const keys = new Set(current.map(capabilityKey));
    for (const capability of capabilities) {
      const key = capabilityKey(capability);
      if (keys.has(key)) continue;
      keys.add(key);
      current.push({ kind: capability.kind, resource: capability.resource });
    }
    store.projects[projectId] = current;
    await publishProjectGrants(this.storagePath, store, signal);
  }

  private async readLatest(forUpdate = false): Promise<StoredGrants> {
    const content = await readProjectGrantFile(this.storagePath, forUpdate);
    return content === undefined ? emptyStore() : parseStore(content);
  }
}
