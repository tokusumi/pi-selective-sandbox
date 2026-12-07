import { ApprovalDiagnostics, approvalSelect, auditEvent, createDiagnosticFileSink, auditGrantLookup, sessionPersistence, type ApprovalAudit } from "./approval-diagnostics.js";
import { createSessionAuditSink, withSessionAuditLink } from "./session-audit.js";
import { realpath } from "node:fs/promises";
import { Type } from "typebox";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { debuglog } from "node:util";
import { isBroadGitParent, requestEscalationApproval, type ApprovalProject } from "./escalation-approval.js";
import { displayText, type EscalationUI } from "./widening-dialog.js";
import { join } from "node:path";
import { createBashTool, getAgentDir, type BashOperations, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { redact_text } from "@spences10/pi-redact";
import { createSkillAuthority } from "./skill-authority.js";
import { AnthropicSandboxRuntime, SandboxInitializationFailure, sandboxInitializationError, withNetworkRestrictions } from "./runtime-adapter.js";
import { MutationBoundary } from "./filesystem-boundary.js";
import { DEFAULT_CONFIG, DEFAULT_WRITE_PROFILES, loadConfig, type ConfigLoadResult } from "./config.js";
import { resolveNetworkDomains } from "./network-policy.js";
import { canonicalPath, resolveWritePolicy, type WritePolicy } from "./filesystem-policy.js";
import { bridgeApprovalContext } from "./subagent-approval.js";
import { createSubagentSupport, type RequiredChildApi } from "./subagent-support.js";
import { gitApprovalPaths, pathContains, resolveGitWritePaths, worktreeRemovalParent, type GitWritePaths } from "./git-write-paths.js";
import { createBoundaryAwareEditTool, createBoundaryAwareWriteTool } from "./mutation-tools.js";
import { SelectiveSandboxExecutor } from "./executor.js";
import { createMacOSTestTool, isLocalMacOS } from "./macos-test-tool.js";
import { runLocalCommand } from "./local-command-runner.js";
import { runTracedSandbox } from "./strace-runner.js";
import { CapabilityPolicy } from "./policy.js";
import { ProjectGrantStore } from "./project-grants.js";
import { ProjectHostCommandGrantStore } from "./project-host-command-grants.js";
import { resolveProjectIdentityInfo } from "./project-identity.js";
import { SessionGrantStore } from "./session-grants.js";
import { SessionHostCommandGrantStore } from "./session-host-command-grants.js";
import { DEFAULT_SANDBOX_SWITCHES, type SandboxSwitches } from "./session-switches.js";
import type { ApprovalProvider, ApprovalRequest, ApprovalResponse, Capability, CommandIdentity, CommandResult, CommandRunner, ExecutionResult, SkillAuthority } from "./types.js";

const debug = debuglog("pi-selective-sandbox");
type ApprovalUI = EscalationUI;

function redactBashStreams(options: Parameters<BashOperations["exec"]>[2]): Parameters<BashOperations["exec"]>[2] {
  return { ...options, onData: chunk => options.onData(Buffer.from(redact_text(chunk.toString()).redacted)) };
}

async function runCommand(command: string, cwd: string, options: Parameters<BashOperations["exec"]>[2], approvedCwd?: string): Promise<CommandResult> {
  const { exitCode } = await runLocalCommand(command, cwd, redactBashStreams(options), approvedCwd);
  return { exitCode, stdout: "", stderr: "" };
}

export function minimalWriteRoots(capabilities: readonly Capability[]): Capability[] {
  const unique = [...new Map(capabilities.map(capability => [`${capability.kind}\0${capability.resource}`, capability])).values()];
  return unique.filter(capability => capability.kind !== "filesystem.write" || !unique.some(other =>
    other.kind === "filesystem.write" && other.resource !== capability.resource && pathContains(other.resource, capability.resource)));
}

async function prepareBashWriteScopes(
  capabilities: readonly Capability[], command: string, cwd: string,
  writePolicy: WritePolicy, gitWritePaths: GitWritePaths | undefined
): Promise<Capability[] | undefined> {
  const boundary = await MutationBoundary.create(cwd, writePolicy);
  const targets = await Promise.all(capabilities.map(capability => boundary.resolve(capability.resource)));
  if (targets.some(target => target.denied)) return undefined;
  let canonical = capabilities.map((capability, index) => ({ ...capability, resource: targets[index].canonical }));
  const removal = await worktreeRemovalParent(command, cwd);
  if (removal && targets.some(target => pathContains(removal.target, target.canonical))) {
    const removedTarget = await boundary.resolve(removal.target);
    if (removedTarget.denied) return undefined;
    if (!removedTarget.allowed) {
      const parent = await boundary.resolve(removal.parent);
      if (parent.denied) return undefined;
      canonical = canonical.filter(capability => !pathContains(removal.target, capability.resource));
      canonical.push({ kind: "filesystem.write", resource: parent.canonical });
    }
  }
  // A linked worktree keeps its metadata across worktree and
  // common Git directories. Bundle related roots into one
  // explicit approval so Git staging and branch creation can
  // complete on the approved retry.
  const gitPathsToApprove = [...new Set(targets.flatMap(target => gitApprovalPaths(target.canonical, gitWritePaths)))];
  if (gitPathsToApprove.length > 0) {
    const metadataTargets = await Promise.all(gitPathsToApprove.map(path => boundary.resolve(path)));
    if (metadataTargets.some(target => target.denied)) return undefined;
    // A nested grant becomes a bind mount and can prevent Git
    // from removing a worktree directory. Keep only the roots.
    canonical = canonical.filter(capability => gitApprovalPaths(capability.resource, gitWritePaths).length === 0);
    canonical.push(...gitPathsToApprove.map<Capability>(resource => ({ kind: "filesystem.write", resource })));
  }
  return minimalWriteRoots(canonical);
}

export function redactToolResult<T extends { content: readonly { type: string; text?: string }[]; structuredContent?: unknown }>(result: T): T {
  // Pi 1.4 also exposes bash output to programmatic callers as structured data.
  const structured = result.structuredContent;
  const redactedStructured = structured && typeof structured === "object" && "output" in structured && typeof structured.output === "string"
    ? { structuredContent: { ...structured, output: redact_text(structured.output).redacted } } : {};
  return { ...result, ...redactedStructured, content: result.content.map(item =>
    item.type === "text" && typeof item.text === "string" ? { ...item, text: redact_text(item.text).redacted } : item
  ) } as T;
}

async function executeRedactedBash(
  tool: ReturnType<typeof createBashTool>,
  ...[id, params, signal, onUpdate]: Parameters<typeof tool.execute>
) {
  try {
    return redactToolResult(await tool.execute(id, params, signal,
      onUpdate ? update => onUpdate(redactToolResult(update)) : undefined));
  } catch (error) {
    // Pi's interruption errors include assembled partial output. A credential
    // can span chunks, so redact the message before returning it to the caller.
    if (error instanceof Error) throw new Error(redact_text(error.message).redacted);
    throw error;
  }
}

/** Shared stored-grant lookup; bash widening has its own scope/duration UI. */
export function createApprovalProvider(
  context: ApprovalUI,
  grants: SessionGrantStore,
  project?: ApprovalProject,
  hostGrants = new SessionHostCommandGrantStore(),
  gitWritePaths?: GitWritePaths,
  diagnostics?: ApprovalDiagnostics
): ApprovalProvider {
  async function decide(request: ApprovalRequest, context: ApprovalUI): Promise<ApprovalResponse> {
      if (context.signal?.aborted) return "deny";
      const audit = context.approvalAudit;
      if (request.kind === "escalation") return requestEscalationApproval(context, request, grants, project, hostGrants, gitWritePaths);
      // Native tools retain exact, preflight resource approvals (no host execution).
      const broadParent = isBroadGitParent(request.capabilities, gitWritePaths);
      const projectEligible = request.projectGrantEligible === true && project !== undefined && !broadParent;
      const sessionId = request.sessionGrantEligible && !broadParent ? context.sessionManager?.getSessionId() : undefined;
      if (await auditGrantLookup(audit, "resource", "project", request.capabilities.length > 0 && projectEligible
        ? () => project.grants.covers(project.projectId, request.capabilities) : undefined)) return "sandbox-allow-project";
      if (await auditGrantLookup(audit, "resource", "session", request.capabilities.length > 0 && sessionId
        ? () => grants.covers(sessionId, request.capabilities) : undefined)) return "sandbox-allow-session";
      if (!context.hasUI || !context.ui) { auditEvent(audit, { event: "provider.skip", outcome: "unavailable", reason: "headless" }); return "deny"; }
      const requested = request.capabilities.map(capability => capability.kind + ": " + displayText(capability.resource)).join("\n");
      const choices = ["Allow once", ...(sessionId ? ["Allow for session"] : []), ...(projectEligible ? ["Allow for project"] : []), "Deny"];
      const scope = projectEligible
        ? "\n\nSandbox project approval remembers exactly:\n" + requested + "\n\nfor local project:\n" + displayText(project.projectId) + "\nincluding future Pi sessions."
        : sessionId ? "\n\nSandbox session approval remembers exactly the capability/resource above for the current Pi session." : "";
      const choice = await approvalSelect(context, "native", "Permission required before this file mutation:\n\n" + displayText(request.command)
        + "\n\nRequested capability (exact canonical target):\n" + requested
        + "\n\nWhy approval is required: no eligible stored grant matches this exact canonical target."
        + "\nNative write/edit require an exact target match; bash parent-directory approvals are not inherited."
        + "\nThis approval covers only the target shown, not its parent, siblings, or descendants."
        + "\nSession/project grants can be reused by write/edit for this same target, and by bash as a sandbox capability."
        + "\n\nNo mutation has occurred yet." + scope, choices, { signal: context.signal });
      if (context.signal?.aborted) return "deny";
      if (choice === "Allow once" || (choice === "Allow for session" && sessionId) || (choice === "Allow for project" && projectEligible)) auditEvent(audit, { event: "approval.selection", authority: "resource", duration: choice === "Allow once" ? "once" : choice === "Allow for session" ? "session" : "project", scopes: audit?.diagnostics.scopes(request.capabilities) });
      if (choice === "Allow for project" && projectEligible) {
        try { await project.grants.grant(project.projectId, request.capabilities, context.signal); auditEvent(audit, { event: "persist", authority: "resource", duration: "project", outcome: "success" }); return "sandbox-allow-project"; }
        catch { auditEvent(audit, { event: "persist", authority: "resource", duration: "project", outcome: "error" }); return "deny"; }
      }
      if (choice === "Allow for session" && sessionId) { sessionPersistence(audit, "resource", () => grants.grant(sessionId, request.capabilities)); return "sandbox-allow-session"; }
      return choice === "Allow once" ? "sandbox-allow-once" : "deny";
  }
  return { request(request) {
    if (!diagnostics) return decide(request, context);
    let audit: ApprovalAudit;
    try {
      const trace = diagnostics.trace(request, context.diagnosticBridge ? "child" : "parent");
      audit = { diagnostics, trace };
      diagnostics.emit(trace, { event: "provider.start", scopes: diagnostics.scopes(request.capabilities),
        observed: request.kind === "escalation" ? diagnostics.scopes(request.observedCapabilities ?? []) : undefined,
        unavailableReasons: request.kind === "escalation" ? request.wideningUnavailableReasons : undefined,
        project: project ? diagnostics.token("project", project.projectId) : undefined });
    } catch { return decide(request, context); }
    const { trace } = audit;
    const pending = decide(request, { ...context, approvalAudit: audit });
    // Record without replacing the authorization promise or adding an awaited step.
    void pending.then(response => {
      const decision = typeof response === "string" ? response : response.decision;
      const authority = decision.startsWith("host-") ? "host" as const : "resource" as const;
      const duration = decision.endsWith("-once") ? "once" as const : decision.endsWith("-session") ? "session" as const : decision.endsWith("-project") ? "project" as const : undefined;
      diagnostics.emit(trace, { event: "provider.response", outcome: context.signal?.aborted ? "aborted" : decision === "deny" ? "deny" : "allow",
        authority: decision === "deny" ? undefined : authority, duration,
        scopes: typeof response === "string" ? undefined : diagnostics.scopes(response.capabilities) });
    }, () => {
      diagnostics.emit(trace, { event: "provider.response", outcome: "error" });
    }).catch(() => {});
    return pending;
  } };
}

/** Pi package entrypoint. Replaces bash plus boundary-aware file mutation tools. */
export default async function selectiveSandboxExtension(pi: ExtensionAPI, options: { loadSubagentApi?: () => Promise<RequiredChildApi | undefined> } = {}): Promise<void> {
  let cwd = process.cwd();
  let protectedRoot: string;
  let diagnosticFile: ReturnType<typeof createDiagnosticFileSink> | undefined;
  const sessionAuditEnabled = process.env.PI_SELECTIVE_SANDBOX_SESSION_AUDIT !== "0";
  const privateDiagnosticsEnabled = process.env.PI_SELECTIVE_SANDBOX_APPROVAL_DIAGNOSTICS === "1";
  let sessionAudit: ReturnType<typeof createSessionAuditSink> | undefined;
  const diagnostics = sessionAuditEnabled || privateDiagnosticsEnabled ? new ApprovalDiagnostics(event => {
    sessionAudit?.sink(event);
    if (privateDiagnosticsEnabled && protectedRoot) {
      diagnosticFile ??= createDiagnosticFileSink(join(protectedRoot, "diagnostics"));
      diagnosticFile.sink(event);
    }
  }) : undefined;
  if (sessionAuditEnabled && diagnostics) sessionAudit = createSessionAuditSink((type, data) => pi.appendEntry(type, data), diagnostics.originId);
  const subagents = createSubagentSupport(pi, { entryPath: fileURLToPath(import.meta.url), loadApi: options.loadSubagentApi, diagnostics });
  const commandNamespace = randomUUID();
  let enabled = DEFAULT_SANDBOX_SWITCHES.enabled;
  const restrictions = { network: DEFAULT_SANDBOX_SWITCHES.network, socket: DEFAULT_SANDBOX_SWITCHES.socket };
  let monitorDisabled = false;
  let monitorWarningShown = false;
  let switchUpdates = Promise.resolve();
  const monitorDisabledMessage = "Selective sandbox is disabled for bash, write, and edit because macOS SDK log monitoring is disabled (enableLogMonitor=false). Bash runs on the host; native mutation approvals are bypassed. Enable SDK log monitoring and reload to restore enforcement.";
  const warnMonitorDisabled = (context?: unknown) => {
    const ctx = context as { hasUI?: boolean; ui?: { notify(message: string, level: "warning"): void } } | undefined;
    if (ctx?.hasUI && ctx.ui) ctx.ui.notify(monitorDisabledMessage, "warning");
    else console.warn("WARNING: " + monitorDisabledMessage);
  };
  const changeSwitch = (field: keyof SandboxSwitches, value: boolean, context: unknown): Promise<boolean> => {
    const update = switchUpdates.then(async () => {
      await ensureSetup(context);
      if (field === "enabled" && value) {
        if (process.platform === "darwin") await ensureRuntime();
        if (monitorDisabled) { warnMonitorDisabled(context); return false; }
      }
      const next = { enabled, ...restrictions, [field]: value };
      // Publish first; failed publication must not acknowledge a partial local change.
      await subagents.publishSwitches(next);
      enabled = next.enabled;
      restrictions.network = next.network;
      restrictions.socket = next.socket;
      return true;
    });
    switchUpdates = update.then(() => {}, () => {});
    return update;
  };
  pi.registerCommand("selective-sandbox", {
    description: "Toggle sandbox restrictions: /selective-sandbox [network|socket] on|off (off temporarily allows access)",
    getArgumentCompletions(prefix) {
      const values = ["on", "off", "network on", "network off", "socket on", "socket off"];
      const matches = values.filter(value => value.startsWith(prefix)).map(value => ({ value, label: value }));
      return matches.length ? matches : null;
    },
    async handler(args, context) {
      const parsed = /^(?:(network|socket)\s+)?(on|off)$/.exec(args.trim());
      if (!parsed) {
        context.ui.notify("Usage: /selective-sandbox on|off; /selective-sandbox network on|off; /selective-sandbox socket on|off", "info");
        return;
      }
      const [, target, mode] = parsed;
      if (subagents.binding) {
        context.ui.notify("Sandbox switches are controlled by the owning parent session. Run /selective-sandbox there; this child was not changed.", "warning");
        return;
      }
      if (!await changeSwitch(target === "network" || target === "socket" ? target : "enabled", mode === "on", context)) return;
      if (target === "network" || target === "socket") {
        const scope = target === "network" ? "External IP network" : "Unix socket";
        const platformNote = target === "network" && process.platform !== "darwin"
          ? " Network isolation is supported only on macOS; this does not add Linux network isolation."
          : target === "socket" && process.platform === "linux"
            ? " Ubuntu's baseline leaves Unix sockets unrestricted." : "";
        context.ui.notify(mode === "off"
          ? `${scope} restrictions disabled for subsequent bash operations in this session and its native subagents; access is allowed. Filesystem restrictions are unchanged. Use /selective-sandbox ${target} on to enable restrictions.${platformNote}`
          : `${scope} restrictions enabled for subsequent bash operations in this session and its native subagents.${platformNote}${enabled ? "" : " Sandbox enforcement is still off; use /selective-sandbox on to enable it."}`,
          mode === "off" ? "warning" : "info");
        return;
      }
      context.ui.notify(enabled
        ? "Selective sandbox enabled for bash, write, and edit in this session and its native subagents."
        : "Selective sandbox disabled for bash, write, and edit in this session and its native subagents. Use /selective-sandbox on to enable it again.", enabled ? "info" : "warning");
    }
  });
  const grants = new SessionGrantStore();
  const hostGrants = new SessionHostCommandGrantStore();
  let project: ApprovalProject | undefined;
  let loadedConfig: ConfigLoadResult = { valid: true, config: DEFAULT_CONFIG };
  let writePolicy: WritePolicy = { allow: [], deny: [] };
  let gitWritePaths: GitWritePaths | undefined;
  let skillAuthority: SkillAuthority | undefined;
  let setup: Promise<void> | undefined;
  const ensureSetup = async (context?: unknown) => {
    if (subagents.bindingFailed) throw new Error("Child sandbox binding failed; execution is blocked.");
    setup ??= (async () => {
      const ctx = context as { cwd?: string } | undefined;
      cwd = ctx?.cwd ?? process.cwd();
      loadedConfig = subagents.binding?.config ?? await loadConfig(join(getAgentDir(), "pi-selective-sandbox", "config.json"));
      skillAuthority = await createSkillAuthority({
        cwd,
        trustedSkillPaths: loadedConfig.valid ? loadedConfig.config.skills?.trustedSkillPaths ?? [] : [],
        getCommands: () => pi.getCommands?.() ?? []
      });
      protectedRoot = await canonicalPath(subagents.binding?.protectedRoot ?? join(getAgentDir(), "pi-selective-sandbox", "approvals"));
      const resolved = await resolveWritePolicy({ cwd, config: loadedConfig.valid ? loadedConfig.config : {
        filesystem: { extraWritableRoots: [], disabledDefaultProfiles: [...DEFAULT_WRITE_PROFILES] }
      }, env: process.env });
      // Transport files and generated trusted extension code must remain
      // unwritable even after the user widens an ancestor (including /).
      writePolicy = { allow: resolved.allow, deny: [...resolved.deny, protectedRoot] };
      gitWritePaths = await resolveGitWritePaths(cwd, writePolicy);
      const identity = await resolveProjectIdentityInfo(cwd);
      if (identity) {
        const projectGrants = new ProjectGrantStore(join(getAgentDir(), "pi-selective-sandbox", "project-grants.json"));
        const projectHostGrants = new ProjectHostCommandGrantStore(join(getAgentDir(), "pi-selective-sandbox", "host-command-grants.json"));
        // Identity is fixed at setup; persistent approvals are read per lookup,
        // including changes made later by other sessions and native children.
        project = { ...identity, grants: projectGrants, hostGrants: projectHostGrants };
      }
    })();
    await setup;
  };
  const approvalContext = (context: ApprovalUI & { cwd?: string }) => subagents.binding && !context.hasUI
    ? bridgeApprovalContext(context, subagents.binding.bridge, { diagnostics }) : context;
  let bashShutdown = new AbortController();
  pi.on("session_start", async (_event, context) => {
    if (bashShutdown.signal.aborted) bashShutdown = new AbortController();
    sessionAudit?.start();
    await ensureSetup(context);
    await subagents.start(context, loadedConfig, protectedRoot, { enabled, ...restrictions });
    await subagents.readSwitches();
  });
  pi.on("tool_call", event => {
    const safeActions = new Set(["list", "status", "guide", "models", "cost", "doctor", "stop", "interrupt", "steer", "debug.run"]);
    if (event.toolName === "subagent" && subagents.unavailable && !safeActions.has(String(event.input?.action ?? ""))) {
      return { block: true, reason: "Subagent sandbox integration is unavailable; no child was launched." };
    }
  });
  pi.on("tool_result", event => {
    if (sessionAudit?.active && diagnostics && ["bash", "write", "edit"].includes(event.toolName)) {
      return { details: withSessionAuditLink({ details: event.details }, diagnostics.originId, diagnostics.token("call", event.toolCallId)).details };
    }
  });
  let runtime: AnthropicSandboxRuntime | undefined;
  let sandboxUnavailableMessage: string | undefined;
  let initialization: Promise<void> | undefined;
  const ensureRuntime = async () => {
    initialization ??= AnthropicSandboxRuntime.initialize({ cwd, writePolicy, commandNamespace,
      allowLocalBinding: loadedConfig.valid && (loadedConfig.config.network?.allowLocalBinding ?? true),
      allowedDomains: loadedConfig.valid ? resolveNetworkDomains(loadedConfig.config.network) : []
    }).then(value => {
      runtime = value;
      monitorDisabled = process.platform === "darwin" && value.logMonitorEnabled === false;
    });
    try { await initialization; } catch (error) {
      runtime = undefined;
      sandboxUnavailableMessage = sandboxInitializationError(error);
      if (process.platform === "darwin" && error instanceof SandboxInitializationFailure) monitorDisabled = error.logMonitorEnabled === false;
    }
  };
  const operationSwitches = async (context?: unknown): Promise<SandboxSwitches> => {
    await ensureSetup(context);
    return await subagents.readSwitches() ?? { enabled, ...restrictions };
  };
  const canUseSandbox = (context?: unknown) => {
    if (!monitorDisabled) return true;
    if (!monitorWarningShown) { warnMonitorDisabled(context); monitorWarningShown = true; }
    return false; // SDK fallback is local, never published to children or siblings.
  };
  const isEnabled = async (context?: unknown) => {
    if (!(await operationSwitches(context)).enabled) return false;
    if (process.platform === "darwin") await ensureRuntime();
    return canUseSandbox(context);
  };
  pi.on("session_shutdown", async () => {
    sessionAudit?.close(); // Late selector callbacks must not enter a replacement session.
    bashShutdown.abort();
    try { await subagents.close(); } finally { await runtime?.dispose(); void diagnosticFile?.close(); }
  });
  const localBash = createBashTool(cwd);
  pi.registerTool({
    ...localBash,
    parameters: Type.Object({
      ...localBash.parameters.properties,
      retryOnSandboxDenial: Type.Optional(Type.Boolean({ description: "Allow approval/retry after a correlated sandbox denial (default true). Set false when repeating the entire command is inappropriate. The command may run again and repeat side effects. A matching saved Host Grant starts on the host independently of this flag." }))
    }),
    description: localBash.description + " Nonzero exits are not diagnosed as sandbox failures. Correlated denials can trigger approval by default; set retryOnSandboxDenial false to return without approval or replay. Approval may repeat the entire command.",
    promptGuidelines: [
      "For bash, inspect the command exit code and output separately from observed sandbox denials; correlation does not establish why a command exited.",
      "Set bash retryOnSandboxDenial to false when repeating the whole command would be inappropriate, including normal pending states. Approval does not establish causality and a retry may repeat earlier side effects."
    ],
    async execute(id, params, signal, onUpdate, context) {
      const operationSignal = signal ? AbortSignal.any([signal, bashShutdown.signal]) : bashShutdown.signal;
      const retryOnSandboxDenial = params.retryOnSandboxDenial === undefined || params.retryOnSandboxDenial === true;
      const operationRestrictions = await operationSwitches(context);
      if (!operationRestrictions.enabled) {
        const hostBash = createBashTool(cwd, { operations: { exec: runCommand } });
        return executeRedactedBash(hostBash, id, params, operationSignal, onUpdate);
      }
      let execution: ExecutionResult | undefined;
      const sandboxedBash = createBashTool(cwd, {
        operations: {
          async exec(command, commandCwd, options) {
            const sessionId = context.sessionManager?.getSessionId();
            let identity: Promise<CommandIdentity | undefined> | undefined;
            const commandIdentity = () => identity ??= realpath(commandCwd)
              .then(cwd => ({ shellCommand: command, cwd, executionMode: "shell" as const }), () => undefined);
            const runner: CommandRunner = {
              runSandbox: (wrapped, onTrace) => onTrace
                ? runTracedSandbox(wrapped, commandCwd, redactBashStreams(options), onTrace)
                : runCommand(wrapped, commandCwd, options),
              runHost: (raw, approvedCwd) => runCommand(raw, commandCwd, options, approvedCwd)
            };
            const executor = new SelectiveSandboxExecutor({
              signal: options.signal,
              resolveHostGrant: async trace => {
                const storedProject = project;
                if (!storedProject?.hostGrants && !sessionId) return;
                const command = await commandIdentity();
                if (!command) return;
                const audit = trace && diagnostics ? { trace, diagnostics } : undefined;
                const projectHosts = storedProject?.hostGrants;
                if (projectHosts && await auditGrantLookup(audit, "host", "project",
                  () => projectHosts.covers(storedProject.projectId, command, storedProject.gitProjectId))) return command;
                if (sessionId && await auditGrantLookup(audit, "host", "session", () => hostGrants.covers(sessionId, command))) return command;
              },
              prepareRuntime: async () => {
                await ensureRuntime();
                if (!canUseSandbox(context)) return "host";
                return runtime && withNetworkRestrictions(runtime, operationRestrictions);
              },
              cwd: commandCwd,
              sandboxUnavailableMessage: error => sandboxUnavailableMessage ?? sandboxInitializationError(error),
              runner,
              policy: new CapabilityPolicy([], "ask"),
              approvals: createApprovalProvider(approvalContext({ ...context, signal: options.signal }), grants, project, hostGrants, gitWritePaths, diagnostics),
              diagnostics,
              diagnosticActor: subagents.binding ? "child" : "parent",
              skills: skillAuthority,
              trustedHelpersAutoApprove: true,
              getSandboxCapabilities: async trace => {
                const sessionCapabilities = sessionId ? grants.capabilities(sessionId) : [];
                if (trace) diagnostics?.emit(trace, { event: "grant.load", authority: "resource", duration: "session", outcome: sessionId ? "success" : "skipped", scopes: diagnostics.scopes(sessionCapabilities) });
                const projectCapabilities = project ? await project.grants.capabilities(project.projectId) : [];
                if (trace) diagnostics?.emit(trace, { event: "grant.load", authority: "resource", duration: "project", outcome: project ? "success" : "skipped", scopes: diagnostics.scopes(projectCapabilities), project: project ? diagnostics.token("project", project.projectId) : undefined });
                return [...sessionCapabilities, ...projectCapabilities];
              },
              canonicalizeCapabilities: capabilities => prepareBashWriteScopes(capabilities, command, commandCwd, writePolicy, gitWritePaths),
              commandIdentity,
              onStatus: marker => emitSandboxStatus(marker, options.onData),
              onDiagnostic: details => debug("%s", details),
              onDenialReport: report => emitSandboxStatus(report, options.onData),
              redactor: { redact: text => redact_text(text).redacted }
            });
            const output = await executor.execute(command, id, "bash", { retryOnSandboxDenial });
            execution = output;
            emitExecutorOutput(output, options.onData);
            return { exitCode: output.exitCode };
          }
        }
      });
      const output = await executeRedactedBash(sandboxedBash, id, params, operationSignal, onUpdate);
      // Preserve Pi's output/error/structured exit data. Only closed observation
      // facts go in details; no new raw scope, message or command persistence.
      return execution ? { ...output, details: { ...output.details, selectiveSandbox: {
        disposition: execution.disposition, denialObserved: execution.violations.length > 0,
        retryNotRequested: execution.retryNotRequested === true
      } } } : output;
    }
  });
  const approvalProvider = (context: unknown, signal?: AbortSignal) => createApprovalProvider(approvalContext({ ...context as ApprovalUI & { cwd?: string }, signal }), grants, project, hostGrants, gitWritePaths, diagnostics);
  const mutationOptions = { cwd, writePolicy: () => writePolicy, approvals: approvalProvider, isEnabled };
  pi.registerTool(await createBoundaryAwareWriteTool(mutationOptions) as never);
  pi.registerTool(await createBoundaryAwareEditTool(mutationOptions) as never);
  if (isLocalMacOS()) {
    pi.registerTool(createMacOSTestTool(async (id, commandCwd, command, signal, onUpdate) => {
      const hostTests = createBashTool(commandCwd, {
        operations: { exec: runCommand }
      });
      return executeRedactedBash(hostTests, id, { command, timeout: 300 }, signal, onUpdate);
    }));
  }
}

export function emitExecutorOutput(output: Pick<CommandResult, "stdout" | "stderr">, onData: (chunk: Buffer) => void): void {
  if (output.stdout) onData(Buffer.from(output.stdout));
  if (output.stderr) onData(Buffer.from(output.stderr));
}

export function emitSandboxStatus(marker: string, onData: (chunk: Buffer) => void): void {
  onData(Buffer.from(`\n${marker}\n`));
}
