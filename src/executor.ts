import { CommandInterrupted, CommandNotStarted, MAX_SANDBOX_RETRIES } from "./types.js";
import { ApprovalDiagnostics, type ApprovalTrace } from "./approval-diagnostics.js";
import { createHash, randomUUID } from "node:crypto";
import { validateWideningSelection } from "./resource-selection.js";
import { pathContains } from "./git-write-paths.js";
import { realpath } from "node:fs/promises";
import { findTrustedHelper } from "./skills.js";
import { canonicalNetworkEndpoint } from "./network-policy.js";
import { networkDiagnostics } from "./network-diagnostics.js";
import { sandboxDenialReport, renderSandboxDenialReport, type DenialExplanationContext } from "./denial-explanation.js";
import type { ApprovalProvider, Capability, CommandResult, CommandRunner, CommandIdentity, EscalationPolicy, ExecutionResult, Redactor, SandboxObservationDiagnostic, SandboxRuntime, SkillAuthority, WideningUnavailableReason, SandboxExecutionOptions } from "./types.js";

export type SelectiveSandboxOptions = {
  diagnostics?: ApprovalDiagnostics;
  diagnosticActor?: "parent" | "child";
  runtime?: SandboxRuntime;
  prepareRuntime?: () => Promise<SandboxRuntime | "host" | undefined>;
  resolveHostGrant?: (trace?: ApprovalTrace) => Promise<CommandIdentity | undefined>;
  signal?: AbortSignal;
  cwd?: string;
  sandboxUnavailableMessage?: string | ((error?: unknown) => string);
  runner: CommandRunner;
  policy: EscalationPolicy;
  approvals?: ApprovalProvider;
  skills?: SkillAuthority;
  redactor?: Redactor;
  onStatus?: (marker: string) => void;
  onDiagnostic?: (details: string) => void;
  onDenialReport?: (report: string) => void;
  trustedHelpersAutoApprove?: boolean;
  getSandboxCapabilities?: (trace?: ApprovalTrace) => Promise<readonly Capability[]>;
  canonicalizeCapabilities?: (capabilities: readonly Capability[]) => Promise<readonly Capability[] | undefined>;
  commandIdentity?: (command: string) => Promise<CommandIdentity | undefined>;
};
const digest = (v: string) => createHash("sha256").update(v).digest("hex");
const redact = (r: CommandResult, redactor?: Redactor): CommandResult => !redactor ? r : { ...r, stdout: redactor.redact(r.stdout), stderr: redactor.redact(r.stderr) };

export class SelectiveSandboxExecutor {
  constructor(private readonly options: SelectiveSandboxOptions) {}

  async execute(command: string, toolCallId: string, toolName = "bash", options: SandboxExecutionOptions = {}): Promise<ExecutionResult> {
    const retryRequested = options.retryOnSandboxDenial === true;
    const { runner, policy, approvals, skills, signal } = this.options;
    const diagnostics = this.options.diagnostics;
    const initialTrace: ApprovalTrace | undefined = diagnostics ? { originId: diagnostics.originId, operationId: randomUUID(), requestId: randomUUID(), attempt: 0,
      actor: this.options.diagnosticActor ?? "parent", tool: "bash", callId: diagnostics.token("call", toolCallId) } : undefined;
    let currentTrace = initialTrace;
    const complete = (output: ExecutionResult) => {
      if (currentTrace) diagnostics!.emit(currentTrace, { event: "operation.end", execution: output.disposition === "host" ? "host" : "sandbox",
        disposition: output.disposition, exitCode: output.exitCode, outcome: output.exitCode === 0 ? "success" : "error" });
      return output;
    };
    const checkCancelled = () => { if (signal?.aborted) throw new CommandNotStarted("aborted"); };
    const runAttempt = async (execution: "sandbox" | "host", launch: () => Promise<CommandResult>) => {
      const trace = currentTrace;
      try {
        checkCancelled();
        const result = await launch();
        if (trace) diagnostics!.emit(trace, { event: "attempt.result", execution, exitCode: result.exitCode,
          outcome: result.exitCode === 0 ? "success" : "error" });
        return result;
      } catch (error) {
        if (trace) {
          const exitCode = error instanceof CommandInterrupted ? error.exitCode : null;
          diagnostics!.emit(trace, { event: "attempt.result", execution, outcome: "error",
            ...(exitCode === null
              ? { processOutcome: error instanceof CommandNotStarted ? "not-started" : "unknown" }
              : { exitCode }) });
          diagnostics!.emit(trace, { event: "operation.end", execution, disposition: execution, outcome: "error" });
        }
        throw error;
      }
    };
    const runHost = async (violations: ExecutionResult["violations"], replay = false, approvedCwd?: string) => {
      if (replay && currentTrace) currentTrace = { ...currentTrace, attempt: currentTrace.attempt + 1 };
      const result = await runAttempt("host", () => runner.runHost(command, approvedCwd));
      if (replay) this.status(`replay exit=${result.exitCode}`);
      return complete(this.finish(result, "host", violations));
    };
    checkCancelled();
    const hostGrant = await this.options.resolveHostGrant?.(initialTrace);
    if (hostGrant) return runHost([], false, hostGrant.cwd);
    const capabilities = await this.options.getSandboxCapabilities?.(initialTrace) ?? [];
    checkCancelled();
    const runtime = this.options.prepareRuntime ? await this.options.prepareRuntime() : this.options.runtime;
    if (runtime === "host") return runHost([]);
    if (!runtime) return complete(this.unavailable());
    if (skills && this.options.trustedHelpersAutoApprove && await findTrustedHelper(command, skills, this.options.cwd)) return runHost([]);
    const granted = capabilities.filter(capability => capability.kind !== "network" || runtime.supportsNetworkWidening);
    let lastTargets = new Set<string>();
    let sandboxRetries = 0;
    let priorViolations: readonly Capability[] = [];
    for (;;) {
      checkCancelled();
      const commandId = sandboxRetries === 0 ? toolCallId : `${toolCallId}:widened:${sandboxRetries}`;
      const trace = initialTrace && sandboxRetries > 0
        ? { ...initialTrace, requestId: randomUUID(), attempt: sandboxRetries }
        : initialTrace;
      currentTrace = trace;
      let wrapped: string;
      try { wrapped = await runtime.wrap(command, { commandId, commandText: command, cwd: this.options.cwd, extraCapabilities: granted }); }
      catch (error) { await runtime.forgetCommand?.(commandId); return complete(this.unavailable(error)); }
      let attempt: CommandResult;
      let observed;
      let observationDiagnostic: SandboxObservationDiagnostic | undefined;
      try {
        attempt = await runAttempt("sandbox", () => runner.runSandbox(wrapped, runtime.traceSinkForCommand?.(commandId)));
        if (sandboxRetries > 0) this.status(`retry exit=${attempt.exitCode}`);
        if (attempt.exitCode !== 0) {
          observed = await runtime.getViolationsForCommand(commandId);
          observationDiagnostic = runtime.getObservationDiagnostic?.(commandId);
        }
      } finally { await runtime.forgetCommand?.(commandId); }
      if (!observed) return complete(this.finish(attempt, "sandbox", priorViolations));
      if (observed.length === 0) {
        this.explainDenials(observed, { attempt: sandboxRetries, supportsNetworkWidening: runtime.supportsNetworkWidening === true, candidates: [], granted, observation: observationDiagnostic });
        if (observationDiagnostic) {
          this.options.onDiagnostic?.(this.options.redactor?.redact(observationDiagnostic.details) ?? observationDiagnostic.details);
          if (observationDiagnostic.warning) {
            this.status("observation-unavailable");
            attempt = { ...attempt, stderr: `${attempt.stderr}${attempt.stderr.endsWith("\n") || !attempt.stderr ? "" : "\n"}${observationDiagnostic.warning}\n` };
          }
        }
        return complete(this.finish(attempt, "sandbox", priorViolations));
      }
      const targetIds = diagnostics?.scopes(observed) ?? [];
      const currentTargets = new Set(targetIds.map(target => target.id));
      const repeated = [...currentTargets].filter(id => lastTargets.has(id)).length;
      const relation = lastTargets.size === 0 ? "first" : repeated === currentTargets.size && currentTargets.size === lastTargets.size ? "same" : repeated === 0 ? "new" : "mixed";
      if (trace) diagnostics!.emit(trace, { event: "attempt.denial", observed: targetIds, relation,
        network: networkDiagnostics(observed, resource => diagnostics!.token("scope", `network\0${resource}`)) });
      lastTargets = currentTargets;
      // A nonzero exit and correlated denial do not establish that replay is
      // useful. Return the command result unless THIS invocation requested it.
      // Gate before scope preparation and retry approval.
      if (!retryRequested) {
        this.explainDenials(observed, { attempt: sandboxRetries, supportsNetworkWidening: runtime.supportsNetworkWidening === true,
          candidates: [], granted, observation: observationDiagnostic, retryNotRequested: true });
        if (trace) diagnostics!.emit(trace, { event: "retry", reason: "not-requested", outcome: "skipped", relation });
        this.status("denial-observed retry-not-requested");
        return complete({ ...this.finish(attempt, "sandbox", observed), retryNotRequested: true });
      }
      const writeCandidates = observed.filter(violation => violation.kind === "filesystem.write");
      const prepared = writeCandidates.length ? await (this.options.canonicalizeCapabilities?.(writeCandidates) ?? writeCandidates) : [];
      const wideningBlocked = prepared === undefined;
      const networkCandidates: Capability[] = runtime.supportsNetworkWidening ? observed.flatMap(violation => {
        const resource = violation.kind === "network" ? canonicalNetworkEndpoint(violation.resource) : undefined;
        return resource ? [{ kind: "network" as const, resource }] : [];
      }) : [];
      const covered = (candidate: Capability) => granted.some(capability => capability.kind === candidate.kind
        && (capability.kind === "filesystem.write" ? pathContains(capability.resource, candidate.resource) : capability.resource === candidate.resource));
      const candidates = [...(prepared ?? []), ...networkCandidates];
      const additionalCaps = wideningBlocked ? [] : [...new Map(candidates.map(candidate => [`${candidate.kind}\0${candidate.resource}`, candidate])).values()]
        .filter(candidate => !covered(candidate));
      const caps = sandboxRetries >= MAX_SANDBOX_RETRIES ? [] : additionalCaps;
      const uncovered = observed.filter(violation => !covered(violation));
      this.explainDenials(observed, { attempt: sandboxRetries, supportsNetworkWidening: runtime.supportsNetworkWidening === true, candidates: caps, granted, observation: observationDiagnostic, writeScopePreparationRejected: wideningBlocked });
      if (trace) for (const candidate of candidates) diagnostics!.emit(trace, { event: "coverage", authority: "resource", outcome: covered(candidate) ? "hit" : "miss", scopes: diagnostics!.scopes([candidate]) });
      // Covered telemetry cannot make another retry useful. Unsupported
      // network/read denials can still offer exact-command host replay.
      if (!wideningBlocked && additionalCaps.length === 0 && (uncovered.length === 0 || uncovered.every(violation => violation.kind === "filesystem.write"))) {
        if (trace) diagnostics!.emit(trace, { event: "retry", reason: "covered", outcome: "skipped", relation });
        return complete(this.finish(attempt, "sandbox", observed));
      }
      const violations = uncovered.length > 0 ? uncovered : observed;
      if (policy.decide(violations, { command, toolCallId }) === "deny" || !approvals) {
        if (trace) diagnostics!.emit(trace, { event: "retry", reason: "policy", outcome: "skipped", relation });
        return complete(this.finish(attempt, "denied", violations));
      }
      const commandIdentity = await (this.options.commandIdentity ?? (async shellCommand => { try { return { shellCommand, cwd: await realpath(process.cwd()), executionMode: "shell" }; } catch { return undefined; } }))(command);
      const wideningUnavailableReasons: WideningUnavailableReason[] = [];
      if (caps.length === 0) {
        if (sandboxRetries >= MAX_SANDBOX_RETRIES) wideningUnavailableReasons.push("sandbox-retry-limit");
        else if (wideningBlocked) wideningUnavailableReasons.push("filesystem-write-scope-unavailable");
        else {
          if (violations.some(violation => violation.kind === "filesystem.read")) wideningUnavailableReasons.push("filesystem-read-unsupported");
          if (violations.some(violation => violation.kind === "network")) {
            if (!runtime.supportsNetworkWidening) wideningUnavailableReasons.push("network-runtime-unsupported");
            else if (violations.some(violation => violation.kind === "network" && !canonicalNetworkEndpoint(violation.resource))) wideningUnavailableReasons.push("network-target-unavailable");
          }
          if (wideningUnavailableReasons.length === 0) wideningUnavailableReasons.push("no-additional-scope");
        }
      }
      checkCancelled();
      this.status(`approval-required ${violations[0].kind}`);
      // Keep all observed targets for diagnostics: even a stored write grant
      // cannot override a deny root that suppressed the resource candidates.
      const response = await approvals.request({
        diagnosticContext: trace && { operationId: trace.operationId, attempt: trace.attempt, requestId: trace.requestId },
        kind: "escalation", toolCallId, toolName, inputDigest: digest(command), command, commandIdentity,
        capabilities: caps, observedCapabilities: observed, wideningUnavailableReasons,
        replayWarning: true, sessionGrantEligible: true, projectGrantEligible: true
      });
      checkCancelled();
      const decision = typeof response === "string" ? response : response.decision;
      if (decision === "host-allow-once" || decision === "host-allow-session" || decision === "host-allow-project") {
        if (trace) diagnostics!.emit(trace, { event: "retry", reason: "host", authority: "host", outcome: "allow", relation });
        this.status("approved host-replay");
        return runHost(violations, true, commandIdentity?.cwd);
      }
      const selected = typeof response === "string" ? caps : response.capabilities;
      if (decision === "deny" || caps.length === 0 || (typeof response !== "string" && !await validateWideningSelection(caps, selected))) {
        if (trace) diagnostics!.emit(trace, { event: "retry", outcome: "deny", relation });
        this.status("approval-denied"); return complete(this.finish(attempt, "denied", violations));
      }
      if (trace) diagnostics!.emit(trace, { event: "retry", reason: "widen", authority: "resource", outcome: "allow", relation, scopes: diagnostics!.scopes(selected) });
      this.status("approved widen retry");
      granted.push(...selected);
      priorViolations = violations;
      sandboxRetries++;
    }
  }
  private explainDenials(violations: readonly import("./types.js").SandboxViolation[], context: DenialExplanationContext): void {
    if (!this.options.onDenialReport) return;
    try {
      const report = sandboxDenialReport(violations, context);
      if (report) {
        const text = renderSandboxDenialReport(report);
        this.options.onDenialReport(this.options.redactor?.redact(text) ?? text);
      }
    } catch { /* Diagnostics cannot grant authority or change execution/approval decisions. */ }
  }
  private status(value: string): void { this.options.onStatus?.(`<sandbox: ${value}>`); }
  private unavailable(error?: unknown): ExecutionResult {
    const configured = this.options.sandboxUnavailableMessage;
    const message = typeof configured === "function" ? configured(error) : configured;
    return this.finish({ exitCode: 126, stdout: "", stderr: message ?? "Sandbox unavailable; host execution was not attempted." }, "sandbox-unavailable", []);
  }
  private finish(result: CommandResult, disposition: ExecutionResult["disposition"], violations: ExecutionResult["violations"]): ExecutionResult { return { ...redact(result, this.options.redactor), disposition, violations }; }
}
