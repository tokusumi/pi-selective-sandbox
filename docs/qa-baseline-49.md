# Quality assurance baseline for issue 49

## Revision and scope

This audit covers [main at d83dbf0](https://github.com/tokusumi/pi-selective-sandbox/commit/d83dbf0caef5de35a2d48c302f6e444b2569ffb9).
The local source tree was `ae50b75dbe64885530b3935927a856da82770171`.
GitHub reports no file changes between the tested head of [PR 48](https://github.com/tokusumi/pi-selective-sandbox/pull/48)
and the merge commit. This audit changes documentation only. The production
contracts are in [SPEC.md](../SPEC.md).

PR 48 deliberately changed authorization routing. A matching saved Host Grant
starts one host execution before sandbox setup. A post-denial retry requires
confirmation. Older PRs describing sandbox-first host grants or a different
default retry intent are historical evidence.

## Baseline measurements

| Environment | Registered | Passed | Failed | Skipped | Node test time |
| --- | ---: | ---: | ---: | ---: | ---: |
| GitHub Ubuntu, PR 48 head | 429 | 410 | 0 | 19 | 22.69 s |
| GitHub macOS, PR 48 head | 429 | 429 | 0 | 0 | 41.07 s |

Both jobs also passed type checking on Node 24.22.3. Times are Node's reported
suite durations for [Ubuntu](https://github.com/tokusumi/pi-selective-sandbox/actions/runs/47799208804/job/146560626382)
and [macOS](https://github.com/tokusumi/pi-selective-sandbox/actions/runs/47799208804/job/146560625807).
Ubuntu's skips were the macOS-only cases. The earlier restricted-workspace
`npm test` reported 40 passing and 11 failing **files**. It is a different
execution boundary and denominator. Its failures included restricted ptrace,
loopback `EPERM`, and empty output from Node subprocesses.

The pinned source has 37 production TypeScript files at the top level of
`src/`, totaling 4,004 physical lines, and 51 test entry files under
`src/test/`. The pre-PR-48 tree `c3303f0` had 3,827 production lines under the
same rule and 51 test entry files. The audit after-state is identical to the
pinned baseline in production LOC, test entries, and authority decisions.
Runtime comparisons for later implementation PRs should use the same OS and
suite with repeated samples.

The following disjoint **selected** cohorts were run in the restricted Linux
workspace. These counts describe the named files and do not partition all 429
CI cases. Use `node --test --test-isolation=none dist/test/<name>.test.js ...`
after building at the pinned revision.

| Boundary and test files | Pass | Fail | Skip | Time |
| --- | ---: | ---: | ---: | ---: |
| Executor and registered Bash fixture paths — `executor`, `bash-retry-intent`, `execution-transcript`, `retry-intent` | 61 | 0 | 0 | 1.01 s |
| Identity and persisted state, with real Git/process fixtures — `session-grants`, `project-grants`, `project-host-worktrees`, `project-grant-freshness` | 32 | 0 | 0 | 1.84 s |
| Child admission and bridge fixtures — `subagent-approval`, `subagent-support`, `subagent-sandbox` | 23 | 0 | 0 | 2.08 s |
| Selected macOS runtime boundary — `native-macos`, `macos-attempts`, `local-binding-profile` | 2 | 0 | 11 | 0.74 s |

## Contract-to-evidence map

| Contract and decision sites | Evidence and limits |
| --- | --- |
| SPEC §§4–5, 8–9. Bash route selection in `pi-extension.ts` and `executor.ts`. Initial saved Host Grant, exact identity, and cwd revalidation. | `bash-retry-intent` verifies launch counts and rejects a changed cwd with a mocked spawn. `project-host-worktrees` observes real Git worktree identities and a local host shell's cwd and environment. Directory contents can change after approval. |
| SPEC §5. Retry eligibility and cap in `executor.ts`, confirmation and scope in `escalation-approval.ts` and `widening-dialog.ts`. | Fixture assertions on runner and selector counts cover veto, limit, and cancellation. `macos-attempts` uses real processes for sequential denials, including a child-shaped call ID. It invokes the executor directly and checks output/counts. Its files are opened with empty appends, so a final-byte check could not distinguish skipped writes from successful opens. |
| SPEC §§4, 6, 10. Native exact-target preflight in `mutation-tools.ts` and the approval provider, Bash subtree coverage in `executor.ts` and the runtime. | `cross-surface-grants`, `resource-widening`, and `mutation-tools` verify exact native matching, scope selection, and deny precedence. Native policy checks and Bash coverage checks implement different semantics. Within Bash, candidate pruning and selection validation also serve different inputs. Keep them distinct pending a mutation-backed equivalence demonstration. |
| SPEC §§10, 18. Grant identity and freshness in both stores, atomic publication in `project-grant-storage.ts`, session ownership in the child approval flow. | `project-grant-freshness` observes persisted bytes and live subprocess lookups. Cancellation fixtures cover before/after publication for both grant types. The documented concurrent-writer contract allows lost updates. File integrity and lossless merging are separate properties. |
| SPEC §§11–12. OS enforcement and observation in the runtime adapter and observer. | `command-attribution` separates observation correlation from enforcement. `native-macos` and `network-sandbox` independently inspect fixture files or connection behavior with the real macOS runtime. Ubuntu CI exercises Linux SDK/observer paths. Linux IP isolation is outside the contract. |
| SPEC §18. Required child binding, switch validation and approval transport. | `subagent-support` and `subagent-approval` cover required extension wiring and real bridge file exchange using simulated choices. `macos-attempts` adds real OS behavior under a child-shaped ID. There is no single fixture here that launches the production Pi child and independently verifies an OS-denied effect, the parent response, and the resulting retry. |
| SPEC §§5, 15. Cancellation and results in the runner and executor. | `pi-extension` exercises real local shell timeout and abort with redacted partial output. Audit fixtures distinguish observed exit from unknown and confirmed non-start. They neither infer external effects from the audit nor exercise crash recovery as an implementation feature. |
| SPEC §13. Trusted Skill helper direct-host authority. | `skill-authority` and `trusted-skill-extension` verify explicit user trust and actual Pi loading. Same-name project skills and discovery alone do not inherit authority. The executor fixture checks that only pure invocations of canonical helpers qualify. These are authority and launch-selection tests. |
| SPEC §§2, 17–18. Global, network and socket switches and child propagation. | `network-switches` checks independent fields, per-call snapshots and unaffected native boundaries. `session-switches` checks cross-process publication and rejection of malformed, stale and unsafe records. `subagent-support` checks retained children and in-flight attempts. The real profile cases cover macOS network and socket behavior. Linux cases cover socket overrides and explicitly exclude IP isolation. |
| SPEC §15. Sandbox initialization and wrapping failures. | `executor` checks absent or failed initialization and wrap rejection, including zero host runs. `network-switches` checks fail-closed Linux initialization when strace is missing. Runner timeout and abort are separately tested in `pi-extension`. The macOS monitor-disabled route has its own explicit tests and contract. |
| SPEC §15. Explicit local macOS host-test authority. | `macos-test-tool` checks fresh exact-command and canonical-cwd approval on every invocation with a stub runner. Headless use, cancellation, invalid checkout and changed interpreter block launch. This tool is for interactive local macOS outside CI. A green CI suite verifies the fixture gate and the separately executed macOS conformance tests. |

## Authority decision inventory

**Baseline: 16 logical sites.** Count a policy gate once when it independently
admits or rejects an operation, changes its execution authority, or selects
which OS restriction applies. Count a gate even when it can only deny. Count
the global switch consumer once across Bash and native mutation tools. Count
network and socket consumers separately because either can change while the
other stays fixed. Group lookups, UI steps, persistence checks and immediate
revalidation under their owning gate unless they delegate to a different
authority. Exclude audit, redaction, test scaffolding, and routine error and
cancellation handling. This is a count of the public execution and approval
flows covered by the map, including child coordination. It does not count
individual allowlist entries, OS rules, Git path predicates, or internal
branches in the vendored SDK.

| ID | Decision | Pinned implementation anchor |
| --- | --- | --- |
| A01 | Owning session authorizes a switch update and publishes it before adopting it | [`changeSwitch`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/pi-extension.ts#L214) and [`publishSwitches`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/subagent-support.ts#L71) |
| A02 | Global enforcement switch selects sandbox/native preflight or explicitly disabled execution | [`Bash execute`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/pi-extension.ts#L378) and [`boundaryAwareTool`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/mutation-tools.ts#L36) |
| A03 | Network switch selects per-attempt network enforcement | [`withNetworkRestrictions`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/runtime-adapter.ts#L15) |
| A04 | Socket switch selects per-attempt socket enforcement | [`withNetworkRestrictions`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/runtime-adapter.ts#L15) |
| A05 | Parent integration authorizes a new child launch | [`tool_call handler`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/pi-extension.ts#L316) |
| A06 | Child binding and owner record admit a child operation and its switch snapshot | [`readSwitches`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/subagent-support.ts#L66) and [`readSandboxSwitches`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/session-switches.ts#L18) |
| A07 | Approval bridge accepts a selection only from the matching live request and parent | [`requestSelection`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/subagent-approval.ts#L159) |
| A08 | Matching saved Session or Project Host Grant authorizes initial host launch | [`resolveHostGrant`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/pi-extension.ts#L399) and [`execute`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/executor.ts#L81) |
| A09 | Trusted, active Skill helper authorizes direct host execution | [`findTrustedHelper`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/skills.ts#L59) and [`executor route`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/executor.ts#L88) |
| A10 | Explicit macOS monitor-disabled compatibility path selects host or bypasses native preflight | [`canUseSandbox`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/pi-extension.ts#L348) |
| A11 | Sandbox initialization and wrapping must succeed for sandbox execution | [`SelectiveSandboxExecutor.execute`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/executor.ts#L85) |
| A12 | Correlated denial, retry intent and escalation policy admit the approval/retry path | [`SelectiveSandboxExecutor.execute`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/executor.ts#L127) |
| A13 | Resource scope, duration, confirmation and required persistence authorize a widened sandbox retry | [`requestEscalationApproval`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/escalation-approval.ts#L64) |
| A14 | Separate exact-command confirmation and scope authorize host replay | [`requestHostApproval`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/escalation-approval.ts#L109) |
| A15 | Native boundary, exact saved Capability Grant or explicit approval permits a write/edit target | [`boundaryAwareTool`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/mutation-tools.ts#L29) and [`provider decide`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/pi-extension.ts#L123) |
| A16 | Local macOS test tool admits a fixed checkout/runner command after fresh interactive approval | [`createMacOSTestTool`](https://github.com/tokusumi/pi-selective-sandbox/blob/d83dbf0caef5de35a2d48c302f6e444b2569ffb9/src/macos-test-tool.ts#L54) |

The audit leaves the measured outcome at **16 → 16**. For a later PR, list IDs
added, removed, or merged and cite each changed decision. If an unchanged
decision moves, update its anchor without counting it twice.

- **Intentional repeated checks.** A08 and A14 each lead to cwd revalidation at
  launch. The earlier match or approval defines the authority and the later
  check verifies the actual launch target. A13 validates the proposed scope in
  the provider and the returned selection at the executor boundary. A16
  revalidates checkout and interpreter identity across the human confirmation.
- **Candidate duplicate.** Native and Bash call sites consume the same global
  switch under A02. Count them once and keep both anchors. Shared mechanics can
  be evaluated separately from authorization behavior.
- **Equivalence unresolved.** Bash candidate coverage in A12 and selected-scope
  validation in A13 accept different input sets. A15 uses exact-target grants
  and cannot inherit Bash subtree semantics. No consolidation follows from
  similar path predicates alone.

## Historical fixes and coverage lessons

| Sample | Root cause or policy change | Why a narrower test would miss it |
| --- | --- | --- |
| [#9](https://github.com/tokusumi/pi-selective-sandbox/pull/9), [#33](https://github.com/tokusumi/pi-selective-sandbox/pull/33) | Platform/runtime failures involving nested user namespaces and process-wide macOS SDK setup. | Generated policy checks skip kernel behavior and SDK initialization order. Keep a generated-policy test and an OS observation. |
| [#14](https://github.com/tokusumi/pi-selective-sandbox/pull/14), [#44](https://github.com/tokusumi/pi-selective-sandbox/pull/44) | Linked Git metadata and path identity. #44 intentionally changed Project reuse across matching worktree coordinates. | Root-only fixtures miss linked metadata and cwd distinctions. Test positive reuse and a neighboring negative coordinate with real Git. |
| [#24](https://github.com/tokusumi/pi-selective-sandbox/pull/24), [#37](https://github.com/tokusumi/pi-selective-sandbox/pull/37) | Child context crossed a process boundary. Startup-only grant caching missed live updates. | One extension instance with static state cannot expose stale cross-process data. Cover live transitions separately from child-to-OS integration. |
| [#42](https://github.com/tokusumi/pi-selective-sandbox/pull/42), [#46](https://github.com/tokusumi/pi-selective-sandbox/pull/46), [#48](https://github.com/tokusumi/pi-selective-sandbox/pull/48) | #42 and #48 changed retry policy. #46 fixed runner exceptions being reported as sandbox unavailability. | A success/failure signal alone cannot distinguish result delivery, cancellation, or retry eligibility. Preserve observable exits, launches and side effects as separate assertions. |

These are selected PR descriptions and current source observations. The coverage
lessons are inferences about test boundaries. They are not assertions that a
particular historical test file was absent.

## Detection checks

Built at the pinned tree. Copied `dist/` and `package.json` to a temporary
directory with a link to the installed dependencies. For each row, first ran
the selected test against the original copy, then changed one guard in emitted
JavaScript and ran the same test again. The temporary copy was discarded.

| Temporary alteration | Test file and name pattern | Control | Altered |
| --- | --- | ---: | ---: |
| `executor.js`: replace `if (!retryRequested) {` with `if (false) {` | `bash-retry-intent` / `registered bash permits explicit retry opt-out` | 1 passed | 1 failed |
| `local-command-runner.js`: replace `if (currentCwd !== approvedCwd)` with `if (false)` | `bash-retry-intent` / `host launch stops if the cwd alias changes` | 2 passed | 2 failed |
| `project-grant-storage.js`: replace `if (forUpdate && error.code !== "ENOENT")` with `if (false)` | `project-grant-freshness` / `an unreadable merge base preserves existing grants` | 2 passed | 2 failed |

Run each control and alteration with
`node --test --test-isolation=none --test-name-pattern='<pattern>' <copied-test-file>`.
All three controls exited 0 and all three altered runs exited 1 with the
selected test failures. The checks cover three representative guards with
controlled fixtures. They do not measure all OS or SDK regressions.

## Prioritized follow-up work

1. **P1 — Close the native-child integration gap.** Extend an existing real-OS
   suite with a production Pi child, the required binding and a deterministic
   parent choice. Independently inspect fixture bytes after denial, confirmation
   and retry, and count launches. Keep a denied sibling and session ownership
   assertion. Start with one platform and report the other as unverified until
   the same boundary is exercised there.
2. **P2 — Strengthen the existing sequential-denial oracle.** Update
   `macos-attempts` to write distinct fixture markers and verify pre-approval
   bytes and final bytes, including an intentionally repeated allowed prefix.
   Maintain existing attempt counts. This can strengthen detection within the
   current case count.
3. **P2 — Compare overlapping base cases before removing any.** Executor and
   transcript suites both cover success and ordinary failure, but exercise
   different outputs. First test mutations against each suite in isolation.
   Preserve the smallest set that detects missing approval gates and preserves
   the Pi-visible output and status markers. Use built-in table-driven tests
   for a small Grant lifecycle sequence before considering a property framework.
4. **P3 — Measure representative workload friction.** Reuse the matched-grant,
   sequential-denial and cancel fixtures. Record launches, confirmations,
   completion and elapsed time, then compare repeated runs per OS. Aggregate
   counts locally and exclude command text, paths and secrets. CI wall timing
   alone cannot establish interactive overhead.

This audit closes the baseline phase. The implementation candidates require
separate evidence and review. Issue 49 remains open for that work.

## Executor and transcript overlap follow-up

Compared the ordinary-failure and success cases on main at `ceadc24`,
after the native-child and sequential-effects follow-ups. Built once, copied
`dist/` and the package manifest to a temporary directory, and linked the
installed dependencies. Ran each suite independently using the same Node test
runner and name filters. Each alteration below applied to a fresh copy of
`dist/executor.js` and was discarded after the experiment.

| Alteration | Executor cases before | Transcript cases before | Detection after consolidation |
| --- | ---: | ---: | --- |
| Observe violations even when the attempt exits zero | 1 failure | 1 failure | Transcript |
| Skip violation observation for exit 126 | 1 failure | 0 failures | Executor |
| Emit a status marker before returning a successful attempt | 0 failures | 1 failure | Transcript |
| Emit a status marker on a nonzero exit without denials | 6 failures | 1 failure | Executor |
| Return exit zero for a nonzero exit without denials | 6 failures | 1 failure | Executor |

To reproduce, in the temporary copy make each change separately and run
`node --test --test-isolation=none --test-name-pattern='<pattern>' <copied-test-file>`.
For `executor.test.js`, use
`ordinary failure stays unchanged|sandbox success is returned`. For
`execution-transcript.test.js`, use
`ordinary sandbox failure has no markers|normal sandbox success has no markers`.
Repeat with the revised tests using the same filters.

The unaltered control went from 9 to 7 passing cases. All five alterations
still failed at least one retained case. Keep the executor's ordinary-failure
matrix because it checks the output, observation and cleanup across exit
codes. Keep the transcript success case because it checks streamed output,
status markers and approval ordering, with separate assertions for sandbox
and host launch counts. The actual registered Bash and OS tests stay in place.
Production LOC and the 16 authority decisions are unchanged. This experiment
supports removing two cases. It does not establish a suite runtime improvement.
