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

Treat the decision sites above as the inventory for before/after comparison.
Further consolidation should state which site disappears and which boundary
assertion still detects a contract violation.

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
