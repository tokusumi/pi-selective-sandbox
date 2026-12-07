# pi-selective-sandbox specification

This document is the canonical behavioral and security contract for
`pi-selective-sandbox`. README.md is a concise user guide; when the two differ,
this specification governs the intended behavior.

## 1. Principles

- Sandbox by default. Escalate by exception.
- Sandbox success never requires approval.
- Ordinary command failure never implies escalation.
- Sandbox unavailability never grants host authority.
- An approval grants only the authority described by its grant type and scope.
- Platform-specific isolation properties must be documented and deterministic.

## 2. Execution surfaces

The extension replaces Pi's `bash`, `write`, and `edit` tools.

Sandbox enforcement starts enabled. The user command `/selective-sandbox off`
explicitly disables enforcement for all three tools until extensions are reloaded
with Pi's `/reload` command, Pi restarts, or the user runs `/selective-sandbox on`.
While disabled, bash executes directly on the host with output
redaction, and native write/edit skip boundary checks and approvals. This mode
is not a grant and is not saved in configuration/grant stores. Temporary switch
state is published to the owning parent's private session transport for its native
children, then removed on normal shutdown/reload. Missing or unsupported arguments display
usage without changing the mode. The sandbox-first and fail-closed contracts
below apply while enforcement is enabled.

The user may independently run `/selective-sandbox network off|on` and
`/selective-sandbox socket off|on`. Here `off` temporarily disables the named
restriction, **not** communication. Network restrictions start on and Unix-socket
restrictions start off; component `on` enables the platform's available restriction
rather than denying all communication. Missing,
extra or unsupported arguments show usage without changing any switch. Argument
completion includes both component forms and the global on/off forms.

- macOS `network off` allows all IP bind/inbound/outbound traffic (TCP/UDP,
  DNS, private/LAN destinations and all-interface listeners), without the
  extension's proxy/allowlist. It does not emit unrestricted `network*` rules,
  open Unix sockets, or broaden Mach lookup. Inherited user proxy settings are
  preserved; sandbox proxy credentials, Git proxy overrides and the Java proxy
  agent are not injected. Network endpoint widening is unavailable for that
  operation because endpoint grants no longer constrain IP access.
- `socket off` permits all Unix-domain sockets, independently of IP filtering
  and exact Mach-service permissions. Filesystem rules still apply to direct
  file access, including creation of socket directory entries. Existing host
  services/relays are trusted boundaries and may confer filesystem, credential,
  network or host-execution authority beyond those direct rules.
- Linux network isolation is still unsupported; `network on` adds no isolation.
  Ubuntu's Unix sockets remain unrestricted even with `socket on`. Other Linux
  restores its existing Unix-socket isolation when the switch is on.
- All three switches follow the owning parent across new, running, retained and
  nested local native children. Parent updates are serialized and atomically
  published before acknowledging success. Bound child commands do not modify
  local or shared state; they direct the user to the owning parent. Other root
  sessions remain independent. Switches are not configuration or grants.
  Parent reload/restart/session replacement resets network on and socket off and invalidates
  old child bindings; child-only reload inherits current parent state. The global
  off switch overrides both component settings; global on preserves them, and
  component on cannot reenable global enforcement.
- Each bash execution snapshots all three switches after setup and before execution;
  all its attempts/retries use that snapshot. Already-running commands and
  background descendants are not revoked by later toggles. No process-wide SDK
  configuration mutation is used: every wrap explicitly supplies the effective
  Unix-socket boolean (including the Ubuntu baseline), and macOS IP override.
  Concurrent siblings cannot inherit another operation's temporary override.
- Both component switches preserve direct filesystem enforcement, native
  write/edit approvals, redaction and sandbox-unavailable fail-closed behavior.
  They never grant exact-command host replay. Existing explicit trusted-helper
  exceptions remain unchanged.

On macOS only, an explicitly `false` SDK initialization flag
`enableLogMonitor` forces enforcement off for all three tools before an enabled
tool executes. A warning must state that bash will run on the host and native
mutation approvals will be bypassed. `/selective-sandbox on` cannot override
this condition; the SDK flag must be restored and the extension reloaded. This
condition is the flag value only: initialization errors or monitor-process
failures do not by themselves trigger automatic off. This runtime-local SDK
fallback is separate from explicit user switches and never publishes off to the
parent, children or siblings.

- `bash` is a subprocess execution surface. Normal commands are wrapped by the
  OS sandbox runtime before the command runner starts them.
- `write` and `edit` are native in-process Pi tools. They enforce an explicit,
  canonical filesystem boundary before invoking the native tool.
- The resolved default write policy permits the extension startup working
  directory (the session cwd, not a shared host process cwd), `/tmp`, the Cargo home (`$CARGO_HOME`, otherwise `~/.cargo`), and the npm/uv/gh/Go cache roots described below.
  Within Cargo home, `bin`, `config`, `config.toml`, `credentials`,
  `credentials.toml`, and `env` are denied. Deny rules take precedence.
- For bash, when the startup working directory is writable under that policy,
  a write violation within Git metadata offers the shared Git directory and
  the worktree's Git directory only if it lies outside the shared one. This covers
  index, object, ref, reflog, tag, and worktree metadata writes in linked
  worktrees. The prompt names the shared grant's impact on other worktrees,
  Git configuration, and hooks. Git paths are discovered once at startup; configured
  denies still take precedence, and this does not extend native `write` or
  `edit` permissions.
- A pure `git worktree remove` targeting a registered worktree outside writable
  roots offers the target's parent directory for one-time sandbox approval. Removing a
  directory requires parent write access, and mounting the target directory
  itself would prevent removal. Parent and child candidates are collapsed;
  session and project resource grants are not offered for this broad parent.
- At startup, optional user-local configuration can disable named default
  profiles or add writable roots. Tilde expansion, absolute resolution,
  canonicalization, and deduplication happen once; the resolved caller policy
  is shared by the runtime and native mutation boundary. Runtime-owned
  housekeeping paths required by `@anthropic-ai/sandbox-runtime` (for example,
  `/tmp/claude`) are explicitly outside this cross-surface parity contract.
- The `runtime-home` profile incorporates the runtime's implicit
  `~/.npm/_logs` and `~/.claude/debug` convenience paths into the shared
  policy. Disabling that profile adds explicit denies for both paths.
- On macOS/Linux, `npm-cache`, `uv-cache`, `gh-cache`, and `go-cache` add
  independently disableable defaults to that same bash/native policy. npm
  permits only `<npm cache>/_cacache`; uv/gh use their Unix cache directories;
  Go permits its OS-specific build cache, module cache and first GOPATH's
  `pkg/sumdb` tree-head state. Startup environment overrides, OS defaults,
  canonical safety filtering and exclusions are specified in
  [Default package-cache write profiles](docs/cache-write-profiles.md).
  Cache candidates are canonicalized before excluding broad roots and known
  configuration/authentication/install locations. Unsafe candidates add no
  allowance or fallback root. Opt-out removes baseline additions, not explicit
  configuration or other profiles' authority; deny rules always win.
  These shared writable caches can poison artifacts across projects and host
  consumers. Filesystem profiles add no network authority or host automatic
  execution; the independent network defaults are specified in §17.

## 3. Approval authorities

Platform baseline isolation, sandbox widening, and host replay are separate
concepts. Sandbox widening adds a resource-specific capability inside the
platform baseline. Host replay authorizes an exact command to run outside it.

There are two deliberately separate authorities:

| Grant | Authority | Permitted execution |
| --- | --- | --- |
| `SandboxCapabilityGrant` | capability and canonical resource | widened sandbox only |
| `HostCommandGrant` | exact command + execution mode + explicit cwd scope (§8) | host execution |

`SandboxCapabilityGrant` never authorizes host execution.

`HostCommandGrant` never grants a resource capability or widens a sandbox.

Resource approval means sandbox widening only. Host authority is exact operation
authority, not filesystem, executable, or policy authority.

## 4. Approval scopes

Every supported authority can be approved with one of these scopes:

- `once`: only the current operation; it is not stored.
- `session`: retained in memory for the current Pi session ID.
- `project`: retained in user-local persistent state for the current project
  identity and available to future Pi sessions in that project.

Grant identities are exact. A grant does not implicitly substitute a parent
directory, different resource, different capability, different project, command
prefix, tool name, or executable-name match. The user may explicitly choose an
ancestor directory for bash widening; that directory is the granted resource.
Inside the sandbox, a directory write grant permits writes beneath it, subject
to existing deny rules. Native write/edit approvals continue to match exact
canonical targets rather than inheriting ancestor grants. This is deliberate: the
stored capability/resource identity contains no explicit directory-grant provenance;
it must not be reinterpreted to broaden historical leaf grants for native tools.
See [the decision record](docs/native-grant-semantics.md).

## 5. Bash execution flow

For ordinary bash commands with sandbox enforcement enabled:

1. Validate the calling context and resolve the operation's switch snapshot,
   including child binding validation where applicable.
2. Resolve saved authority at invocation start. A matching Session or Project
   Host Grant starts the exact command directly on the host without sandbox
   runtime initialization and without a confirmation prompt. This applies to
   existing grants as well as newly issued grants. Host execution uses the
   caller's execution cwd and returns its result after a single attempt.
3. Otherwise, start in the sandbox with the base policy and the initial
   Session and Project Capability Grant snapshot. A successful attempt or a
   nonzero exit without a correlated denial ends the invocation.
4. If `retryOnSandboxDenial: false` was supplied, return the sandbox result
   and observations without scope preparation, approval, or replay. An
   omitted flag or `true` permits presenting an approval. The flag has no
   effect on initial Host Grant matching.
5. Apply the capability policy and check the available execution options. A
   filesystem-write candidate intersecting a deny root suppresses sandbox
   widening for that attempt. The approval surface may still offer exact
   host replay.
6. Require explicit confirmation before another attempt. A sandbox retry
   runs the entire command with the approved capabilities added to the
   invocation snapshot. Each eligible new denial requires confirmation for
   the next retry. Allow at most 16 sandbox retries after the initial attempt.
   An explicit host replay runs the entire command once and ends the
   invocation.

```mermaid
flowchart TD
    A["Validate context and resolve execution switches"] --> G{"Saved Host Grant matches?"}
    G -->|Yes| H["Run once on host without sandbox initialization"]
    G -->|No| B["Apply initial Capability Grant snapshot"]
    H --> R["Return result to Pi"]
    B --> C["Run in sandbox"]
    C --> D{"Nonzero exit and correlated denial?"}
    D -->|No| R
    D -->|Yes| F{"Retry flag is false?"}
    F -->|Yes| R
    F -->|Omitted or true| P{"An approval option is eligible?"}
    P -->|No| R
    P -->|Yes| U{"User confirms the next attempt?"}
    U -->|No or UI unavailable| R
    U -->|Sandbox retry, up to 16| W["Apply approved capabilities"]
    W --> C
    U -->|Host replay| J["Run the entire command once on host"]
    J --> R
```

Grants added by another invocation after the initial snapshot take effect on
later invocations. The current invocation can add authority only through its
own explicit approval. Sandbox denial correlation cannot determine why a
command exited or whether it already caused effects. Both retry paths may
repeat earlier effects. Command names, output text and exit codes supply no
replay-safety classification.

The replacement bash schema exposes optional boolean
`retryOnSandboxDenial`, with a default of true. The lower-level executor
accepts retry intent in the fourth argument to
`execute(command, toolCallId, toolName, options)`. Only literal true opts in
at that boundary. Intent is local to one invocation.

### Grant publication and cancellation

A Project approval must publish its grant successfully before a dependent
attempt can start. If cancellation is observed before publication, stop the
publication. If publication completes first, retain the grant and apply
cancellation separately to the pending launch. Check cancellation immediately
before launching each attempt, after asynchronous preparation. Cancellation
or timeout after launch may stop the process while earlier effects remain.

The runner and approval diagnostics distinguish confirmed non-start from
an observed exit and a missing reliable process result. A missing result
leaves the attempt's side effects unknown. Diagnostic attempt numbers
distinguish each launch within a Tool Call, including host replay. Pi retains
its existing Tool Result format. An interruption during output collection
preserves any observed exit code in attempt diagnostics. Approval Audit and Session JSONL have no
authority to launch or recover attempts. Process loss does not trigger
automatic replay.

### Resource approval interaction

For retries with supported write candidates, interactive TUI approval separates the observed
blocked targets from the initial capability scopes (including prepared Git and
directory-entry scopes), the selected write scopes, duration, and command.
The initial selection is each prepared scope and `Once`. The user can choose
that scope or any canonical ancestor up to `/`; there is no HOME-specific limit
and no free-form path input. Each uncovered scope gets its own selection when
several are required. Selecting a parent skips subsequent targets beneath it,
even before final confirmation; narrowing that selection restores any targets
no longer covered. Skipped targets remain disclosed in the blocked-target list.
The full selected path remains available even when a candidate row is truncated.
Directory choices explain that descendants are writable, and `/` requires a
visible whole-filesystem warning. Existing configured and SDK deny
rules remain in force. Parents of shared Git metadata retain once-only scope.

Only final `Allow and retry` confirmation grants access. Eligible durations are
`Once`, `This session`, and `This project`; selecting a scope can remove reusable
durations. Tab/Shift+Tab change uncovered fields, arrows select, Enter continues
or confirms, and Escape denies. The TUI uses a terminal-height-bounded viewport;
PageUp/PageDown scroll details without changing selections. Field navigation and
terminal resizing bring the focused control into view. The publication and
cancellation rules above apply to all Bash approval surfaces. RPC uses built-in sequential scope, duration,
and confirmation selectors; standalone print/JSON modes must not acquire authority
by lack of UI. A native child may use the explicitly registered parent approval
bridge in section 18.

Before persistence and retry, selected scopes must be write capabilities from
the initial scopes' ancestor chains, cover every required scope, and retain
their canonical identities. Unrelated paths, omitted scopes, changed symlink
identities, and ineligible durations deny the request. Approved overlapping
write scopes can be collapsed to the expressly selected outer ancestor. Only
those selected scopes are stored and applied to the sandbox retry. A repeated
write denial already beneath an applied grant does not request the same
ineffective widening again. Storage identity matching remains exact.

Host replay is a separate `Run outside sandbox…` action with its own duration
and final exact-command confirmation, displaying command, canonical execution cwd,
execution mode and cwd scope when available. Session and Project confirmations
explain that matching future invocations start directly on the host. New Git Project confirmations state
that only the same canonical worktree-relative cwd in main/linked worktrees
(including future sessions) is covered. The relative coordinate is displayed;
other relative directories and descendants are not approved. Execution stays in
the caller's cwd, not the project base. They
warn that relative paths, local scripts, configuration and repository content can
change effects or execute different code across worktrees. Exact-cwd confirmations
(including Session and Git-unverified Project approvals) explicitly retain exact
canonical cwd; the latter explain that cwd sharing is unavailable. This shared
host confirmation is used by TUI, sequential/RPC and bridged child approval.
It never turns a resource choice into host authority. Unsupported violations and configured-deny intersections offer no
resource selection, but can offer that separate host confirmation. The host-only
prompt lists all observed capability kinds, targets, and available denial messages.
The executor supplies diagnostic-only reasons distinguishing unsupported network
runtimes, network targets without an approvable exact proxy endpoint, unsupported
read widening, and rejected write-scope preparation. A write-scope preparation
rejection suppresses all resource candidates, including otherwise valid network
endpoints. Requests without reason metadata use a neutral sandbox-resource
fallback, not a filesystem or deny-root diagnosis. Correlated denials do not
prove the cause of every command error; TLS error text alone is not a violation.
Both retry paths warn that the entire command runs again and can repeat earlier effects.
Native write/edit retain exact-target preflight approval, without this ancestor
selection or host action. Both TUI and sequential bash confirmations must explain
that directory descendants are covered for bash sandbox commands, while native
write/edit require an exact target match.

All attempts may remain visible in the streamed execution transcript. Without
retry intent, a nonzero result with observed denials still emits applicable
communication-denial explanations, followed by
`<sandbox: denial-observed retry-not-requested>`, and retains the original command
exit/output. `details.selectiveSandbox` reports disposition, denialObserved and
retryNotRequested as closed observation facts, not a causal diagnosis or grant.
The standard structured exit code and nonzero error flag are preserved. Safe
session records distinguish this as `retry / skipped / not-requested`.
For eligible retries, before requesting approval for a detected violation, the extension streams
`<sandbox: approval-required filesystem.write>` (or the detected capability
kind; for mixed denials the marker names the first kind, while the approval
prompt discloses all observed targets). Approval then streams `<sandbox: approved widen retry>`,
`<sandbox: approved host-replay>`, or `<sandbox: approval-denied>`. An approved
attempt ends with `<sandbox: retry exit=N>` or `<sandbox: replay exit=N>`.
The `approval-required` marker precedes the provider request and is **not a UI count**.
An initial Host Grant match uses no selector. A retry approval request can invoke
multiple selectors. Default [session approval history](README.md#approval-history-recorded-by-default)
uses non-model-facing CustomEntry records to separate provider calls, lookup
outcomes, selector dispatch/invocation/render, responses, persistence, retry
correlation, closed network-denial categories and attempt/final exit results.
Opaque call tokens link with tool-result details without adding raw tool IDs,
commands, hosts, paths, denial text or credentials. Per-instance scope equality
is not identity across reloads. Bounded records carry coverage/loss notices;
missing older records mean unknown history, not zero UI. Session history may be
explicitly opted out; the private file sink remains independently opt-in.
These records are non-authoritative and best-effort; built-in/RPC invocation
does not prove pixel visibility or that a denial caused a command failure.
Diagnostic failure must not change decisions or execution order.
Only the final selected attempt determines the tool exit code; denial retains
the latest sandbox exit code. Ordinary failures and sandbox successes have no
status marker. On macOS, missing correlated denials must not imply a permission
failure or trigger approval; an `unconfirmed` report may explain that uncertainty.
Observation details (including command keys, monitor snapshots, and counters)
are diagnostic-only and available on process stderr through
`NODE_DEBUG=pi-selective-sandbox`, after configured redaction. A known unavailable
or interrupted monitor instead adds a short `<sandbox: observation-unavailable>`
warning; it never infers a permission, offers approval, disables enforcement, or
replays on the host. An apparently running monitor is not proof of complete OS
telemetry. The adapter collects delayed supported denials for a bounded one-second
post-exit window, even if another denial has already arrived. Collection overflow
fails without approval. This does not guarantee complete OS log delivery. Command
names, nonzero exit codes, unrelated invocations, and unsupported events must not
bypass or shorten observation.

The command has already been attempted before a replay choice; each retry can
repeat side effects permitted before the violation. A command with a write on
each pass may run several times, with explicit approval for each new resource
and a limit of 16 sandbox approvals. Resource approval does not classify
destructive intent: commands such as `git clean -fd` can change files entirely
inside writable roots without prompting. Trusted pure Skill helpers
are the explicitly limited exception described in section 13.

### Approval audit storage

Session JSONL uses `pi-selective-sandbox:approval-audit:v1` CustomEntry records
and `pi-selective-sandbox:approval-audit-status:v1` coverage notices (`recording`,
`truncated`, `write-error`). Tool-result `details.selectiveSandboxAudit` links
records through opaque `originId`/`callId` values. Event types and correlation
fields are defined in `src/approval-diagnostics.ts`; projection and limits are
in `src/session-audit.ts`. These records are not model messages or grants.
Manifests advertising `retry-intent` support per-invocation retry requests.
New attempt records may include `processOutcome: "not-started" | "unknown"`
when an exit code is unavailable.
`retry / skipped / not-requested` means the provider was not called, not that
approval was denied. Initial `grant.load` still runs. Process success/error does
not classify CI state or establish that a denial caused the exit.

Scope/project/tool-call identities use domain-separated HMACs with an ephemeral
per-instance key. No raw commands, paths, hosts, tool inputs, outputs, denial
messages, UI choices, credentials, or exception text are recorded. Equality is
meaningful only within the same instance, not across reloads or processes.
Session payload limits are 4 MiB / 8,192 events per instance, 32 KiB per event,
and 128 entries per scope/observed/network array. Status notices are separate.
Storage follows Pi session retention; opt-out, crashes and loss cannot be
reconstructed. Review exports for timing and equality information.

The independent opt-in file sink writes UUID JSONL files beneath
`<Pi agent directory>/pi-selective-sandbox/approvals/diagnostics/`, using 0700
directories and exclusive 0600 files. It rejects unsafe directories/symlinks,
caps each instance at 4 MiB and 256 queued events, and never changes permissions
to recover a diagnostic failure. Cleanup during writes removes matching files
older than seven days at most once daily; it does not run while stopped.

`scripts/summarize-approval-diagnostics.mjs` reads explicitly supplied session
or private files and deduplicates emitter/sequence pairs. Selector dispatch,
API invocation and custom rendering are distinct events, not additive UI counts.
The `attemptResults` buckets distinguish a nonzero exit, a confirmed non-start,
an unknown outcome, and an unclassified error. `hostFailures` counts observed
nonzero host exits.
Inspect `sessionFilesWithoutAudit`, `sessionTruncated`, `sessionWriteErrors`, and
`sessionStatusGaps`; missing records are unknown, not evidence of no approvals.

## 6. write/edit flow

`write` and `edit` resolve the requested target through its nearest existing
ancestor, canonicalizing paths to prevent symlink escape.

```text
canonical target
  → inside an allow root and outside every deny root → execute
  → otherwise → preflight sandbox-capability approval
```

The native prompt names the exact canonical capability target and explains why
approval is needed: no eligible stored grant matches that target. A bash approval
for an ancestor directory is not inherited. Native approval does not authorize
its parent, siblings or descendants. Session/Project exact-file grants are shared
between write and edit and can also be applied as bash sandbox capabilities;
conversely, an exact-file grant from bash can satisfy native preflight. A bash
directory grant still authorizes later bash writes beneath it. These application
rules do not change exact store identity or broaden old native leaf grants.

Once grants are operation-local. Session grants are memory-only, disappear on
extension reload/restart, and do not belong to another child's session. Project
grant stores are reread for each lookup and new bash invocation under the resolved
project identity; completed persisted additions/removals are visible without
reload. Already-running operations are not cancelled; section 10 specifies the
freshness and concurrent-writer limits. A canonical target changed by symlink retargeting
does not inherit an old exact grant. Deny roots reject before stored-grant lookup
or UI, including the private approvals root even with broad bash grants.

No host-command approval is offered for native `write` or `edit`. If preflight
authorization is denied or persistent storage fails, no native tool invocation,
file-content read, directory creation, or mutation occurs.

## 7. SandboxCapabilityGrant

Conceptual identity:

```text
capability kind + canonical resource
```

Reusable grants are partitioned by session ID for session scope and project identity
for project scope. Current capability kinds
include filesystem read, filesystem write, and network. UI widening supports
reported filesystem-write candidates and, on macOS, proxy-observed network
allowlist denials with a canonical exact `host:port` resource (bracketed IPv6).
Network grants do not imply other ports, subdomains, URLs, filesystem access,
or host replay. Raw Seatbelt socket/IP denials, malformed endpoints, and
resolved-address protection failures do not offer network widening. Network
isolation, allowlist permissions, and network widening are macOS-only features.
Linux does not consume or offer network capability grants; no Linux network
isolation guarantee is part of the supported contract. The grant is consumed
only as extra sandbox capability configuration.

Every macOS sandbox attempt uses an authenticated, per-invocation HTTP/SOCKS
proxy with immutable startup allowances plus that attempt's approved endpoints.
Seatbelt permits that proxy's loopback port. With `network.allowLocalBinding`
(default `true` on macOS), it also permits direct loopback networking and
all-interface listeners, independently of the proxy allowlist. With the option
`false`, local TCP is proxy-only; direct destination access is not permitted.
Neither global SDK config updates nor client-supplied attribution IDs authorize
proxy access. Concurrent attempts cannot inherit each other's proxy approvals. The
proxy and open connections are closed after the attempt (including failure,
cancellation, wrapping failure, and before approval); a once grant is absent on
the next operation. Background descendants lose this proxy when the attempt
finishes; startup local-network permissions are not revoked by proxy teardown.
SDK resolved-address guards remain enforced on proxy traffic: a hostname approval does
not bypass DNS-rebinding/private-address protection. The proxies preserve SDK
upstream proxy resolution (explicit SDK configuration, otherwise HTTP_PROXY /
HTTPS_PROXY and NO_PROXY), with the destination allowlist checked before routing.

### Model-visible communication denial reports

Bash emits `<sandbox-denial-report>` JSON before approval, including headless
execution: communication category, observed operation/target, reason, candidate
resource-retry route, and next steps. Unknown evidence remains unconfirmed;
command/stderr never supplies missing targets. These diagnostics neither prove
the cause of every command error nor authorize any retry. Reports remain visible
when retry was not requested, without preparing scopes or entering approval;
`not-requested` distinguishes skipped preparation from an unavailable capability.
Socket creation/Mach
lookup observations remain diagnostic-only, not new host-replay triggers.
Output is JSON/tag escaped, redacted, and bounded to eight records and 1,024
characters per target, with explicit omission/truncation fields.

### System certificate verification (macOS)

Every macOS attempt permits Mach lookup of exactly `com.apple.trustd.agent` as
baseline OS infrastructure, so normal system certificate verification (including
Go/gh HTTPS clients) works inside the sandbox without resource approval or host
replay. Apply this baseline at SDK startup and on every invocation, including
retries and native children sharing an already initialized SDK. It is independent
of destination profiles, local-binding settings, and stored grants. Linux is
unchanged.

This certificate allowance does not itself enable arbitrary Mach lookup, Unix sockets, direct external
TCP/UDP, or the SDK's broader `enableWeakerNetworkIsolation` switch. The command's
proxy endpoint policy and filesystem policy remain in force. The OS trust daemon
is part of the trusted host boundary: certificate-related activity it performs
outside the command sandbox is not constrained by the per-command proxy.

### Native process listing and directory notifications (macOS)

Every macOS attempt additionally permits exact Mach lookup of
`com.apple.sysmond` and `com.apple.FSEvents` for native process listing and
directory notifications, without resource approval or host replay. Apply these
baseline services at SDK startup and on every invocation, including retries and
native children sharing an SDK. They are independent of destination profiles,
local-binding settings and stored grants. Linux is unchanged.

These Mach allowances do not themselves add arbitrary Mach or Unix-socket access. Direct filesystem deny
rules remain enforced; daemon RPC is a separate trusted boundary, including the
root-only FSEvents history purge operation. The confidentiality, privileged-RPC
and root-execution risks are documented in
[macOS IPC security risks](docs/macos-ipc-security-risks.md).

### Local listeners and loopback (macOS)

The default enables SDK `network.allowLocalBinding` so test/dev listeners and
clients can use TCP/UDP on arbitrary local ports, including ephemeral port `0`,
without capability grants. There is no listener port allowlist or per-port approval flow:
ports are transient runtime details, not a useful test-server permission identity.
This permission is independent of Git/Node/Rust/Python destination profiles.
An empty proxy allowlist does not turn off local networking.

The pinned SDK's rules allow bind/inbound on `(local ip "*:*")` and outbound
on `(remote ip "localhost:*")`. This is **not** a loopback-only listener guarantee:
wildcard and non-loopback-interface listeners can be reachable from the LAN.
Even Seatbelt's local `localhost` filter admits unspecified-address binds.
Programs should bind explicitly to `127.0.0.1` or `::1`. Native IPv4 and IPv6
loopback work; IPv4-mapped IPv6 loopback connects are not covered by Seatbelt's
remote filter (the SDK forces Java's IPv4 stack).

Direct loopback also reaches pre-existing host services, across all ports,
without consulting the proxy or grants. The extension cannot distinguish a
command's own listener from another local service. Local services/relays can
confer authority beyond the external allowlist, so this default trusts localhost;
it is not host-service isolation. Users requiring that boundary must set
`network.allowLocalBinding: false`, which restores proxy-only local TCP.
Raw socket denials in that mode do not become guessed listener-port approvals;
existing exact-endpoint proxy grants and exact-command host replay remain separate.

This permission does not enable direct external egress, grant filesystem access,
authorize host replay, or itself allow Unix sockets. Unix-socket restrictions are separately controlled and default off. Linux ignores the local-binding option: network isolation is unsupported,
and Ubuntu's separate `allowAllUnixSockets` behavior remains unchanged. Invalid
configuration disables local binding as well as clearing the proxy allowlist.

## 8. HostCommandGrant

Conceptual identity:

```text
exact shell command + execution mode + explicit cwd scope
```

- Once: only the current operation, never stored.
- Session: exact canonical cwd, partitioned by Pi session ID; unchanged.
- Project, `exact-cwd`: exact canonical cwd, partitioned by project identity.
  All historical v1 grants and new approvals without verified Git membership
  retain this scope.
- Project, `git-worktree-relative`: exact canonical Git project identity **plus
  exact canonical worktree-relative cwd**, instead of exact absolute cwd. Resolve
  command cwd and the current worktree's root with realpath, then derive their
  relative path (`.` for the root). The root comes from Git's `rev-parse
  --path-format=absolute --show-toplevel`, not the shared Git metadata directory
  or its parent. Startup must have successfully discovered the Git project;
  lookup and save freshly verify that project and the relative coordinate.
  `worktree-A/src` matches `worktree-B/src`, not either worktree's `tests`, root,
  or `src/child`. Root approval does not approve all subdirectories.

Missing, failed or mismatched project/worktree discovery never uses cwd fallback
as Git proof or guesses a relative coordinate. Bare repositories' linked
worktrees use their own roots normally. A bare directory itself or an independent
metadata directory has no worktree root: Project approvals there remain exact-cwd,
without mapping the metadata directory to a linked worktree's root.

The execution cwd always stays the caller's cwd; grant matching does not rewrite
it to the project base. Different repos, separate clones, nested independent repos,
Git-outside directories, different relative cwds and discovery failures cannot
reuse `git-worktree-relative` grants. Symlink aliases are canonicalized before
deriving the coordinate; a retargeted alias does not carry authority to another
project or a different relative directory. Resource grants retain exact capability/resource identities.

Host grants are persisted separately from sandbox capability grants. There are no
command-prefix matches, executable-name-only matches, environment-wide hashes,
argument wildcards, general bash/sh permissions or resource-scoped host grants.
The exact string includes all arguments. Approving the same string is not a
script-content hash: relative commands/paths, scripts, configuration, environment
and repository content can differ by cwd/worktree and change host effects. Project
approval deliberately trusts those effects at the same relative cwd across
worktrees, not at unrelated relative directories. It is not a containment boundary on resources the approved
command itself accesses. Once or Session remains available for narrower trust.

### Host-store compatibility

The host store reads v1 entries only as `exact-cwd`, ignoring any added scope
fields. V2 `exact-cwd` entries retain their exact absolute cwd. The earlier v2
`git-project` scope (which omitted cwd constraints) is rejected, including at its
original cwd: it requires fresh approval, not automatic conversion or inference
from historical cwd. Unknown versions/scopes never grant authority.

Writes use version 3 with entries containing `shellCommand`, approval-time `cwd`,
`executionMode`, and required `cwdScope: "exact-cwd" | "git-worktree-relative"`.
Relative entries additionally require `relativeCwd`: a nonempty normalized
worktree-relative path, with `.` representing root. Absolute paths, parent escapes,
unnormalized spellings and missing coordinates are rejected. For relative entries,
stored absolute cwd is provenance; the project and relativeCwd remain match
constraints. Enumeration includes scope and coordinate to avoid ambiguity. The
existing `grant` API remains exact-cwd; `grantGitProject` requires the expressly
confirmed relativeCwd and verifies it again before saving.

V3 writes preserve v1 and v2 exact-cwd authority, never automatically expanding
it to other worktrees. Reuse at a corresponding relative cwd requires a new
explicit Project confirmation after a miss in another worktree, or revocation
and reapproval. Worktree-keyed project IDs are not remapped. Session/Once and
the resource-store format do not change. V1/v2 readers reject the v3 envelope;
however, an old writer may treat v3 as empty and overwrite it with an older
format, losing approvals. Update/reload all writers before saving approvals;
mixed-version writes are not supported.

## 9. CommandIdentity

`CommandIdentity` has these minimum fields:

```text
shell command
canonical cwd
execution mode
```

The shell command must match exactly. The working directory must be
canonicalized and describes actual execution, even when the Project grant's cwd
scope matches by Git identity plus canonical worktree-relative cwd (§8).
When host authorization uses a canonical cwd, resolve the invocation cwd
again before launch, require it to match, and launch in that canonical cwd.
If cwd cannot be canonicalized at confirmation, only a one-time host replay
may be offered after a violation.

## 10. Project identity

Project identity and its Git-versus-cwd-fallback provenance are resolved once at
extension startup. Read-only Git discovery ignores inherited `GIT_*` environment
overrides so it describes cwd rather than an environment-selected repository;
this does not change the command execution environment:

1. canonical Git base directory, when Git can provide one (the first entry from
   `git worktree list --porcelain -z`); normally this is the main worktree
   directory, shared by linked worktrees. For bare repositories and
   `--separate-git-dir` layouts, Git reports the repository metadata directory
   as the base instead;
2. otherwise, canonical startup cwd.

If neither path can be canonicalized, project persistence is unavailable.
Project identity is distinct from the extension startup working directory used as
the default writable root. Changing directories later does not change the
identity. Project grants are shared across main and linked worktrees, but
capability resources remain exact canonical paths. Host cwd matching depends on
the explicitly approved cwd scope (§8): new verified Git Project authority is
shared, historical exact-cwd authority is not. Moving or cloning a repository
does not inherit its project grants.
Previously stored grants keyed to an individual linked worktree are not migrated
to the base identity; approve them again for the shared project if needed.

### Live project-grant storage

Both project stores read and parse the current file on every authorization
lookup and enumeration (`covers`, `capabilities`, `commands`). Startup fixes the
project identity, not an approval snapshot. Already-running sessions and native
children with the same project identity and store path therefore see completed
persistent additions/replacements without restart or explicit `load()`. The
`load()` method remains compatible but does not retain authorization state.
No mtime/size cache or file watcher is used.

- Resource identities remain exact project + capability kind + resource. Host
  identities remain exact project + command + execution mode + cwd scope, where
  `exact-cwd` also requires canonical absolute cwd equality and
  `git-worktree-relative` requires freshly verified Git membership, startup Git
  provenance and exact canonical relative-cwd equality. The files and
  authority types stay separate. Once and Session approvals remain
  operation-local and session-local, respectively; they are not shared via disk.
- A completed deletion or removal of an entry is reflected in the next lookup.
  Missing files, read failures, invalid JSON, unsupported versions and invalid
  top-level structures yield no project grants for that lookup, never the last
  successful snapshot. As before, invalid individual entries are filtered out;
  valid entries in a supported store remain usable (resource v1; host v1/v2/v3 with
  the compatibility rules in §8). Subsequent valid files are recognized
  automatically, including after a transient failure.
- Each lookup is a snapshot, not an authorization transaction. An already-started
  sandbox invocation (including its retries) retains its operation's capability
  snapshot, and an already-authorized mutation or host execution is not cancelled
  retroactively. Revocation applies at subsequent lookup/operation boundaries.
  Git membership checks are also snapshots. The pre-launch cwd check detects
  changes to the canonical path, while filesystem contents and directory
  identity may still change between validation and execution. Git-project host
  saves revalidate both membership and the confirmed relative cwd after
  confirmation, denying a failure or changed coordinate without silently
  downgrading the confirmed scope.
- Each grant write rereads the file, merges into that snapshot, and atomically
  renames a private, uniquely named temporary file over the store. Sequential
  additions from multiple processes are preserved. A read error other than
  a missing file aborts the update and preserves the existing file.
  **Overlapping read/merge/write
  operations are last-writer-wins, not serialized**: simultaneous additions can
  lose an entry and require approval again. Atomic rename prevents partial-file
  publication, not lost updates. A writer racing an external removal can restore
  entries from its earlier read; external revocation/editing must be performed
  without concurrent grant writers (quiesce granting sessions first). There is
  no transactional revoke API. After a quiescent removal, later writes merge
  only the current disk contents and cannot restore an old in-memory snapshot.
  A failed write still denies the requested project approval.

## 11. Linux telemetry semantics

### Platform capabilities

| Platform | Filesystem | Network isolation | Unix sockets | Fail closed |
| --- | --- | --- | --- | --- |
| macOS | Isolated | External egress isolated; local networking allowed by default | Unrestricted by default; opt-in isolation | Yes |
| Other Linux | Isolated | Not supported | Unrestricted by default; opt-in isolation | Yes |
| Ubuntu | Isolated | Not supported | Unrestricted | Yes |

Ubuntu is detected from `ID=ubuntu` in `/etc/os-release`, regardless of version,
and uses `network.allowAllUnixSockets: true`. The tested Ubuntu 24.04 host's
AppArmor policy allows the outer Bubblewrap sandbox while blocking the nested
user namespace used by the runtime's seccomp-based Unix-socket isolation.
This execution mode does not change filesystem permissions, violation handling,
filesystem sandbox widening, or the approval model. It is not host replay;
filesystem sandboxing continues inside Bubblewrap. Network isolation is supported
only on macOS, not Linux.

Because `allowAllUnixSockets` skips upstream seccomp observation, all Linux
attempts use `strace` around Bubblewrap for filesystem telemetry, regardless of
socket mode. Startup requires a working `/usr/bin/strace` with the runner's
arguments; failure blocks sandbox execution rather than running on the host. The tracer's stderr
pipe belongs to the extension process; the traced command's stderr is routed
to normal command output before Bubblewrap starts. The observer ignores
Bubblewrap setup syscalls, follows the workload and descendants, and reports
only upstream write-intent syscall failures with `EROFS` whose resolved path
is outside the effective `WritePolicy`. Missing or blocked `strace` makes bash
unavailable. This telemetry only triggers the existing approval flow; it does
not grant host execution or widen the sandbox by itself.

Directory-entry operations need a writable parent directory, so their
resource candidate is that parent. An `open` with `O_CREAT` uses the parent
only when the leaf is absent; existing files and ordinary metadata writes retain
the exact file path. Metadata calls that do not follow a final symlink resolve
the symlink entry instead of its target and request the parent when the entry
is a symlink. The original denied path remains diagnostic, and a path in a
configured `denyWrite` carve-out still suppresses sandbox widening.

On Linux, an observer path is a candidate resource, not an authoritative
kernel-denied resource. The candidate can be canonicalized on the host and
proposed as a `SandboxCapabilityGrant`, because enforcement remains in the
widened sandbox.

For host replay, an observed candidate is explanatory only. Approval authority
is `CommandIdentity`; no observed path becomes a host resource permission.
This preserves the contract without claiming Linux and macOS provide identical
internal telemetry.

## 12. Credential / redaction model

Credentials may remain usable by local tools and processes, including normal
credential helpers. Model-visible bash tool output is passed through
`@spences10/pi-redact` before it reaches Pi's model context.

This is model-boundary redaction, not filesystem-level credential secrecy from a
local process. The extension does not claim to prevent a locally executing tool
from accessing credentials it is otherwise authorized to use.

## 13. Trusted Skill helpers

Trusted helper execution is an explicit exception to sandbox-first execution:
when the runtime is available, a matching helper runs directly on the host,
with no denial or per-invocation approval required. Its arguments are not
operation-restricted; granting a skill trusts its helper code and dependencies.
This authority is independent of stored host-command grants and their cwd
matching, and never creates a filesystem capability grant.

The default trust set is empty. The user-local sandbox configuration may specify
`skills.trustedSkillPaths`, an array of exact absolute or `~/` paths to
`SKILL.md`, not names, discovery roots or patterns. Project configuration cannot
supply this authority. Existing implicit project-helper trust is not migrated.
A configured path grants authority only when Pi's actual loaded skill command
has `source=skill`, `sourceInfo.scope=user`, and the same canonical skill-file
identity. Pi's loader therefore owns root discovery and same-name collision
selection, including user `.agents/skills`; the sandbox does not rescan roots
to invent loaded skills. Missing provenance/paths and invalid sandbox config
produce no trusted helper authority.

`@spences10/pi-skills` supplies profile enablement, not host trust.
`get_enabled_skill_paths()` is an additional-resource discovery contribution,
not an allowlist. For canonical manager matches, every matching entry must be
enabled and pass enablement evaluation using its original manager path. The
manager's global/project label does not override Pi's actual user provenance:
ancestor scanning can classify user `.agents` entries as project. For unknown
paths, use native profile evaluation only when no discovered entry has the
same name; otherwise refuse the API's by-name fallback. Evaluate unknown paths
against loaded, canonical and configured aliases, so switching aliases does
not bypass a configured-path exclusion. No name match transfers trust or
permits an unloaded collision loser or project/temporary command.

Configuration and canonical allowlist identities are pinned at extension setup;
changing that list requires reload. Enablement is reread for each invocation.
Retargeting a configured symlink cannot authorize a new identity without reload.
The canonical skill file's parent is the skill root, including for file-only
symlinks. Only a pure, single literal helper invocation qualifies: direct paths,
`bash`, `sh`, `python`, `python3`, `node`, or `uv run`, with literal arguments.
Relative helper paths use the command cwd, not the host process cwd, and
preserve symlink/`..` components until filesystem canonicalization. An unquoted
`~/` helper prefix uses HOME; a quoted tilde is literal. Assignment-shaped
leading words and option-shaped helper operands do not qualify: interpreter
options cannot stand in for a script. Bare PATH command names, shell
operators/expansions, escapes, comments, malformed quotes and newlines do not
qualify. The helper must resolve to a regular file strictly beneath the
canonical skill's `scripts/` root, itself strictly beneath that skill root.
Directory aliases are allowed; symlink/path escapes are not. Authority lookup
failures fall back to ordinary sandbox execution, not automatic host execution.

## 14. Security invariants

- Sandbox success never prompts, and ordinary sandbox failure never replays on
  host.
- A matching saved Host Grant authorizes a single initial host execution.
  The sandbox retry flag governs only post-denial behavior.
- A saved grant cannot authorize an automatic retry after a sandbox attempt.
  Host replay requires separate exact-command confirmation. Resource grants
  authorize sandbox capabilities. Host grants authorize exact host execution.
- Canonical resources and canonical cwd are used for reusable grant matching;
  explicitly approved worktree-relative host scope uses verified canonical Git
  identity plus canonical worktree-relative cwd equality instead of absolute cwd
  equality, without changing execution cwd (§8).
- Native mutation authorization is complete before the native operation begins.

## 15. Fail-closed behavior

Sandbox initialization or wrapping failure returns a sandbox-unavailable result
and does not run the host command. Runner exceptions after wrapping, including
command timeouts and cancellation, are propagated to Pi's bash tool instead of
being converted to sandbox-unavailable/exit 126. Per-attempt resources are still
released, and these exceptions do not trigger denial observation, approval, or
automatic replay. Pi retains its normal timeout/abort message and partial output;
a later invocation may use the same runtime without environment recovery.
Missing UI, missing eligible grant, malformed
persistent grant data, unavailable project identity, and persistent-store write
failure deny the relevant reusable authorization. Unknown or unapproved
violations do not receive implicit host fallback.

When available error details identify Bubblewrap, AppArmor/user-namespace
policy, or a nested-userns/seccomp restriction, the unavailable
result describes that class and the relevant operator action. Diagnostics do
not weaken or choose the security boundary.

### Explicit local macOS integration testing

Outside CI, local macOS exposes `macos_sandbox_test` as a separate development
operation, not an ordinary bash fallback. It accepts no command/path arguments
and runs only the fixed local integration entrypoint in this development checkout.
Every invocation requires fresh human UI approval displaying the exact command,
canonical cwd, once-only scope, and unsandboxed build/test authority. Headless
calls, missing/invalid approval, cancellation, changed checkout identity, and
non-macOS/CI invocation deny execution. No resource or host grant substitutes
for this approval, and bash/write/edit enforcement is not changed. If the runner
cannot create a Seatbelt sandbox, it fails before building or testing rather
than skipping the tests. This subset never replaces full-suite verification;
`npm test` and CI retain their existing execution path.

## 16. Non-goals / current limitations

- This project is early development software; its APIs, persistence formats,
  platform behavior, and approval semantics may change before 1.0.
- It does not make Linux and macOS telemetry implementation-identical.
- It does not treat observed Linux paths as authoritative kernel-denial claims.
- It does not provide filesystem-level secrecy for credentials accessible to a
  local process.
- It does not broaden native write/edit to host execution.
- It does not implement command-prefix or executable-name allowlists for host
  execution.

## 17. Filesystem and network configuration

The configuration path is `<Pi agent directory>/pi-selective-sandbox/config.json`:

```json
{
  "filesystem": {
    "extraWritableRoots": ["~/.cache/uv"],
    "disabledDefaultProfiles": ["cargo-cache"]
  },
  "network": {
    "extraAllowedDomains": ["packages.example.com:443"],
    "disabledDefaultProfiles": [],
    "allowLocalBinding": true
  }
}
```

The built-in filesystem profiles are `workspace`, `tmp`, `cargo-cache`, and `runtime-home`. Extra writable
roots widen only the sandbox filesystem policy. They never grant host replay.
A missing configuration file uses defaults. An existing malformed file,
invalid field, or unknown disabled profile is reported diagnostically and
produces a deny-by-default caller write policy, an empty proxy network allowlist,
and disabled local binding.
Replacement tools are still registered, so invalid configuration cannot restore
Pi's unsandboxed tools.

Network defaults apply to macOS network isolation and have five profiles:

| Profile | Allowed patterns |
| --- | --- |
| `git` | `api.github.com`, `github.com`, `*.github.com`, `gitlab.com:443`, `bitbucket.org:443`, `raw.githubusercontent.com:443`, `objects.githubusercontent.com:443`, `release-assets.githubusercontent.com:443`, `results-receiver.actions.githubusercontent.com:443` |
| `node` | `registry.npmjs.org:443`, `registry.yarnpkg.com:443`, `nodejs.org:443`, `get.pnpm.io:443` |
| `rust` | `crates.io:443`, `index.crates.io:443`, `static.crates.io:443`, `static.rust-lang.org:443`, `sh.rustup.rs:443` |
| `python` | `pypi.org:443`, `files.pythonhosted.org:443`, `python.org:443`, `www.python.org:443`, `astral.sh:443` |
| `packages` | `proxy.golang.org:443`, `sum.golang.org:443`, `repo.maven.apache.org:443`, `repo1.maven.org:443`, `rubygems.org:443`, `index.rubygems.org:443`, `api.nuget.org:443`, `repo.packagist.org:443`, `packagist.org:443`, `getcomposer.org:443` |

All five profiles are enabled unless named in `network.disabledDefaultProfiles`.
For backward compatibility, disabling all four original profiles (`git`, `node`,
`rust`, `python`) also suppresses the new `packages` defaults; a formerly empty
allowlist must not silently reopen. Explicit additions still apply. Disabling
`packages` alone leaves the original groups unchanged, with no duplicate profile
ownership of its endpoints.
Filesystem and network profile disable lists are independent. Unknown names or
invalid fields fail closed. Disabling all five (or all four original profiles)
yields no default proxy network allowances; local binding is controlled independently by `network.allowLocalBinding`
(a boolean, default `true` on macOS). Explicit additions and capability grants
may still authorize their resources. Disabling a profile removes baseline allowances, not a deny rule.
Profiles authorize destinations for all sandboxed commands, not executable-name
matches. They cover common package/toolchain routes, not arbitrary mirrors or
shared redirect CDNs. New defaults are HTTPS/443-only; the pre-existing GitHub
patterns retain their original all-port semantics. The Actions receiver is an
exact host at port 443, not an `actions`/`githubusercontent` wildcard or Azure Blob
allowance. Endpoint and redirect fixtures evaluate every destination independently;
receiver success alone is not evidence of a complete log-download route. The
additional package endpoints are curated connectivity defaults, not a safety
certification or a wholesale import of another product's wildcard/method policy.
See [source evidence and exclusions](docs/network-defaults.md).

Optional `network.extraAllowedDomains` adds to the enabled defaults. The resolved
list is deduplicated. Patterns use the SDK's domain/IP syntax: an exact host or `*.example.com`,
optionally with a port in 1–65535; IPv6 literals must be bracketed. No port means
all TCP ports for that host. URLs, paths, control characters, bare `*`, and overly
broad wildcard suffixes are rejected. Patterns are canonicalized and deduplicated.
These allowances never authorize host execution. Network widening is for clients
using the sandbox HTTP/CONNECT or authenticated SOCKS proxy, not direct external
TCP/UDP. Default direct loopback permission is separate and bypasses this allowlist.
The SDK sets NO_PROXY for loopback/private networks; clients targeting an explicitly
allowed private endpoint (or loopback with local binding disabled) must opt into
the proxy (for example, curl `--noproxy ''`).

## 18. Local native Pi subagents

The integration uses `pi-subagents/required-child-extensions` (tested with
pi-subagents 0.76.1), not private launcher changes. The owning UI session registers
this extension plus a generated, session-scoped companion binding as required
extensions. These survive native foreground/background, nested and retained
launches and explicit empty extension lists. External CLI/job runners and remote
placements are not covered. An unavailable/failed parent integration blocks new
model-issued `subagent` launches; safe status/stop controls remain available. An
invalid child binding blocks execution instead of loading unrelated global
defaults. This is not a sandbox against trusted host extensions invoking other
launch APIs directly.

Each child receives a snapshot of the parent's valid configuration, or the same
invalid-config fail-closed state. Relative extra writable roots are canonicalized
at the parent's startup cwd. The workspace profile and native relative paths use
the child's session cwd. Network defaults, disabled profiles, additions, local
binding preference and macOS per-invocation endpoint isolation are inherited.
The local binding preference is applied on each macOS invocation, so a shared
SDK's startup setting cannot reopen access for a strict child. Linux's existing
unsupported network contract is unchanged. Enforcement starts enabled independently in each
child. Session grants are not copied. Explicit global/network/socket switches
instead follow the owning parent's live session record as described below.

### Live command-switch propagation

The version-2 child binding references its owning parent's existing bridge
identity. Before registering required extensions the parent writes a versioned
`switches.json` record containing that parent session ID/nonce and three strict
booleans (`enabled`, `network`, `socket`). Every parent/bound-child bash/write/edit
operation rereads and validates the current record exactly once before choosing
an execution path. Bash retries retain that complete operation snapshot, even
across approvals and subsequent parent commands. No SDK-wide config mutation or
notification watcher is used; process boundaries do not change this behavior.

Readers reuse the bounded, owner-checked, single-link, `O_NOFOLLOW` transport
reader and verify the canonical directory, alive identity and record identity.
Missing, corrupt, unsupported, mismatched or closed state throws before any host
execution or native file access; it never returns false, cached off, or default
on as a fallback. Initial publication failure blocks child admission. Failed
command publication does not commit local state or announce success. Writes use
0600 temporary files and atomic rename; the parent serializes concurrent command
updates. Only the owning parent publishes; bound-child commands cannot alter
siblings or their parent.

Normal parent shutdown/reload removes the record and invalidates old bindings,
which require relaunch. Version-1 bindings are rejected rather than silently
retaining old non-propagating semantics; upgrade/reload the parent and relaunch
its children. The alive marker is not a heartbeat and does not guarantee immediate
crash detection. These files are local trusted-extension coordination, not an
OS boundary against same-UID host commands (including commands run while global
enforcement is off). Existing runtime-local monitor-disabled behavior is not
published as a user switch. Configuration snapshots and grant ownership remain
unchanged.

Only selector requests are forwarded to the exact registered parent. The parent
UI displays child session ID/cwd and uses sequential built-in selectors. Resource
and host choices, canonical validation, persistence, project identity and session
grant ownership remain in the requesting child. Approving one child creates no
parent/sibling session authority. Concurrent selectors are serialized; cancellation
or expiry of one must not block subsequent children. Missing/closed parents,
malformed replies, interrupted requests and five-minute selector deadlines deny.
No model/supervisor reply is treated as human approval.

The private transport root under the Pi agent directory is an explicit write deny
for every execution surface while enforcement is enabled, including widened root
scopes. It contains owner-only bounded files, correlated request identities and
per-parent nonces; symlink queue files are not followed. This is local trusted
extension coordination, not credential secrecy from other same-user processes.
The parent disposes its registration and bridge on shutdown/reload. Runtime SDK
ownership is process-wide across extension module reloads. A session closes its
own command proxies and only the last runtime owner resets the SDK; command IDs
are namespaced so foreground siblings cannot cross-attribute violations.
