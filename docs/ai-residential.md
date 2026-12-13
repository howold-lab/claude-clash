# AI residential protection — local review build

In r62 the explicit routing editor supports exact hostnames, domain suffixes and single IP addresses with optional ports. The profile rule dialog opens the same editor. An explicit destination rule precedes ordinary policy and may intentionally change a service's default route. Loopback and LAN stay direct. Residential admission and its verification endpoints keep their dedicated path. The Claude domain defaults also include the label-boundary suffixes ant.dev, antspace.dev and clau.de. Earlier revision notes below describe the defaults of those builds.


Baseline: official annotated tag `v2.5.8`, tag object
`3fee9e8747c88580b67d28eff892ffc3418c07d4`, commit
`4337bd85758d54d7b9044b2da3c9ac1176eae1f3`. This is an isolated development
fork, not a verified production protection release. No real credentials, proxy
traffic, system-network changes, installation or application launch were used.

## Recovery and network diagnostics

Automatic recovery reports standing consent independently of its phase, together
with the last successful recovery, retry deadline and configuration, core or wake
wait. Observing these fields does not reset the three-attempt backend budget.
After a confirmed verification-entry restore, cleanup retries bind to the restored
configuration even when a subsequent block readback fails. The retry still requires
the blocking barrier, policy readback and listener removal before recovery can proceed.
Continuous equivalent core warnings are combined before journal writes, retaining
their count and timestamps; other events flush the pending warning first.

The protection panel can read live macOS firewall state through the authenticated
Guard service: filter enabled, root anchor attached and outbound block rule loaded.
Older services retain the explicit unverified marker view. Loaded rules do not
prove leak prevention or residential exit identity.

Internal network diagnostics accept only RFC 1918 or IPv6 unique-local targets.
They compare direct TCP with a verified local proxy, identify SSH/HTTP responses
on ports 22/80 and verify TLS and HTTP on port 443. HTTPS retains the original
hostname for SNI, certificate validation and the HTTP Host header while connecting
only to the validated private address. Redirects are not followed. HTTP status
codes distinguish service errors and authentication requirements from connection
failures. The panel also displays the macOS route and bounded IPv4 traceroute. Proxy
acceptance alone is not target availability. Repeated routers suggest a loop,
without declaring the entire VPN disconnected. Probes do not change routes,
reload configuration or restart services, and targets are not journaled.

## Stable upstream backports

Selected fixes from the upstream `v2.5.10` stable history are included without a
dependency or product-version upgrade:

| Commit | User-visible fix |
| --- | --- |
| `0cae907de6` | Pending configuration writes are awaited. |
| `94942b9105` | Scheduled backup settings survive runner startup. |
| `a5b22fa512` | Empty WebDAV settings can be saved. |
| `3953e125b2` | Null rule entries do not break the editor. |
| `4b87634da9` | Big Sur receives required browser polyfills. |
| `3027e2b87f` | Global proxy selection is visible; TS script mode is preserved. |

The sidebar reads the running backend version and packaged build revision.

## Production path

The residential page keeps two independently saved profiles. Each contains its
own private HTTP/SOCKS5 recipe, relay binding, routing snapshot and exit policy.
The existing single recipe migrates to Residential 1; its approved backend policy
is retained, with the legacy page setting available until that profile is saved
or connected again. IPC returns only profile numbers, revisions, relay names and
verification settings, never saved credentials.

Selecting a profile changes only the editor. Saving a profile performs local
validation and an atomic private write without loading the core, probing a remote
endpoint, changing the running recipe or revoking its recovery consent. Editing
the loaded profile also leaves its running snapshot intact; the page marks that
the original configuration is still in use. Pending edits must be saved or
discarded before selecting another profile or connecting.

An explicit connect action checks the selected profile revision, revokes the old
recovery consent and uses the existing blocked load, chain probe, exit
verification and proxy takeover sequence. Only successful verification admits
the new exit. Failure keeps residential traffic blocked; it never automatically
rotates to the other profile. Background recovery uses the last explicitly loaded
snapshot and its approved policy, including while a different saved draft is
being edited. Deleting saved residential data removes both profiles. Ordinary
relay routing remains independent.

Codex uses an independent ordinary relay for its domains, processes and DNS. It
is never admitted through the residential chain, and Claude verification or
blocking does not close its ordinary connections. The ordinary relay remains
configurable in the website-routing panel. Claude retains residential admission
and failure blocking. Old Codex selectors and exact generated rules are recognized
only for upgrade cleanup; they cannot be selected as ordinary transports. Native
resolver cleanup still recognizes the old seven-domain lease, while new leases
cover only Claude.

Remote subscription imports keep their selected download route, request settings and automatic-update preference. The update interval uses an explicit value, the subscription response header, or a 24-hour default. Historical subscriptions without a saved route require an explicit choice before downloading or scheduling. Application-originated proxy requests use the ordinary relay after the fixed Claude and exit-verification domain rules, so residential blocking does not interrupt subscription downloads. Failed requests preserve their sanitized cause without changing transport or retrying through another route.

In r46, imports, scheduled downloads and subscription-file edits only save source
content. They do not reload the core or replace the applied residential session.
Only `proxies`, `proxy-groups` and `proxy-providers` enter the application pipeline;
source DNS, rules and control settings remain in the original file for export.
The application owns routing and DNS. Cards compare a canonical source digest
and profile UID with the applied runtime revision to distinguish saved, pending,
applied and unconfirmed content. Unrelated application setting changes reuse the
pinned source snapshot, so they do not activate pending downloads. Explicit activation validates the candidate
before revoking admission and applying it; residential traffic then needs fresh
exit verification. Atomic source replacement keeps readers away from partial
writes. Reopening the UI does not activate downloaded content.

Controller timeouts, HTTP failures and response decoding failures retain pending
recovery provenance while the guard blocks. They use the existing background
attempt budget, without retrying a request while traffic remains admitted.
Confirmed policy or identity differences remain terminal. The reload barrier
can confirm blocking for an explicit replacement even when the old controller
has a terminal fault; it does not authorize that old session. Safe diagnostic
records include a fixed endpoint label, reason code, HTTP status, elapsed time
and recovery receipt, without response bodies or node credentials. The same
evidence is exposed through the read-only diagnostic status and history.

Subscription cards provide explicit portable Mihomo export. Ordinary export reads
only the selected card's source subscription. Residential export is restricted to
the active subscription and captures its matching loaded session, or rebuilds a
matching saved recipe without loading it into the core. Selected relay transports,
routing and DNS dependencies are retained; residential selectors default to the
egress in the exported copy. The live protection session is unchanged.

Exports omit local control endpoints, secrets, temporary listeners, capabilities
and lease records. Necessary proxy/provider authentication remains in the file.
Native save selection precedes an atomic backend write with mode 0600 on Unix;
credential-bearing YAML is never returned to the WebView. Local file dependencies
are rejected. Exit verification, watchdogs, recovery consent and OS protections
remain application behavior and cannot be transferred through YAML.

Routing has one fixed policy: Claude domains, desktop processes, the
`claude` command-line process and exit diagnostics use the residential gate.
Hostnames containing `claude` or `anthropic`, and the exact telemetry host
`http-intake.logs.us5.datadoghq.com`, use the same pinned relay-to-residential
chain before ordinary relay and whitelist rules. Their UDP traffic is rejected.
The Cloudflare diagnostic at `1.1.1.1:443` shares this gate; UDP on that port is
rejected, while port 53 and other Cloudflare addresses retain their existing routes.
HTTPS paths are encrypted, so browser DoH to the same IP and port also shares this route.
The built-in domestic domains, `.cn`, domestic IP ranges, LAN and local destinations
use independent direct traffic and DNS. Domestic IP rules also classify resolved
destinations when a hostname is absent from the domain list. Explicit whitelist
domains can select direct, ordinary relay or the same verified residential exit as
Claude. Codex and other public destinations use the ordinary subscription relay. Ordinary traffic and DNS never
fall back to residential egress when the subscription is unavailable.
Legacy `all_overseas`, `economy` and `claude_only` settings
deserialize into this same policy, including saved recipes used by automatic
recovery. Legacy public DIRECT entries become ordinary-relay whitelist entries.
Residential exclusions no longer add websites to the residential route. Claude authentication
and content domains include `claude.com` and `claudemcpcontent.com`. DNS policies
are rebuilt for these routes without changing source subscription files. Applying
settings uses the existing blocked reload and explicit residential verification
path. No periodic external probes are added.

Claude process rules precede the whitelist and Codex routes. Unlisted browser and
separate tool requests use the ordinary relay without relying on process identity.
Residential blocking drains identified Claude and residential-chain connections
while preserving ordinary connections, including requests with no hostname.
This applies only to connections entering Mihomo; system-proxy bypass and WebRTC
require separate system and browser protection.

The full-page website-routing and DNS tab stores application-wide domain suffix rules
in `routing-rules.json`, which is included in ordinary configuration backups.
On first use, safe foreign DIRECT suffix rules from the active generated profile
are imported once as ordinary-relay whitelist entries. Entries can be removed without the original
subscription rule silently taking effect again. Subscription switches and updates
do not replace this file. Explicit subscription REJECT rules retain precedence.

New installations default GitHub, GitHub assets, GitHub user content and IPRoyal
to an independent ordinary relay. `deepseek.com` and other built-in domestic domains stay direct by default.
`deepseek.com` default to DIRECT, including their subdomains. Existing saved
rules, removals and DNS choices remain unchanged. Users can select a relay and
select direct, ordinary relay or residential for each domain. A residential rule follows
the active Claude exit profile and blocks matching connections and DNS while that exit is unavailable. Relay
groups follow their current selection without reapplying website rules. Automatic
selection prefers an independent subscription selector over the residential front;
an explicit ordinary-relay selection takes precedence. The ordinary route
and its DNS upstream remain independent of the residential admission gates;
missing relay selections reject that route instead of falling back to DIRECT or
the residential chain. More specific domain rules override their parents in both
traffic and DNS routing. Claude residential routes, fixed Codex ordinary routes and
exit-diagnostic domains, including overlapping parent or child suffixes, cannot be
overridden by whitelist entries.

The supplied 122,121-rule DIRECT export is bundled as local domain and IP rule
sets, with its source hash and reduced entry counts in
`crates/clash-verge-ai-guard/resources/default-direct/source-manifest.json`.
Redundant suffixes and duplicates are removed; exact hosts, IPv4/IPv6, ASN,
country and `no-resolve` rules retain their matching semantics. These defaults
follow the protected scopes and saved domain choices in both routing and DNS.
Previously removed seed routes and migrated subscription DIRECT entries keep
their ordinary-relay behavior. Saved settings are not expanded with the bundled
list, and the rule sets require no downloads or additional probes.

The tab keeps unsaved edits while switching between residential, protection and
routing pages. Pending settings are labeled as unapplied rather than as a failed
relay. Connection samples show actual direct, ordinary-relay, residential and
rejected paths, with the largest residential destinations available for review.
Separate physical residential-front connections are excluded to avoid counting
the same traffic twice. Samples cover active connections observed by Mihomo,
not subscription quota or historical usage, and retain their last sample time.
The sidebar displays the application version and packaged build revision.

Subscription direct classifiers automatically follow the application's
whitelist/residential policy. The legacy `replace_subscription_direct` field is
accepted but no longer controls this behavior. Unlisted subscription domain
DIRECT rules do not expand the whitelist. Supported reject rules remain;
protected or overly broad domain direct rules are rejected.
The original rules remain available for restoration.

The sidebar page imports HTTP/SOCKS5 YAML as data only, edits endpoint/auth/TLS,
selects a static existing front or direct residential connection, previews a
redacted policy and calls native stage/test/enable/block/restore commands.
Direct residential means omitting `dialer-proxy`, never AI → DIRECT. Dynamic
provider/group fronts are rejected; recursive dependencies fail validation.

`cmd/ai_residential.rs` serializes configuration-write then lifecycle ownership.
`transaction::Session` owns the safety state and controller effects under one
mutex. Stage first selects the Claude group to REJECT, reads it back, closes scoped
existing connections, verifies empty and rereads selections. Only then does it
compile/validate and send `PUT /configs?force=false` with an in-memory `payload`.
It repeats blocking and attests mode, group membership, UDP flags and rule prefix
after loading. Timeout is Unconfirmed, never an assumed rollback. Failed block
confirmation prevents applying any secret-bearing configuration. Reload failure
leaves the previous core policy blocked; it does not automatically reopen it.

The original generated nodes/rules are held as a memory-only backup. Restore
requires explicit acknowledgment that protection is removed, blocks/closes first,
and submits the backup. Restored status is Unconfirmed/unprotected. Restoration
is session-only; restarting/reloading reestablishes the blocked overlay. Reapply
from a restored session first installs a credential-free blocked overlay.

The new residential credentials never enter Config runtime, source profiles,
ordinary snapshots, ordinary backups or logs. Only explicit portable export writes
credential-bearing YAML to a user-selected file. As of r5, explicit saving writes a separate private plaintext JSON record. Errors are generic and preview
contains only owned policy. The page clears its imported node list/password on
successful stage; Rust temporaries are dropped after submission. Memory is not
locked or zeroized: crash dumps, OS swap and hostile process inspection are not
covered. Other preexisting subscription credentials retain upstream behavior.

Mihomo v1.19.33 [config route](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/hub/route/configs.go)
parses payload bytes without writing the supplied configuration file.
[Executor](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/hub/executor/executor.go)
restores cached selection only when store-selected is true; the compiler forces
false and puts REJECT first. The app additionally skips owned groups in saved
selection restoration and prevents direct selector edits through its UI APIs.

## Safety boundary and lifecycle

Each protected selector is exactly `[REJECT, AI Residential Egress]`. Domain and
process UDP rejection precedes its TCP rules and all subscription rules. Final
enhance generation and final disk serialization reconstruct the blocked overlay
after scripts/merges. Rule mode and process lookup are forced. Global/direct mode
and raw frontend core mutation APIs that bypass the transaction are disabled.

Startup and core stop invalidate the session. Config reload/profile switch must
confirm blocking before proceeding. Disks contain a deliberately unavailable
credential-free residential placeholder, so startup is always blocked; r5 can reload an explicitly saved recipe.
The production Rust task checks every two seconds, independent of React/windows.
It detects selector/policy changes, probes the residential node and blocks on
unknown or transport failures. A poisoned session triggers emergency blocking
with a fresh adapter while status remains Unconfirmed. Native NSWorkspace sleep
and wake notifications increment an epoch; work spanning that epoch cannot
report success or retain permission. Automatic recovery pauses during sleep and
until wake invalidation completes. Interrupted attempts do not consume or reset
the remaining failure budget; late results and stale wake tasks cannot reopen
recovery. Manual verification and protected selector writes share this power gate.
Long wall-clock gaps and slow probes also
invalidate the session. This is not an OS packet barrier during suspend/resume.

Manual enabling requires the current configuration generation and successful
current probe. Healthy periodic probes never automatically enable; r5 has a separate clean-exit recovery gate. 429/5xx are not link
failure diagnoses. The real delay API loses error provenance, so failed URLTest
is Unknown and conservatively blocks, rather than inventing an auth/line fault.
No exit-IP verification is claimed: URLTest is not proof of residential egress.

Residential scopes are audited in `config::SCOPES` for Claude, including
downloads.claude.ai. Codex domains and processes have separate ordinary relay
rules that precede the residential fallback. They do not route an
entire browser. Shared OpenAI domains also route other OpenAI pages through the
ordinary relay. Process/helper names, unknown domains, IP-only
flows and traffic not entering Mihomo remain unverified. Only connections handled
by a running Mihomo are protected. App/core exit or crash removes that boundary.
No NetworkExtension, system firewall or dedicated browser is added.

## Isolation

App name `AI Residential Guard`; bundle identifier
`local.ai-residential.clash-verge`; data directory
`~/Library/Application Support/local.ai-residential.clash-verge`; distinct
`ai-residential.sock` in the current user's Darwin temporary directory. The
sidecar uses its own `ai-core.lock`, not upstream shared sidecar ownership.
Mixed/SOCKS/HTTP defaults: 17997/17998/17999; no TCP controller is exposed.
Service-mode startup/install/repair/removal are disabled in this build. TUN,
iptables and NTP writes are forced off in final runtime generation. Auto system
proxy, autostart and upstream updating are disabled; update endpoints are empty,
updater capabilities removed, deep-link scheme is `ai-residential-guard`.
The fork never imports the original app's configuration directory automatically.

The isolated build never treats the upstream service's listener as reusable.
An occupied or unverified mixed port blocks startup without automatic renumbering.
System proxy writes and guards are disabled, including startup and exit cleanup;
manual enable returns an error. The available OS API cannot prove exclusive
instance ownership or atomically compare and clear another application's settings,
so matching endpoints and an owned sidecar are not treated as a proxy lease.
Configure client applications explicitly after verifying the Guard listener.

## Review and remaining acceptance work

Dedicated failure review covered cached selection, ambiguous load, rollback,
existing connections, selector tampering, global-mode bypass, serialized apply,
stale generation, watchdog failure and sleep/wake invalidation. Two bugs found
by the fake integration tests were fixed: request futures constructed outside
the Tokio reactor and nonblocking accepted mock sockets. Review also added
refusal of reload after a failed barrier and detection of externally reopened
selectors. This was a focused self-review, not an independent audit.

Outstanding: real macOS process/domain coverage, real sleep/wake timing, shutdown
with active connections, real residential/front/auth failures, packet capture to
confirm UDP and leak behavior, in-memory payload behavior against a running real
core, and exit IP bound to the same chain. No signed/notarized production release
or installation approval is implied by a successful debug bundle build.

## Reproduction

Rust 1.99 is required by `rust-toolchain.toml` and `src-tauri/Cargo.toml`.
The workspace uses `.rustup`; the user's default toolchain is unchanged.
Dependencies/resources came from official repo prebuild sources. Resource
installers and DNS scripts were downloaded but never executed.

```sh
cargo +stable test --manifest-path crates/clash-verge-ai-guard/Cargo.toml --offline
cargo +stable clippy --manifest-path crates/clash-verge-ai-guard/Cargo.toml --all-targets --offline -- -D warnings
RUSTUP_HOME="$PWD/.rustup" cargo +1.99.0 clippy -p clash-verge --all-targets --features clippy --offline -- -D warnings
RUSTUP_HOME="$PWD/.rustup" cargo +1.99.0 test -p clash-verge --features clippy core::ai_residential::tests --offline
node node_modules/eslint/bin/eslint.js -c eslint.config.ts --max-warnings=0 src
node node_modules/typescript/bin/tsc --noEmit
node node_modules/vitest/vitest.mjs run
node scripts/check-architecture.mjs listen emit invoke
node node_modules/vite/bin/vite.js build
```

Native fake API tests need permission to bind temporary Unix sockets; they do not
start Mihomo or any TCP listener. `clippy` feature skips packaging, so its success
alone is not an application build. The offline example emits a redacted report
or, with `--test-config`, a credential-free fixture; that fixture previously
passed Mihomo v1.19.33 `-t` syntax validation without a running proxy.

## Latest verification

- 27 standalone Rust safety/transaction tests passed; all-target standalone Clippy passed.
- Full frontend ESLint and TypeScript passed; 48 Vitest tests in 12 files passed.
- Vite production bundle and architecture checks passed.
- Rust 1.99 application all-target Clippy passed with `clippy` feature.
- Native fake API and isolation tests and the final debug app bundle are recorded
  in the delivery report next to the source patch. Full upstream Rust integration
  suite was not run, because this task is limited to isolated/offline behavior.
- The preexisting unused `tray-icon` Cargo patch warning remains.

Installation is a separate approval step: confirm the final artifact/hash and a
new destination such as `~/Applications/AI Residential Guard.app`, copy only that
bundle, and leave the existing Clash installation/data untouched. Do not launch
or alter Gatekeeper/quarantine settings automatically. This local arm64 debug
bundle has no Developer ID notarization; a Gatekeeper refusal requires an approved
signing/distribution solution, not bypass commands. First real activation and
system routing changes require separate authorization and network acceptance.

## Revision 2: local controller diagnosis and compact UI

The first adapter rejected Mihomo's mode-0666 socket even inside the current
user's mode-0700 temporary directory. The revised adapter requires a real socket,
a real immediate parent directory owned by the current user with no group/other
access, and a socket owned by that user or root. It canonicalizes the parent and
rechecks parent/socket device and inode before requests. Public directories,
foreign ownership, socket/parent symlinks and replaced sockets fail closed. This
uses the private filesystem boundary; it does not chmod existing files or add a
public API. It does not isolate another process running as the same user.

The UI now separates configuration, testing and protection, reports sanitized
operation stages, and polls a nonblocking status snapshot. Entry-string import
and single-node YAML import automatically save the selected residential profile;
multi-node YAML waits for an explicit node selection and then saves it. Relay and
exit-verification settings may be completed after saving, before connecting.
Saving never loads or verifies a residential connection. Advanced fields and rules are collapsed. A
successful current test is required before manual enable. SOCKS/HTTP settings
now default to 17998/17999 consistently with the isolated template; existing
saved values are preserved. The mixed entry stays 17997.

Visual QA used the production page component with an injected fake API and
fictional credentials at 1000x820 and 760x820. No real proxy was tested. Read-only
inspection found the independent application already exited and its old socket
refusing connections; that is distinct from the fixed permissions rejection.

## Revision 3: empty connection snapshots

Official Mihomo v1.19.33 `tunnel/statistic/manager.go` lines79–89 initializes a
nil tracker slice and returns it in Snapshot; lines116–120 expose the field without
omitempty. `hub/route/connections.go` lines22–26 returns that snapshot directly.
Sources:
- https://github.com/MetaCubeX/mihomo/blob/v1.19.33/tunnel/statistic/manager.go#L78-L89
- https://github.com/MetaCubeX/mihomo/blob/v1.19.33/hub/route/connections.go#L22-L26

The credential-free fixture reproduces that observed wire shape with synthetic
zero counters. The guard adapter now distinguishes explicit null from a missing
field using a required custom deserializer. Only successful HTTP responses with
explicit null or a valid array count as connection snapshots. Missing fields,
wrong types, invalid JSON and HTTP errors fail closed. Nonempty entries require
id, metadata/host and chains; optional process/sniffHost remain optional.
The sole native guard connection reader serves both cleanup and its verification;
no other protection reader requires a parallel change. Both REJECT readbacks,
connection cleanup and the final recheck are unchanged. The production fake API
transaction now uses the null fixture instead of an empty array.

## Revision 4: preserve probe diagnostics without changing safety decisions

Read-only r3 diagnosis confirmed both dedicated selectors were REJECT and the
30 protection rules preceded existing AI rules. The mixed listener was127.0.0.1:17997,
with TUN and macOS system proxy disabled. Existing AI selection is deliberately
independent; a failed test never automatically selects residential or DIRECT.
No residential authentication failure was established.

The plugin delay helper maps some non-success responses to delay0 and may log
raw response messages. The guard now uses the same controlled local socket to
inspect status directly, discarding raw error bodies. It retains only fixed
reason codes, numeric control-API status, elapsed time and the fixed test target.
A control-API status is explicitly not a target website status. Missing/zero
latency, invalid responses, local transport errors and non-success API responses
remain Unknown and follow the same blocking barrier. Core probe timeout remains
2000ms; the local request is bounded to5s. No retry, target change or automatic
allow was added. Invalidation clears displayed diagnostics.

UI explains dedicated groups and the need for client traffic to enter the mixed
listener. On macOS it reads effective settings using scutil --proxy and reports
disabled, matching, other, partial, PAC/auto-discovery or unknown. It does not
execute PAC, expose its URL, change settings or claim matching settings prove
traffic coverage. Applications may ignore system proxy settings and bypass rules
still apply. The read is outside the protection-session lock.
This revision fixes missing diagnostic information and routing explanation; it
does not establish or repair residential reachability. Live authentication and
system routing require separate approval; replacement/start is handled separately.


## Revision 5: saved residential configuration and clean restart recovery

Explicit **Save and test** stores the recipe (including plaintext authentication),
front name, credential version, configuration fingerprint and recovery intent in
`~/Library/Application Support/local.ai-residential.clash-verge.residential-private/settings.json`.
This is a small private JSON store, not encrypted storage or Keychain. Its sibling
location is outside the ordinary app backup/restore directory. Normal Config,
profile exports and frontend status contain no recipe. System backups, disk
forensics, swap and another process running as the same user are outside this boundary.

Directory ownership/mode 0700 and file ownership/mode 0600 are checked. Ancestor
symlinks and group/other-writable ancestors are refused. Directory-descriptor-relative
open/rename, no-follow opens, hard-link rejection, an exclusive process lock,
file/directory fsync, bounded strict JSON and monotonically checked versions guard
updates. Existing unsafe paths are never chmodded. Clear writes a credential-free
versioned tombstone and removes the in-memory residential payload only after the
normal blocking barrier. Logical deletion is not secure erasure.

The actual interactive quit/restart path (`feat/window.rs::clean_async`) captures
Ready intent before core shutdown and writes Clean only after successful cleanup.
Startup first atomically consumes Clean as Recovering. It checks profile fingerprint,
cancel epoch and credential version, then uses the same blocked-load-policy-test-enable
transaction as manual activation. Only a current healthy test can enable it. Crash,
forced/session-ending exit, failed shutdown, faults, manual block and reload/sleep
invalidation never create Clean. Running/Recovering found at boot becomes Fault.
These cases retain the recipe so the user can explicitly reload/test without retyping.
Normal clean quit/reopen and in-app restart are supported; OS session-ending cleanup
is conservatively considered uncertain and requires manual recovery.

The UI offers saved loading without returning credentials to React, default explicit
saving, optional session-only use, recovery intent/error status and confirmed clear.
Changing the session-only choice does not silently delete older saved content.
The recovery path never changes mixed port or system proxy settings. No historical
chat credentials are imported. Development tests use fictional data and fake kernels.


## Revision 6: command preflight and observable ingress

The r5 command validated the already protected runtime directly with `compile`,
which rejects the reserved names it contained. `config::prepare` now normalizes
owned overlays and validates the plan for both preflight and Session application.
The save command returns static structured stage/code errors; unknown errors no
longer inherit an unrelated prior block phase. A regression reproduces the old
failure and exercises command preflight, private fake save/read and Session load
with mixed-port 7890 preserved in the submitted memory payload.

Read-only sanitized startup logs established a mixed listener bind failure
involving 7890: address already in use at local log time 2026-10-23 11:10:47.
A later lsof check did not find a visible current listener on 7890, so the historical
occupying process is not identified. Static inspection and the synthetic regression
do not show the residential compiler zeroing the port. Mihomo v1.19.33 `hub/executor/executor.go` lines177–194 returns
before recreating top-level listeners when force=false. Thus existing memory
reload cannot repair an already absent listener. This revision does not silently
change that flag, reopen ports, rewrite user settings or claim this live issue fixed.

Read-only evidence reads an explicitly present numeric mixed-port from the core,
checks the same sidecar PID's TCP LISTEN entries via bounded lsof on macOS, and
summarizes currently visible Claude connections. Only audited domain-scope labels
and chain classifications leave the backend, not connection IDs, private hosts,
credentials or full history. Snapshot timestamp and generation accompany the data;
a generation/PID change discards evidence. Missing/invalid responses stay unknown.
An observed residential chain requires the Claude group and residential node,
with no DIRECT. Current connection snapshots can miss short connections; empty
snapshots do not prove coverage. Actual listening does not prove app ingress.

The page centers on configuration and evidence; emergency block moves to advanced
controls. The background watchdog and manual fault recovery policy are unchanged.
Both IP-echo and Claude-server-seen-IP remain explicitly unverified. There is no
new probe listener, no real probe and no invented exit address.

A future probe channel must be authenticated, loopback-only, short-lived, bound to
the same residential node and credential/generation/cancel epoch, with an exact
HTTPS destination allowlist, redirect refusal and deny-all default. It must not
permit arbitrary CONNECT destinations or ordinary Claude traffic while protected
groups are blocked. Isolation must be tested before exposing such a channel.
A third-party echo proves only the egress seen for that request; rotating providers
may use a different egress for Claude. Claude's observed IP needs trusted target-side
evidence; without it the field stays unverified. This channel is not implemented in r6.


### r7 controlled verification

An explicit verification action, available only for a configured Blocked generation,
creates a temporary authenticated HTTP listener on 127.0.0.1. Independent 256-bit
random username/password values are memory-only. Its subrules allow only TCP 443
for api.ipify.org and claude.ai; UDP and every other destination are rejected.
The Rust client sends only GET https://api.ipify.org?format=json and GET
https://claude.ai/, with certificate validation, no cookies, no redirects, no
environment proxy/direct fallback, a 12-second request deadline and 16-second
per-target outer deadline. Echo bodies are capped at 4096 bytes. Claude bodies are
not consumed. Controller snapshots are capped at 1 MiB.

The core PID must own the temporary port. Evidence requires a live connection
matching the random inbound user, listener name/port, exact host/443/TCP, and the
residential chain without DIRECT/REJECT. A short-lived connection may disappear
before observation: that outcome is unverified, never an inferred success. A valid
echo IP is published only with its route evidence; Claude's HTTP response and chain
are separate and never establish its server-observed IP. 429/5xx are service status,
not a residential outage classification.

Verification holds configuration/lifecycle/session ownership. Both business groups
remain REJECT, and requests are cancelled on epoch changes. The original in-memory
payload is retained and restored even if loading the temporary payload times out.
Cleanup requires the usual two-group readbacks/connection cleanup, policy validation
and the temporary port explicitly refusing TCP connections (TIME_WAIT is not a listener). Failure invalidates configuration and
latches Unconfirmed; no result can enable a group. The saved recipe is not rewritten;
resume is conservatively latched Manual before starting. Credentials and temporary
capabilities do not enter ordinary Config, exports or backups. Restart/crash does not
re-arm permission. Ordinary runtime/watchdog behavior is unchanged.

Offline tests cover transaction cleanup/cancellation, exact payload restoration,
port preservation, capability/name validation, route binding and a loopback fake
407 proxy. They do not replace a running Mihomo isolation test or real residential
verification. No production listener or external residential request was created
while developing r7.


The pinned packaged Mihomo v1.19.33 core also passed isolated integration checks
using generated fixtures from the production compiler. A child-process macOS sandbox
allows outbound connections only to one loopback mock proxy port; no production
socket/config or real credentials are used. Checks cover auth rejection, both exact
allowed hosts, non-allowlisted hosts, non443/IP literals, no UDP listener, ordinary
Claude REJECT, active tunnel cancellation, repeated memory-overlay restoration and
no residual listeners. Actual rule logs confirm REJECT rather than merely relying
on sandbox denial; actual connection metadata matches the evidence schema.

This exposed and fixed a cleanup false-positive: a closed TCP listener's port may
remain non-bindable due to TIME_WAIT. Cleanup now accepts only an explicit TCP
ConnectionRefused result; a live listener, timeout or other error remains unconfirmed.
Failure-to-clean/restore and stale-result closure remain covered by transaction fakes;
external TLS/service behavior and real residential failure containment remain untested.


### r8 setup diagnostics

A screenshot showed the local core URLTest API returning504 at2001ms with a2000ms
budget. This is not the target HTTP status and cannot identify authentication,
proxy reachability or target reachability. Setup/manual tests now use10000ms only
after the REJECT barrier is confirmed. Runtime and pre-enable freshness checks
retain2000ms; a longer successful setup probe never bypasses the fast pre-enable
check. Blocked sessions still audit policy/selectors but do not repeatedly send
external health probes or overwrite a manual diagnosis. Epoch invalidation and
sleep handling remain in force; setup resets the monitor clock after completion.

The sticky header now shows actual listener evidence separately from the configured
mixed port. Read-only diagnosis found a startup bind conflict for7890, with no
listener later and system proxies disabled. The historic occupant is unknown.
No production restart, rebind, port change or real proxy test was performed. The
software changes do not establish why the actual residential URLTest timed out.

## Local DNS integration request (2026-10-27)

New page actions use the fixed whitelist policy: subscription nodes remain
relay choices for the saved residential proxy, never protection-group fallbacks.
The recipe persists routing through stage/save and saved-load transactions;
subscription regeneration reapplies it. Custom whitelist domains can use the
ordinary relay, explicit DIRECT or the verified residential exit. Claude process
rules precede the whitelist, and public UDP on either proxy route is rejected.
Legacy routing-mode values cannot enable
an unrestricted ordinary-relay fallback; TUN still requires the existing explicit user workflow.

Whitelist DNS uses an inline classical provider derived from the same direct
DOMAIN-SUFFIX and DOMAIN-REGEX rules, preserving trailing wildcard semantics.
Original providers, DNS and routing are retained for restoration. Missing or
disabled DNS and absent/duplicate protection groups fail compilation. Required
existing fields are nameserver with TCP-based transport, direct-nameserver, and
IP default-nameserver; no resolver service is invented. DNS domain policies are
rebuilt for the fixed routes; conflicting upstream addresses still require an
explicit DNS choice.

Subscriptions retain only node dependencies: node address aliases, aliases of node DNS servers, and explicit independent node DNS upstreams. A legacy local node resolver is expanded to its original independent upstreams before application DNS is merged. Exact node resolver policies survive general DNS overrides; business DNS and unrelated hosts entries remain application-owned. Unsupported node resolver configurations are logged and retain application node DNS rather than preventing the subscription from loading.

Application routing replaces ordinary subscription proxy routing. Supported
REJECT rules are retained after LAN exceptions. Domestic destinations use
DIRECT independently of both proxy paths, and subscription DIRECT rules cannot expand the whitelist. Other DIRECT rules or unsupported REJECT expressions fail
with a migration conflict; arbitrary rule expressions are not silently accepted.

Exit-cancellation recovery runs on a blocking worker to avoid nested runtime
entry. Service identity reads have a three-second timeout. Connection cleanup
stops queuing further closes after failure, still performs readback and remains
unconfirmed. Completed frontend operations release their controls independently
of subsequent status refresh. The screenshot's precise request was not traced;
these changes address identified code paths, not a claimed live reproduction.

This candidate does not migrate the exact-CDHash DNS helper or resolve the
prior Documents/authtrampoline access failure. No live configuration changes,
functional tests, application launch or installation are part of validation.

## Native Mihomo DNS transition (2026-10-27)

The native build no longer starts the application DNS gateway or calls the
legacy DNS helper during ordinary operation, takeover, exit or restart. Listener
readback belongs to the managed Mihomo PID. DNS uses the protected residential
group, and default TUN DNS hijack is supplied only when absent; TUN is not enabled
by this change. Existing enhanced-mode and IPv6 settings are retained.

Legacy owned resolver leases block native startup until separately authorized
cleanup succeeds. The settings page reports those leases without changing them.
Historical CLI code remains for migration compatibility; it is not a new upgrade
service, and native builds cannot enroll the retired gateway. Saved recipes with
no routing policy require explicit loading before automatic recovery.

Only traffic captured by Mihomo is covered. There is no system-wide guarantee
after core exit and no claim to block arbitrary application DoH or WebRTC.
No system cleanup, privileged uninstall, old-version deletion, installation or
functional testing has been performed for this source transition.

## r28-rev9q – rev9ac (2026-10-28)

Field fixes found with real traffic on the installed build; user guide and release
workflow are in `docs/ts-clash.md`.

- Takeover: the verify step cycles the guard barrier, so the generation advances;
  takeover now follows the generation the report and the status readback agree on
  instead of failing with `generation_changed`. Unmapped backend errors are resolved
  through the credential-free attempt journal code instead of `unclassified_failure`.
- Diagnostics: every verification exchange is logged and journaled, including the
  early-return paths (`listener_unconfirmed`, controller, client setup). Controller
  failures are logged instead of written to stderr.
- Guard service attestation is cached for 5 s per core readiness generation and pid.
  Listener checks bypass the cache, because the attested port list changes when a
  verification listener is installed.
- Connection snapshots: Mihomo reports `destinationIP: ""` for unresolved domain
  targets; it now decodes as no address instead of failing the whole snapshot, which
  had made blocking unconfirmable and refused profile reloads.
- A transient control failure no longer keeps reporting against later operations.
- Startup port probe: a wildcard guard refused only by stale client sockets is cleared
  when the claimed address itself refuses connections.
- Imported subscription `DOMAIN`/`DOMAIN-SUFFIX` DIRECT entries become ordinary-relay
  whitelist entries unless they could cover a fixed service or diagnostic domain, or are a bare TLD.
  Existing application-wide whitelist entries preserve their explicit relay or direct target.
- Automatic takeover: after one successful manual takeover, whenever the guard returns
  to Blocked (launch, port change, restart) the same verified flow runs again; failures
  stay blocked and stop after three attempts. Rust owns recovery and its retry budget,
  so destroying or recreating the WebView does not interrupt or restart it. The private
  saved record retains the exit policy and the complete routing policy. Recovery only
  rebinds the saved relay; it never requests the bundled default routing scope. Manual
  mutations revoke standing consent before waiting for configuration ownership and
  supersede stale recovery results. New consent is bound to the completed manual load
  receipt and generation. Legacy browser consent may migrate once before any manual
  operation; recipes without a routing policy still require explicit loading.
  A failed status read retains the last observed phase and failure count with an
  unavailable notice; the next successful read reconciles them with the backend.
- IPv6 defaults to off.
- Kill switch (`core/kill_switch.rs`, opt-in, macOS): a pf anchor
  `com.apple/tsc-killswitch` lets root-owned sockets (the managed core) and loopback
  out, allows ordinary users only to LAN, the bundled domestic ranges and listed
  addresses, and drops the rest. Passes are stateless so connections open at load
  time survive. Loading is guarded by a 60 s privileged dead-man timer that removes the
  rules unless the app confirms its applicable connectivity checks. A private FIFO
  carries the keep/rollback decision and the privileged result, so failed checks request
  rollback immediately instead of adding a 60 s sleep. The helper confirms an empty
  anchor and releases the pf token before acknowledging rollback; failures remain
  unconfirmed. The timer remains independent of the WebView. Overseas
  blocking is reported as unverified if no suitable reachable probe is available.
- Cloudflare Tunnel compatibility uses the documented `region1.v2.argotunnel.com`
  and `region2.v2.argotunnel.com` IPv4/IPv6 endpoints, restricted to TCP/UDP 7844.
  A separate immutable pf table keeps these addresses out of the unrestricted
  allowlist. Equivalent destination/port rules precede the managed UDP rejection
  but follow residential rules, preserving Claude and diagnostic routing. Shared
  Cloudflare HTTPS addresses and port 443 receive no direct exception. Quick Tunnel
  API requests still need an explicit HTTP proxy when the connector ignores the
  system proxy. Installation and restart do not replace an already loaded pf
  anchor; activation requires the existing manual protection enable flow, after
  protected applications are closed. Upstream port filtering can still prevent
  a tunnel connection.
- UI: the residential-connection card treats `Ready` with verified exit evidence as
  passed; the automatic takeover's verification report is shared with the page.
- Ordinary proxy chains reject invalid, skipped, busy and failed runtime updates,
  preventing the UI from selecting the exit node after an unapplied chain update.


## Chrome WebRTC setup

The protection page links to Google's WebRTC Network Limiter in the Chrome Web
Store. On macOS the link opens in Google Chrome; Chrome requires the user to
confirm installation. In the extension's options, choose “Use my proxy server
(if present)” to disable non-proxied UDP; this is not the fresh-install default.
Installation and the option alone do not verify the active browser profile or
residential exit. The extension can affect audio, video, and screen sharing and
can be removed through Chrome's extension management.

Connection details are snapshots, not proof that all traffic is protected.
Restoring the loaded-before configuration removes the AI guard from the core;
it does not restore unrelated system network settings.


## Status and recovery accuracy

A boot-time relay list that is not ready is retried and is not presented as an
empty configuration. Automatic takeover reports failures and stops after three
attempts; a user can retry after the required state is confirmed. Each restore
operation requires a fresh confirmation.

A status read reuses one fresh listener attestation only within that request,
then rechecks the owner, core generation, operation epoch, and age. The macOS
kill switch still reads only its boot-scoped record, not live pf state. If no
reachable overseas target is available, the blocking result is unverified.
While an enable record exists, allowlist changes are staged without privileged
writes and take effect only after disabling and re-enabling protection. The
actual pf state remains unverified without additional authorization.


Admission uses a short-lived, single-use receipt produced by the completed
backend exit verification. It is bound to the loaded session, protection
generation, and exact configuration; enabling rechecks local identity and rules
instead of issuing a duplicate external probe. The admission limit does not
expire evidence after the session has entered Ready.

Temporary control-sampling failures leave protection unconfirmed and preserve
their retryable cause across blocking and later monitor checks. Existing automatic
consent permits a local blocking confirmation followed by the full takeover
verification; it never reuses earlier exit evidence as permission to reopen.
Confirmed policy, selection or identity changes require manual recovery. History
uses separate labels for unavailable samples and confirmed mismatches. Older
`policy_unconfirmed` records do not distinguish those outcomes.

## System proxy service transactions

System proxy acquisition and restoration use the installed Guard service rather
than creating foreground macOS authorization rights. The service authenticates
the active owner session, verifies that the requested port belongs to its core,
and compares the preferences revision and proxy snapshot under the native
preferences lock. Acquisition also requires the requested network service to be
the current primary service. Restoration targets the originally owned service,
including after a primary-service switch or when no primary service is available;
the exact revision and snapshot must still match. Conflicts fail without writing
or falling back to direct mode. The app retains its private recovery snapshot and verifies the
committed revision and settings before reporting success.

An acknowledged lease can be reacquired when the owner and effective proxy
settings still match, including after macOS rewrites empty bypass or disabled
PAC defaults. Recovery keeps the initial proxy settings and obtains a new
acknowledgment using a fresh token, the exact current snapshot and current
preferences revision. Real proxy, bypass, PAC or owner changes still fail this
equivalence check; an unacknowledged lease cannot use it.

Recovery records retain a separate original snapshot for each acquired network
service, including inactive services after the primary network changes. Acquiring
the new primary does not restore an older service or replace its original snapshot.
An acknowledged preferences commit advances another record only when its prior
revision and exact proxy settings were verified, its settings remain unchanged,
and the final global revision matches the service acknowledgment. External edits
do not receive this revision update. Uncertain records remain pending and prevent
an unconfirmed cleanup from being reported as a successful exit. A timed-out
request can still commit later, so a pending record is retained even when a
readback has not observed its settings; it also prevents port changes. Legacy
records remain readable. A newly acquired service preserves its current settings;
an older unknown owner's earlier settings cannot be reconstructed. Before rolling
back to a version that supports only one service, complete restoration with the
new version so additional recovery records are not lost.

Failures proven to precede commit dispatch restore the previous recovery record
and session ownership flag, allowing a later retry. If that local cleanup fails,
the pending record remains. The proxy switch accepts restoration only after all
records are restored, retired, or confirmed untouched; a partial restoration
reports pending ownership and publishes the observed state.

Manual takeover reports fixed categories for a changed primary network, changed
proxy settings, unconfirmed ownership and unavailable recovery records. Arbitrary
native error contents are never shown or persisted as diagnostic reasons.

Before stopping the service core, the app restores only a snapshot it still owns.
If a prior snapshot is itself an equivalent TS clash proxy configuration for
the same loopback port, recovery disables those proxy entries rather than restoring a
listener that is about to stop. Other proxy endpoints, PAC settings and unrelated
preferences retain their saved values. Ownership and service revision checks
still gate the restore, and the existing system firewall policy is unchanged.
The Guard service skips upstream's unconditional proxy clearing; foreign edits
are left untouched. Guard clients and services require protocol revision 6 for
this lifecycle contract. Installing or updating the service may still require
administrator authorization; normal proxy operations do not open that dialog.

## Residential connection interface and verification

The page prioritizes the current exit observation, its timestamp and its policy
basis. Five compact status indicators replace the repeated explanatory columns;
diagnostics and protection boundaries are available on expansion. Saved node
credentials are collapsed, while first-time setup opens the node editor. The
page header keeps emergency blocking available during any connection operation.
Malformed expected IPs are rejected before loading a saved configuration. Routing
scope is presented separately from application capture through system proxy or TUN.

Exit verification runs once per connection or manual verification request.
The normal flow uses gstatic for initial connectivity and ipify for exit echo;
dynamic residential policy also queries IPPure. Ready connections do not schedule
periodic exit queries, and saved renewal preferences from older versions are
ignored. Automatic recovery still verifies each new connection after an
interruption. Local core, configuration and link watchdogs continue to block on
invalidated evidence or connectivity failure.

The native status includes the most recent connection or manual exit verification.
An observation is displayed only while its generation and loaded-session receipt
match current verified evidence; an unreadable, invalidated or restored session
does not retain the old IP. Fixed policy compares an independently confirmed
residential IP and does not classify IP type. IPPure supplies third-party
classification. Neither basis proves what an actual Claude request sees.


## Optional Google login residential routing

The website-routing panel offers a default-off Google login setting. Saving and
applying it routes only the exact hosts `accounts.google.com` and
`oauth2.googleapis.com` through the current verified residential gate. These
domain rules precede custom whitelist and ordinary process rules. Their DNS
questions use the same residential resolver policy; unavailable residential
access blocks the login hosts without changing the ordinary relay or VPN routes.
Existing subscription rejection rules remain authoritative.

Disabling the setting restores the previous rules and DNS output. Enabling or
disabling follows the existing explicit apply transaction and residential
verification; merely editing the switch does not apply it. Google responses are
not health probes, and account challenges do not trigger residential recovery.
Search, video, file downloads, browser-wide process rules, system DNS, and the
separately owned firewall/resolver scope are unchanged. Requests that bypass the
proxy are outside this setting's coverage.

Routing is by hostname, so background requests on the same login hosts also use
residential traffic. The connection panel shows their current connection counters
inside the residential total, not provider billing or monthly usage. A stable
exit does not guarantee fewer challenges or remove two-step verification. No
account credentials, OAuth URLs, or tokens are collected for this setting.

## Automatic DNS configuration

The website-routing panel stores an application-settings, Cloudflare/Google DoH or
custom HTTPS/TLS DNS choice in the same application-wide record. The legacy
`subscription` wire value now selects saved application upstreams. Missing
business, direct and bootstrap lists receive application defaults; explicit
nonempty settings still have to pass validation. Managed choices replace overseas upstreams
and rebuild domain DNS policies to follow the application's website routing,
preserve existing independent local and node/bootstrap resolvers, and fill
missing bootstrap lists with Ali/Tencent resolvers. Unlisted public DNS uses the
ordinary relay; domestic DNS uses independent direct resolution, while custom whitelist DNS
follows its selected residential, ordinary-relay or direct upstream. The original
DNS mapping remains available for configuration restoration; system DNS and
browser secure-DNS preferences are unchanged.

Raw subscription DNS and rules do not enter the application runtime. Existing
saved application DNS settings remain independent of subscription downloads.
The guard library continues to support legacy selector migration when used on
an already generated configuration or export. Transport, TLS and interface
options still require a compatible explicit managed DNS choice; an incomplete
protected configuration is rejected before runtime application during a profile
switch. Cold startup retains its blocked repair configuration. Independent node
resolvers accept untagged upstreams or the exact `#DIRECT` route and are preferred
for node and hosts-alias DNS policies.

The manual DNS check queries four fixed domains through the current owned
Mihomo controller. It requires an applied configuration and a verified Ready
residential session, validates matching DNS questions and nonempty A answers,
and rejects results after the core, operation epoch or loaded session changes.
The UI distinguishes the configured path from successful name resolution.
Mihomo may answer from its cache; this check does not observe the resolver's
network exit or prove browser-wide or system-wide absence of DNS leaks. No
periodic DNS query is scheduled.

## Rule-driven process lookup on macOS

Protected runtimes use `find-process-mode: strict`. Final configuration validation
rejects a missing or different value, including overrides introduced after
compilation. Mihomo can skip process lookup when an earlier LAN or domain rule
already selects the route. Existing process-name rules still request lookup when
matching an otherwise unclassified connection; process lookup is not disabled.
Residential verification, the blocked default selector and VPN intranet rules
retain their existing contracts.

This reduces process-table queries compared with the previous `always` setting.
It is a mitigation candidate for the six macOS 26.2 crash reports involving
Mihomo, not a confirmed fix for the reported kernel lock cycle. Native checks
with the r58 core cover domain blocking, residential chaining and intranet route
selection. Process-only routing could not be verified in the unprivileged local
environment: both lookup modes receive an empty PCB table. Privileged process
attribution and sustained stability still require validation on the affected Mac.

The r60 macOS compatibility package replaces Mihomo's Darwin process discovery
with per-process socket inspection through `proc_pidinfo` and `proc_pidfdinfo`.
It does not query `net.inet.tcp.pcblist_n` or `net.inet.udp.pcblist_n`. PID hints
only prioritize candidates; socket ownership is read again for every connection,
so a cached port cannot select a previous owner. TCP/UDP and IPv4/IPv6 process
rules remain enabled, including the existing UDP wildcard-address fallback.

`tools/macos-release/mihomo/build.sh` builds the pinned v1.19.33 source with the
Darwin overlay and Go 1.23.4, retaining macOS 11 support. Both bundled core slots
use this compatibility build; changing to the alpha slot cannot restore the old
query path. Guard's macOS in-app upstream core replacement is disabled so it
cannot discard the compatibility change. Update the application from the website
to obtain a vetted replacement. The package includes the corresponding sources.

This removes a concrete process-discovery path implicated in the investigation;
the truncated reports do not prove which syscall originally entered the kernel
lock cycle. Isolated routing and ownership checks do not establish sustained
stability on macOS 26.2. The affected Mac still needs a prolonged validation run.
