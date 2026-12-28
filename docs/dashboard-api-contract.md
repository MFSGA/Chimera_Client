# Built-in Dashboard API contract

The built-in Dashboard consumes the Controller over HTTP and WebSocket. The
wire handlers under `clash-lib/src/app/api/` define the serialized response;
the Dashboard's corresponding TypeScript models live in
`clash-dashboard/src/lib/api.ts` and `clash-dashboard/src/hooks/useFlows.ts`.
These models are maintained in both languages rather than generated from an
OpenAPI document, so the executable contract is the paired Rust response tests
and the Dashboard TypeScript build.

| Dashboard data or action | Controller route | Dashboard model | Contract coverage |
| --- | --- | --- | --- |
| Version and runtime capabilities | `GET /version`, `GET /capabilities` | `Version`, `Capabilities` | `api_smoke_tests` |
| Current settings and reload | `GET /configs`, `PATCH /configs`, `PUT /configs` | `ClashConfig`, `PatchableConfig` | `api_smoke_tests`, `api_tests`, `api_reload_tests` |
| Proxy collection and selection | `GET /proxies`, `PUT /proxies/{name}` | `Proxy` | `api_smoke_tests`, `api_selector_tests`, `ref_api_compat_tests` |
| Proxy and provider delay | `/proxies/{name}/delay`, `/providers/proxies/{provider}/{proxy}/healthcheck` | `{ delay, overall }` | `api_delay_tests`, `api_provider_tests` |
| Proxy and rule providers | `/providers/proxies`, `/providers/rules` and their detail routes | `ProxyProvider`, `RuleProvider` | `api_smoke_tests`, `api_provider_tests` |
| Rules and connections | `GET /rules`, `GET /connections` | `Rule[]`, `ConnectionsData`, `Connection` | `api_smoke_tests`, `connection_chain_tests` |
| Explain route for a selected connection | `GET /runtime/network/path-decision/{flow_id}` | `NetworkPathDecisionRecord` | `connection_chain_tests`, `api_smoke_tests` |
| Diagnostic snapshot and exact flow | `GET /diagnostics`, `GET /flows/{flow_id}?instanceId={uuid}` | `Overview`, `FlowDetail` in `features/diagnostics` | `api_smoke_tests`, `api_reload_tests`, `connection_chain_tests`, `diagnose.test.mjs`, `diagnostic-overview.test.mjs` |
| Smart preview | `GET /group/smart/list?instanceId={uuid}`, `GET /group/{name}/decision` | `SmartCatalog`, `SmartDecision` | `api_probe_tests`, `diagnostic-scopes.test.mjs` |
| On-demand path comparison | `GET` and `POST /diagnostics/probes`, `DELETE /diagnostics/probes/{requestId}` | `ProbeOptions`, `Comparison` | `api_probe_tests`, `diagnostic-probe.test.mjs` (run separately) |
| Manual groups, full chains and HTTPS profiles | Same comparison routes with optional scope and service | `Selector`, `Chain`, `Service`, `ChainResult` | `api_probe_tests`, `diagnostic-scopes.test.mjs` |
| DNS lookup | `GET /dns/query` | `DNSQueryResult` | DNS handler tests |
| Live traffic, connections, logs, and flows | `/ws/traffic`, `/ws/connections`, `/ws/logs`, `/ws/flows` | `TrafficData`, `ConnectionsData`, `LogEntry`, `FlowRecord` | WebSocket contract tests, log WebSocket integration test, logging and flow handler tests |

`ci/test-dashboard-api-contract.sh` runs the base controller checks on Linux CI.
Run `cargo test -p clash-lib --test api_probe_tests --locked` and the
Dashboard's `node --experimental-strip-types --test tests/*.test.mjs`
separately for the full diagnostics contract. The
Dashboard job runs `pnpm run lint` and `pnpm run build`, which type-check the
frontend models and their consumers. The HTTP request helper sends bearer
authentication and accepts either a plain-text error body or JSON with a
`message`; WebSocket authentication uses the `token` query parameter. The
contract tests cover unauthorized HTTP requests, rejected WebSocket tokens,
and the plain-text not-found response.

The contract follows the Controller's existing Clash/Mihomo-compatible wire
shape. In particular, DNS answer TTL is `TTL`, DNS questions contain `qtype`
and `qclass`, and connection ports are JSON numbers. Delay responses include
both `delay` and `overall`. Group details, group delay checks and Smart
previews are separate reads. The preview does not perform a delay check.

When changing a Controller response or Dashboard API method, update the
matching TypeScript model and add or adjust the focused contract assertion in
the same change. Preserve the existing route and field names unless a separate
compatibility change is intended.

## Explain route in Connections

Expand a connection to request its recorded decision once. The ID comes from
the live connection list. The response must contain the same `flowId`.
The logical outbound can be a selector even if the final hop is DIRECT.
The interface is optional. A connected socket alone cannot establish that
the application received a response.

Switching rows or changing controller settings discards the previous result.
Reload retires the old connections WebSocket. The Dashboard waits for the
new stream's first frame before allowing another selection at the same URL.
A missing or expired decision leaves the connection visible without an
explanation. The UI omits raw errors and makes no fallback request for the
full history. The request times out after two seconds.

## Flows on controller reload

The controller closes its `/ws/flows` stream on shutdown or replacement, even
when the next instance binds the same address. The Dashboard clears the
last snapshot and its summary on disconnect. It waits for the first frame
from the replacement before showing flows again. The HTTP response format,
WebSocket payload and authentication requirements remain unchanged.

## Passive diagnostics

`GET /capabilities` has an optional `diagnostics` object with `schemaVersion`,
`instanceId` and `features`. Version 1 supports `overview` and `flowDetail`.
Check for optional `flowAttribution` and `smartChoice` support when reading
richer evidence. An older response can omit these fields.
A controller replacement generates a new UUID even when the address is reused.
The Dashboard reads the version and ID from the overview itself, saving a
separate capabilities request. Legacy controllers may omit these fields.

Both reads use normal controller authentication. The overview returns the
instance, capture time, config, policy and network versions, network phase,
passive DNS status, TUN task readiness and two bounded event lists. Each list
holds up to 16 entries. A discarded attempt and a closure may share an ID.
The lists cover different retention windows and cannot establish an error rate.

With `flowAttribution`, `GET /diagnostics` includes a typed `cause` and
`current` flag on each failed or discarded attempt. A closure also carries
`current` when its exact decision ID is known. A JSON null marks an expired
or missing decision. The timeline labels earlier and unknown versions and
excludes them from the current diagnosis. Concurrent DNS and transfer
problems appear as mixed evidence. Passive DNS health alone cannot identify
the cause of a particular connection failure.

`GET /flows/{flowId}` can return `attribution` with `cause`, `certainty`
(`observed`, `limited` or `conflict`) and `current`. Only a SOCKS5 reply
to a final CONNECT can report a destination refusal or unreachable target.
The same reply codes during UDP association or a middle hop give limited
proxy evidence. The client cannot establish whether the destination received
a packet. The optional `decision.policyVersionAtStart` and
`decision.networkVersionAtStart` appear only when the corresponding
decision version differs from the one at dispatch. A change during setup
makes the attempt historical even if its completion matches the snapshot.

For a current failed dial without a conflicting lifecycle, `attribution.related`
can count comparable attempts within 120 seconds of that record. The bounded
history retains up to 256 entries for five minutes. Matching requires the
same configuration, policy, network, transport, recorded target including
port and logical outbound. `attempts` includes the selected dial. `sameCause`
also requires the same cause and failure category. `laterOpened` indicates
a subsequent open in record order. Members can differ, and an open alone
cannot establish recovery of the application or receipt of a UDP reply.

`GET /diagnostics` can include a `routing` summary prepared at config load.
`ruleCount` includes the complete ordered list. `indexedDomainRules` counts
entries handled by the domain index, including duplicate patterns.
`inlineRules` counts directly evaluated CIDR, port, network and MATCH entries.
`unreachableRules` counts entries after the first unconditional MATCH.
These three counts are disjoint. Other predicates still use the normal
matchers. None of these counts measures traffic or explains a specific flow.
The page and redacted report use only validated counts and omit the note on
older controllers. They never request the full `/rules` list as a fallback.
Explicit reads of `/rules` still return every rule in its original position.

The detail route checks an optional instance UUID and requires one flow UUID.
Its lifecycle and decision can expire independently. A 404 means neither is
available at lookup time, including a possible handoff to closed history.
An instance conflict (409) or access denial invalidates the snapshot.
An individual timeout or missing record keeps the overview available for retry.
Refresh, leaving the page or changing controller settings cancels pending reads.
The snapshot is discarded after five minutes. No diagnostic polling, WebSocket
or active probe is required. The existing layout version check is unchanged.

Links from Connections, Network and Flows transfer the ID once in memory.
Only an opaque ticket enters browser history. The source settings and
revision must still match when the new view opens. Reloading the page,
opening a new tab or revisiting a consumed history entry displays the
overview without requesting the previous ID. A known HTTP denial or
instance conflict takes priority over a timeout reading its error body.

Only the redacted text shown in the preview reaches the clipboard. Local
evidence can include IDs, timestamps, byte counts and version numbers.
The preview uses fixed descriptions of recognized categories. Unknown labels
and raw errors never become prompt text.

### Smart decision preview

With `smartDecision`, list up to 128 addressable Smart groups with
`GET /group/smart/list?instanceId={uuid}`. The response contains
`schemaVersion`, `instanceId`, `groups` and `truncated`. Use normal controller
authentication. A stale instance returns 409. An older core can return 404.

`GET /group/{name}/decision?instanceId={uuid}&network=udp` predicts the next
connection using the same scoring and tolerance policy as the group.
The instance is optional here. The network defaults to `tcp`. With no
`host` or `port`, the response uses `scope: group` for an aggregate estimate.
A hostname or IP selects `domain` or `ip` history for the chosen transport.
`port` (1–65535, default 443) requires a host and can affect UDP eligibility.
The learning key ignores the port. A cold target uses existing probe data
and provider order without borrowing another site's history.

The Dashboard opens an untargeted preview first. It only offers **Preview
target** after recognizing the extended response. Typing sends no request.
After confirmation, switching group or transport and refreshing reuse the
confirmed target. Editing or clearing cancels pending reads and excludes old
results from reports. A controller or intermediary may log the request URL,
which includes the target. The response and the redacted report omit that
target. These reads do not resolve or contact it, advance selection or
change the score.

The response includes `group`, `network`, nullable `selected` and `previous`,
`reason`, `toleranceMs`, `total`, `truncated` and at most 128 `candidates`.
Eligible members are compared by penalty then adjusted delay. The selected
member, if any, is first. Missing delay samples are null. `recent` describes
only the bounded real-connection history for that transport. Its penalty
duration is the remaining window at capture and can end early on recovery.
Member names and the previous selection are read-only labels. Preserve their
full identity even if they exceed 256 UTF-8 bytes. The 256-byte limit still
applies to group names in the catalog and active comparison selections.

With `smartMemory`, an optional `learning` object distinguishes `identified`
from `temporary` environments. `primaryInterfaceKind` uses the existing
interface classification. Conflicting or missing evidence yields `unknown`.
Temporary lanes always use `unknown` and `persistence: memoryOnly`. Identified
lanes report `enabled`, `disabled`, `unavailable` (cache could not be read), or
`retryPending` (last save failed). Enabled indicates configuration and
availability. Durability depends on the next successful checkpoint.

Only candidates with retained observations expose `recent.restoredFrom`
(`cache` after a restart or reload, `networkReturn` on a live return).
`restoredOutcomes` and `restoredDelaySamples` are the portions of `outcomes`
and `delaySamples` from that source, each bounded by its own rolling window.
A delay can be retained without an outcome. When both counts reach zero
all three fields disappear. Restored observations do not prove current
reachability. The report shows only fixed labels and candidate counts.
No interface name, network key, cache path or raw error is exported here.
Older cores omit these extensions.

The optional `explanation` summarizes the predicted choice. It is null
when there is no choice. Candidate `position` and the positions in the
explanation are one-based indices in provider order, independent of display
order. `basis` describes the determining step, such as tolerance, a learned
penalty or UDP eligibility. `scores` records probe and adjusted leaders,
penalties, delays and tolerance. A penalty can reflect slow setup, repeated
failures or both.

With `smartChoice`, `decision.smart` in a flow detail records the outermost
Smart choice at dispatch. The snapshot contains ordinals and evidence
without group names, member names or the target. An existing UDP association
can retain its live choice without ranking candidates again. That explanation
omits scores. A fresh preview uses current evidence and cannot reconstruct
which socket was used or identify an earlier member after provider changes.

## On-demand path comparison

The `pathProbes` feature in `/capabilities.diagnostics.features` identifies
the protocol. Availability depends on the running configuration. All three
routes require a nonblank controller secret and a matching Bearer header,
including on IPC. Never send the token in a URL. A missing secret disables
comparisons even if passive reads are allowed. The Dashboard reads options
on **Prepare comparison**, on a scope change and to recheck a scoped result.
It sends a POST only on **Run comparison**.

1. `GET /diagnostics/probes?instanceId={uuid}` returns `schemaVersion` 1,
   `instanceId`, `configVersion`, `policyVersion`, `networkVersion`, `targets`,
   `proxies` and `truncated`. The last two describe a sorted list of up to
   128 eligible static proxy names. This read does no DNS or reachability work.
2. `POST /diagnostics/probes` accepts an 8 KiB maximum JSON body. For the
   original TLS-only request, send
   the four instance and version fields, a fresh nonzero UUID in `requestId`,
   one `target` from the list and zero to three distinct names in `proxies`.
   TLS-only targets are `www.gstatic.com` and `www.cloudflare.com` on port 443.
   A controller request cannot supply a custom URL, port or IP address.
3. `DELETE /diagnostics/probes/{requestId}?instanceId={uuid}` returns 204.
   A matching active POST ends with 408. Up to 16 recent cancellations are
   remembered for 20 seconds if DELETE arrives before POST. Do not retry
   a POST automatically. Closing the view also discards its result.

A successful POST returns the context fields, schema version, request ID,
target, `startedAtMs` (Unix time), `elapsedMs`, `dns`, `direct` and `proxies`.
Each step has `status` and `elapsedMs`. Proxy steps correspond to the names
in request order, even if they finish out of order. Scoped results echo the
selected group or chain metadata. Only the separate redacted Dashboard report
is suitable for sharing after review.

| Step | Status values |
| --- | --- |
| DNS | `resolved`, `blocked`, `failed`, `noAddress`, `timedOut` |
| DIRECT or proxy | `verified`, `refused`, `unreachable`, `dialFailed`, `tlsFailed`, `timedOut` |
| Path excluded by policy or missing a required public answer | `skipped` with `reason` of `directDisabled`, `chainOnly` or `noPublicAddress` |

DNS uses the direct resolver when configured and can update normal resolver
caches and health. DIRECT uses one checked public address. A proxy can still
resolve the domain independently. Local proxy resolution reuses the checked
address when available. Each path verifies the target name and certificate on
a fresh TLS handshake. In the default mode this sends no HTTP request. The target
can observe the DIRECT public IP. Success establishes TLS reachability only.
No proxy selection, delay history, production pool reset or AI export is
requested. The Dashboard keeps results within the current snapshot.

Each controller accepts one comparison at a time with a five-second minimum
between starts. DNS runs first, followed by at most two simultaneous path
checks. Each step has five seconds and the entire comparison has 20 seconds.
The concurrency limit applies to logical paths. DNS transports can open
their own sockets. Cancellation cannot withdraw packets already sent.

Expect 401 or 403 for denied access, 409 for stale context, 413 for oversized
bodies, 422 for invalid selections, 429 for a busy controller or cooldown
and 504 for an expired round. A 503 can indicate missing TLS support, a
resolver that is not ready, or DNS configured with rule-based routing or
a proxy upstream. The controller does not bypass those DNS policies.

### Optional scopes and service checks

Use only options read from the same instance and version tuple. Refresh
after 409. Omit optional fields for older controllers.

* `selectorProbes` adds `groups` and `groupsTruncated`. Repeat the options
  GET with `&group={name}` to obtain an opaque `selector` containing `group`,
  `current` and `revision`. Echo the object in the POST. The first proxy
  must be the current selection followed by one or two alternatives. When
  the current selection is DIRECT, use one to three proxy alternatives and
  the dedicated `direct` result. A revision includes subscription changes.
* `chainProbes` adds `chains` and `chainsTruncated`. Repeat the GET with
  `&chain={name}` to get the exact `chain` object for an existing dialer or
  2–4 hop Relay. Echo it in place of a top-level selector. Include the
  current front first in `proxies` and optionally one alternative when the
  front is a manual group. Each front is checked alone and through all
  remaining hops. The corresponding `chainResults[i].path` holds the full
  path, `proxies[i]` the front alone. `diagnosis` reports TLS reachability.
  A failed chain with a working front is `inconclusive` unless another
  front carried the same chain, in which case it is `failed`. Other results
  are `reached`, `down` (both failed) or `skipped`. A failed pair cannot
  identify the failing hop. No direct control is sent.
* `serviceChecks` adds `services`. Set `serviceId` and `target` to exactly
  the chosen `id` and `host`. Review `path`, `allowDirect` and
  `expectedStatus` first. A disabled direct check requires at least one
  proxy and excludes DIRECT as a group reference. The core resolves once
  using its permitted local DNS path, pins a checked public address on all
  paths, preserves SNI and Host, and sends one credential-free HTTPS HEAD
  per successful handshake. It does not follow redirects. A restricted,
  synthetic or missing answer prevents service dials. No profile means no
  HTTP traffic. The YAML list `diagnostic-targets` replaces built-ins and
  an empty list disables service checks.

Optional `phase`, `dialMs` and `tlsMs` describe observable stages. Some
transports defer proxy setup until the TLS exchange. A step can retain
`status: verified` while `http.status` reports `unexpected`, `failed` or
`timedOut`. `matched` means the HTTP code met the profile. `http.statusCode`
is present only for a valid final response. All HTTP steps have `elapsedMs`.
Only a matching code below 400 can qualify a service standby. Actual use
of the application requires separate confirmation.

The Dashboard keeps up to eight comparisons for two minutes within the
snapshot. It rechecks scope before showing recommendations and drops shown
results when the page becomes hidden. A report includes only the reviewed
text, with numbered paths and fixed descriptions. For a manual group or
manual front, the reference and any recommended standby use the same numbers
as the comparison. An independently selected event may involve a different
destination. Clipboard and Markdown download require explicit actions.
The controller receives no user-entered application result.

## TUN status in GET /configs

The read-only `tun` object describes the current instance. Clients talking to
older cores should treat a missing object as unknown. A disabled, starting,
failed, stopped or uncompiled TUN returns the following shape.

```json
{"enable": false, "device": "", "auto-route": false, "route-address": []}
```

The runner publishes `enable: true` after device and route setup, when its
packet handlers are ready. Each replacement or rollback runner owns its own
status. The controller reads only its own runner, including during listener
replacement. Shutdown, cancellation and task exit invalidate that status.

| Runtime setup | `device` | `auto-route` | `route-address` |
| --- | --- | --- | --- |
| Default capture (`route-all`) | OS interface name | `true` | `[]` for the desktop's default route check |
| Specific routes installed by the core | OS interface name | `true` | Effective IPv4 and IPv6 CIDRs, including injected Fake-IP routes |
| Named device without managed routes | OS interface name | `false` | `[]` |
| External descriptor or unsupported routing platform | `""` | `false` | `[]` |

An unavailable device name is empty. Device URLs, query parameters and file
descriptors stay private. Here `auto-route` tells the desktop whether to check
routes managed by the core. Explicit YAML routes still use `tun.routes`.
The response field `route-address` is read-only. PATCH ignores `tun` and can
return 202 without changing it. Reload the configuration and read back the
status to check a change. The response cannot prove that host routes still
exist or that packets traverse the tunnel. The [Windows host probe](https://github.com/MFSGA/Chimera/blob/f8d6e5a466726dfc43a329e27c414cf0f1460d08/backend/tauri/src/features/agent/tun_host_probe.rs#L66-L184)
checks the adapter and routes separately.

## Iteration record

### 2026-12-24 — TUN readback for the desktop Agent

Local `master` started at `fd9e3e3c`, with `origin/master` at `f94ca5bd`.
`ref` at `2f624526` omits `tun`. Meow at `78eda596` uses its live TUN owner,
and Mihomo at `100ff73a` reports listener state. Chimera exposes only the four
fields used by the [desktop probe](https://github.com/MFSGA/Chimera/blob/50364f93ad467ba88c2157d6099366503eba99d4/backend/tauri/src/features/agent/core_probe.rs#L115-L138).
The updated HTTP assertion first failed on a missing `tun` object.

Checks on macOS arm64 with Rust 1.100.1 used `CARGO_INCREMENTAL=0`,
`CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0`.

- `cargo test --locked -p clash-lib --lib -- --test-threads=4` passed 1,298 tests with 11 ignored.
- `cargo test --locked -p clash-lib --test api_smoke_tests --test api_config_view_tests --test ref_api_config_patch_tests --test api_reload_tests -- --test-threads=1` passed 20 tests.
- `cargo test --locked -p clash-lib --no-default-features --features tun,ring --lib proxy::tun::runner::tests` passed four tests.
- `cargo test --locked -p clash-lib --no-default-features --features port,ring --test api_smoke_tests test_dashboard_controller_response_shapes -- --exact` and `cargo test --locked -p clash-lib --no-default-features --lib config::internal::convert::tests::reject_enabled_tun_without_tun_feature -- --exact` passed one test each.
  One HTTP rerun failed before the assertion because the SOCKS port was in use. Three consecutive retries passed.
- `ci/check-feature-profiles.sh` passed all six builds. `cargo clippy --locked -p clash-lib --all-targets --all-features -- -D warnings`, `cargo fmt --all -- --check` and `git diff --check` passed.
- `cargo build --locked -p clash-rs --no-default-features --features standard,aws-lc-rs` passed. A loopback CLI probe used an inherited Unix datagram socket as an external FD. The Controller rejected unauthenticated reads, restored disabled state after an invalid device reload (500), and reported enabled then disabled after two successful reloads (204).
- In `clash-dashboard/`, `pnpm run lint` and `pnpm run build --outDir "$D/dashboard-dist"` passed with a temporary output directory, Node 22.23.3 and pnpm 11.27.0.

On `9866f8bc`, the first three commands below matched the local recovery
job in `.github/workflows/candidate-validation.yml`. The five suites passed
9, 4, 3, 55 and 17 tests respectively, with no ignored tests. The nine reload
tests repeat coverage included in the 20 Controller tests above.

```sh
cargo test -p clash-lib --test api_reload_tests --locked -- --test-threads=1
cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1
cargo test -p clash-lib --test lan_proxy_tests --locked -- --test-threads=1
cargo test -p clash-lib --test dns_config_tests --locked -- --test-threads=1
cargo test -p watfaq-netstack --lib --locked -- --test-threads=1
```

With the external FD active, a second loopback probe forced a replacement
Controller bind failure. The reload returned 500 and the restored Controller
still reported the old data plane as enabled. A subsequent reload disabled
TUN successfully. This covers preserving the running task. Recreating a
previously active TUN after data-plane teardown still needs separate testing.

Two reduced profiles failed identically on the isolated `fd9e3e3c` baseline.
The HTTP test above with `--features port` alone fails during Rustls provider
selection. `cargo check --locked -p clash-lib --no-default-features --features tun`
hits five dead-code errors in DNS, TLS and XHTTP. No lint or dependency
changes were made. Linux, Windows Service and privileged TUN routing remain
untested. Next, verify adapter name, default and specific routes, and rollback
with a real Windows Service installation.

### 2026-10-25 — establish an executable Dashboard API contract

- Baseline: local `master` at `redacted-client-snapshot-0135`;
  `origin/master` at `redacted-client-snapshot-1555`.
- This slice fixes the DNS answer TTL key to the existing Clash/Mihomo wire
  name, aligns Dashboard types for DNS questions, delay results, connection
  ports, and optional flow metadata, and removes the unsupported group lookup
  helper. It adds HTTP/WebSocket contract coverage and a focused Linux CI step.
- Passed: `cargo fmt --all -- --check`, `git diff --check`,
  `bash -n ci/test-dashboard-api-contract.sh`, Ruby YAML parsing of
  `.github/workflows/ci.yml`, Dashboard lint, Dashboard production build, and
  `cargo check -p clash-lib --no-default-features --features port,dashboard,ws
  --test api_smoke_tests --test dashboard_websocket_contract_tests --locked`
  (with temporary debug-info/incremental overrides). The complete focused Rust
  script passed locally on macOS using a dedicated build volume: 6 HTTP smoke,
  3 selector, 2 delay, 1 proxy-provider, 1 provider-delay, 1 config-validation,
  1 reload, 11 DNS/API handler, 1 logging, 4 connection/flow, 2 WebSocket, 1
  log WebSocket, and 3 Clash-compatibility tests (37 passed total). The
  WebSocket tests reserve both test ports together, and the proxy provider
  assertion verifies a real file-backed provider and its returned proxy list.
- The log WebSocket test runs as a separate integration-test process because
  runtime logging is initialized once per process. Its synthetic event target
  matches the Linux CI filter `RUST_LOG=clash=TRACE`; the focused test passed
  under that exact filter.
- A first runtime assertion exposed that the HTTP smoke fixture's escaped Rust
  string had stripped indentation from nested YAML. The fixture now uses a raw
  multiline string, and the rule-provider response assertions pass against a
  configured inline provider.
- Remote Linux CI was not run and no push was made. The workflow now runs the
  focused contract script on Linux; its platform-specific CI result remains
  pending until a separately authorized push.
