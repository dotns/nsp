# Managed control processing

- **status**: in_progress
- **createdAt**: 2026-09-30 09:43
- **approvedAt**: 2026-09-30 09:43

## Context

The current control client accepts snapshots without the contract discriminator, mutates users and settings directly, and drops failed reports. Managed runtime projectors and durable work storage already exist.

## Design

Store the strict envelope before applying any item. Separate envelope identity validation from rich user and policy validation so one rejected user does not prevent processing other users. Capture full-snapshot removals in the durable payload. Use only managed runtime projectors for application. Queue safe outcomes before acknowledging item progress and advance the byte-exact processed cursor only after all items have outcomes. Resume incomplete work before the first pull and retry outstanding policy convergence. Drain the leased outbox independently of status and config polling. Refresh the effective descriptor on every status update.

## Scope

Control client, startup control construction, descriptor refresh, mock center, managed processing and traffic scenarios, control documentation, and isolated acceptance records.

## Risks

Crashes between projection and durable progress may repeat an unacknowledged idempotent application. Completed items must never replay. Outbox delivery may repeat after transport ambiguity, with stable cursor and identity correlation. Runtime diagnostics never supply wire codes.

## Verification

Establish a failing legacy-response rejection test before implementation. Exercise the production construction seam with actual managed user and policy projectors, durable replay and scripted transport failures. Run all Rust and UI checks with durable exit results. Managed traffic must fail on missing prerequisites and use userspace WireGuard.

## Results

Durable control processing and production projector integration are implemented. The strict-response regression failed before implementation and passes afterward. The focused control tests, complete Rust and UI checks, mock-center unit tests and scoped-resource tests passed. The managed traffic scenarios are written with explicit prerequisites and no skip branches. Their managed fixture now includes the existing QUIC gateway and companion overlay alongside userspace WireGuard. The managed tester target retains the companion ABI and supplies the existing traffic tools. Compose configuration validation passed without starting containers, and the original QUIC configuration and build instructions remain equivalent. Docker builds and packet execution remain pending as separate acceptance.

## Processing regressions

Docker execution exposed a descriptor refresh that reused startup hydration, report rejection that could target an unrelated outstanding cursor, broad recovery SQL that reopened completed work, and policy retry that blocked unconditional pulls after reset. Preserve the packet, correlated report and completed-work assertions. Refresh only committed policy over the live startup configuration, target transport rejection by cursor, stage a separate incomplete receipt, and defer cursor-correlated policy retries while an unconditional pull is required. Establish focused failing tests before these changes and repeat the complete Rust and UI checks. Docker traffic acceptance remains pending.

The new status and reset regressions failed before repair. The report selector and recovery SQL regressions also failed against their previous behavior. Focused control acceptance now reports 13 passed, and mock-center, recovery and scoped-resource tests report 11 passed. Status refresh reads committed policy without applying startup hydration. Missing processed cursors defer policy retries so reset can make its unconditional pull. Report rejection selects the requested cursor and records HTTP delivery status. Recovery stages a separate sealed receipt, preserves every original completed receipt and item outcome, and requires a fresh post-restart pull before checking completion.

The earlier recording omitted routing-table stderr. Correlated packet diagnostics now confirm that cold split table queries fail and block managed settings application and compensation. Snapshotting all tables avoids that absent-table failure while preserving command errors. Packet acceptance must still verify successful settings and peer application before interpreting handshakes.

The repaired source was committed before focused acceptance and the complete Rust and UI self-check. Both commands exited zero against a clean tree. The focused suite reported 13 passed and the isolated fixture suite reported 11 passed. Final documentation records these results while leaving actual managed and standalone Docker acceptance pending.

## Companion mount prerequisite

The managed packet scenario reached companion execution but the mounted path was a directory. Short bind syntax created a host directory because the fresh checkout had no release companion. Native node image building produces only the node server and does not populate the host companion path. Build and identify the managed companion before composing its fixture, require a regular executable artifact, and prevent bind source directory creation. Retain the existing QUIC build target and supplied-companion workflow. Validate the executable in the actual tester ABI and leave packet acceptance pending until the Docker suites execute.

The companion prerequisite regressions first failed when a directory and missing file were accepted. Executing the actual companion also exposed that `--version` is unsupported, so the executable probe now uses its supported `--help` command. The three focused checks now pass. The managed runner builds the native release package with locked dependencies, selects the executable path from Cargo artifact metadata, verifies execution and records its digest before Compose. A supplied companion is validated without changing its permissions. The shared bind is read-only and rejects a missing source instead of creating a directory. The original QUIC Docker build instructions and its supplied release companion workflow remain unchanged.

## Executable fixture verification

The native release companion built successfully. Both managed and default tester images built, and both complete overlay configurations passed validation. Each real tester executed seven required traffic tools successfully and carried the current companion helper source. The managed tester additionally identified the read-only mounted companion as a regular executable file and matched its digest to the Cargo release artifact before executing its supported help command successfully. This validates the actual mount and glibc ABI. Default mode has no companion mount, and the existing QUIC Docker build instructions are byte-identical.

Focused acceptance and the complete Rust and UI self-check ran against a committed clean source tree and exited zero. Control tests reported 13 passed, fixture tests reported 14 passed, the node binary suite reported 88 passed, and UI tests reported 84 passed across 16 files. The prior Docker suite reported seven passed and one failed before packet setup; that remains a failed diagnostic run. Real tester executable probes are prerequisite verification, not packet or standalone application acceptance. Managed and default Docker suites remain pending, with all packet assertions and the existing skip baseline retained.

## Packet failure investigation

The direct userspace WG packet assertion still fails after companion execution and host address assignment. The recorded Docker output contains only a ping exit code and omits its streams, peer handshake counters, effective subnet, managed item outcomes and split runtime error. The failed fixture has already been removed, so those values cannot be recovered from its containers. Preserve the direct and tunneled packet assertions and capture diagnostic state before client cleanup in the next isolated execution. Do not change addressing or drivers until the same fixture distinguishes a missing host interface setup from a failed managed policy or peer application.

Capture client link, address, route and safe peer counters, node link, address, route and named routing-table results, the applied WG peer and traffic view, split degraded state, and cursor-correlated managed failures and reports. Exclude private keys, preshared keys and unrelated snapshot content. Changes to split or WG runtime remain outside the implementation scope until packet evidence identifies the failing behavior.

## Packet diagnostic verification

The packet diagnostic regression first failed because unrelated cursor status and report entries were retained. Its known-output subprocess control passed before the dependent assertions. The collector now retains both streams and exit status, continues after command and spawn failures, and selects only cursor-correlated status and report fields without descriptor or outcome credentials. Three focused diagnostic tests pass.

The unchanged direct packet assertion now captures evidence before deleting its client interface: ping streams, safe WG peer fields and handshake counters, client and node links, addresses and routes, both named split tables with their actual exit codes and stderr, the node image identifier, applied WG and split API state, durable managed outcomes, and correlated status and reports. It writes a diagnostic file in the tester results directory and emits the same frame to the retained test log, including the tester source digest. The tunneled QUIC packet, rotation and revocation assertions remain intact. No resource names, companion instructions or skip declarations changed.

Focused control acceptance reported 13 passed with no failures or ignored tests. The fixture and helper suite reported 17 passed with no failures. The complete Rust formatting, Clippy, workspace all-feature tests, UI typecheck, UI lint and UI tests exited zero against committed clean source. The node binary suite reported 88 passed, and UI tests reported 84 passed across 16 files. The managed traffic sources also transpiled successfully.

Packet diagnosis remains open. The failed containers have been removed and the available recording cannot establish whether the host interface, managed section application or a runtime driver caused the failure. No runtime repair is claimed from the bare ping exit code. The next isolated Docker execution must provide the diagnostic frame before a confirmed repair can be chosen. The earlier seven-pass, one-failure Docker result remains failed acceptance; standalone Docker execution is still pending.

## TLS dependency failure investigation

An isolated managed execution now stops before node startup because the QUIC TLS initializer exits with code one. No packet test or packet diagnostic frame executes. The runner attaches only the tester and then captures node logs, so it loses the setup dependency's streams and container state during teardown. The initializer also discards both package installation streams. The removed fixture cannot reveal which initialization command failed. Preserve setup container state and both log streams before teardown, and keep package installation diagnostics visible. Treat this as an observability repair until a subsequent isolated execution establishes the initialization cause and reaches packet diagnosis.

## TLS diagnostic verification

Three regression tests first failed: missing dependency log collection, loss of logs after a state-query exception, and suppression of the installer's known stdout and stderr. The installer's independently known direct subprocess output passed before the fixture command's dependent assertion. The corrected initializer keeps failure-stop semantics and exposes package output. The managed runner collects the scoped initializer's complete state and timestamped log streams before teardown, emits the same frame to the retained console log, and writes a results file outside the container. The inspect command's exit code remains distinct from the initializer's actual ExitCode.

Against committed clean source, focused control tests reported 13 passed with no failures or ignored tests, and fixture/helper tests reported 20 passed with no failures across six files. Runner sources transpiled successfully. Managed and standalone Compose configuration validation both exited zero without starting containers; the existing QUIC build instructions remain byte-identical. The completed Rust and UI self-check exited zero. Rust formatting, Clippy, locked workspace all-feature tests, UI typecheck, UI lint and UI tests all passed against committed clean diagnostic source. The node binary suite reported 94 passed with zero failures or ignored tests, and the UI suite reported 84 passed across 16 files. The completed command was not restarted and the passing diagnostic source was not changed.

The initializer's original failure cause remains unknown because its container was removed before the required state and logs were preserved. The initialization failure, prior WG packet failure, and managed and standalone application acceptance remain unresolved. Keep the work in progress until a new isolated execution supplies the initializer diagnostics or reaches the unchanged packet diagnostic frame. No driver scope change or packet repair is supported by the current evidence.

## Cold routing-table snapshot

Correlated packet diagnostics confirm that absent split routing tables return exit two and prevent disabled-policy snapshot and compensation. Managed settings report a revert failure, the server retains its previous WG subnet, and the desired peer is rejected before installation. Query all routing tables once, validate the array of route objects and select only the reserved numeric IDs or their fixed names. An absent reserved table then contributes no routes. Command failures, malformed JSON and missing executables remain errors. Exercise the production shell route reader through disabled-policy application and compensation before implementation. The userspace fixture may raise its host WG link, while assertions must separately verify the node applied the desired subnet and peer.

## Cold snapshot verification

Both cold-table tests failed before repair with the kernel's absent-table error: disabled managed application could not snapshot prior state, and runtime compensation could not reconcile the empty prior snapshot. The production route reader now executes one all-table dump, selects the two reserved table identities and preserves command failures instead of treating arbitrary exits as absence. Array structure, malformed gateway and missing-binary controls remain errors. Existing subprocess routing fixtures now supply realistic table-bearing all-table output and retain their deletion and replacement assertions. No dependency was added.

The split-driver command reported 91 passed, zero failed and one pre-existing ignored default-route normalization case. The managed node command reported 56 unit tests and five contract tests passed, with zero failures or ignored tests. The focused control command reported 13 passed. Fixture/helper checks reported 20 passed across six files. All these checks and the complete Rust formatting, Clippy, locked workspace all-feature tests, UI typecheck, UI lint and UI tests exited zero against committed clean repaired source. The full node binary suite reported 94 passed; UI tests reported 84 passed across 16 files. Managed traffic sources transpiled successfully.

The managed WG scenario now verifies the node's effective subnet, peer count, peer public key and allowed address against the center-supplied desired configuration. It also verifies the descriptor's service address before explicitly assigning and raising the userspace host TUN link. The direct and tunneled packet assertions, credential rotation, live revocation and diagnostic collection remain intact. Actual Docker packet success and standalone application behavior still require isolated execution; the earlier failed packet recording is evidence of the defect and not acceptance. Keep both records in progress until those runs pass.

## Disabled cleanup without ipset

The next runtime recording confirms that disabled settings application and compensation both fail because the ipset executable is absent. This prevents the desired WG subnet from becoming effective. Disabled cleanup removes only split sets: absent executable means there is no removable set and cleanup is complete. Enabled application still requires creating and rebuilding sets and must retain the missing-executable failure. Handle only the typed absent-executable result in the cleanup helper, preserving actual deletion and every other error. Exercise apply and compensation with a per-command isolated PATH, and keep enabled application as a failing control. Do not change the production image dependency.

## Missing executable cleanup verification

The isolated-PATH controls first reported one passed and two failed: enabled application retained its expected missing-ipset failure, while disabled application and compensation incorrectly failed with NotInstalled. The cleanup helper now treats only the typed absent executable and absent set as completed removal. Creating and rebuilding enabled split sets still require the executable and propagate failures. A subprocess-backed existing-set fixture verifies both primary and temporary sets are deleted, and a failing executable verifies command errors remain errors. PATH is supplied per child command in test-only support, without changing process-global environment or production binary selection.

Against committed clean repaired source, split-driver tests reported 96 passed, zero failed and one pre-existing ignored default-route normalization case. Managed node checks reported 56 unit tests and five contract tests passed, with no failures or ignored tests. Control tests reported 13 passed; fixture/helper checks reported 20 passed across six files. The complete Rust formatting, Clippy, locked workspace all-feature tests, UI typecheck, UI lint and UI tests exited zero. The node binary suite reported 94 passed, and UI tests reported 84 passed across 16 files. The cold-table regressions remain passing.

The production Dockerfile, managed packet scenario, diagnostic collection and skip declarations are unchanged. The absent enabled-split image dependency remains a separate existing gap. Actual desired subnet and peer installation and direct/tunneled packet success still require isolated managed execution, followed by standalone application acceptance. Keep both records in progress until those results pass.

## Canonical peer address assertion

The isolated managed execution reported seven passed and one failed, with zero skipped cases. The effective desired WG subnet and total peer count passed. The peer API returned the exact run-scoped address as a canonical host CIDR, while the traffic assertion expected a bare address. Require the exact address with a /32 prefix and retain the public key, count, subnet, descriptor address and all direct and tunneled packet assertions. The failed output and JUnit remain the failing-first evidence. This is an assertion representation correction; no packet success is inferred because the assertion stopped execution before raising the host link or sending packets. Local verification is pending. Both records remain in progress until managed packet and standalone acceptance pass.

## Canonical peer assertion verification

The corrected traffic source transpiles successfully. Fixture/helper checks reported 20 passed, zero failed and 140 assertions across six files. Split-driver tests reported 96 passed, zero failed and one existing ignored case. Managed checks reported 56 unit tests and five contract tests passed; focused control checks reported 13 passed. All focused commands exited zero against committed clean source. The complete Rust formatting, Clippy, locked workspace all-feature tests, UI typecheck, UI lint and UI tests exited zero. UI tests reported 84 passed across 16 files. The isolated measurement remains failed evidence: seven passed, one failed and zero skipped, with the canonical peer assertion stopping before packets. Keep both records in progress until direct and tunneled WG packets, rotation, revocation, outage expiry and standalone acceptance pass.

## Isolated application acceptance

The isolated managed Docker command exited zero against committed clean source. Its JUnit reports eight tests, eight passed, zero failures, zero executed skips and 55 assertions across two files. The traffic cases passed real direct userspace WireGuard packets and WireGuard packets tunneled over QUIC, credential rotation, live revocation and expiry through a center outage and restart until extension. The control cases passed enrollment and descriptor checks, full and delta processing with failure resolution, correlated report redelivery, completed-work durability during restart recovery and unconditional pulls after reset. The desired effective subnet, exact peer public key and canonical host CIDR, peer count and descriptor service address assertions remain intact.

The separate default Docker command exited zero against the same committed clean source. Its JUnit reports 168 tests: 120 passed, zero failures and 48 configured mode skips, with 327 assertions across 31 files. The runner lists 11 existing quarantined cases; the skip baseline did not grow. This establishes the executed standalone behavior without claiming coverage for skipped or quarantined scenarios. Both log and JUnit recordings are retained with the acceptance evidence. Earlier pending acceptance statements describe prior failed executions and are superseded by these results.

The preceding complete Rust and UI self-check passed against the same production and test source. Focused control tests reported 13 passed, managed checks reported 56 unit tests and five contract tests passed, split-driver tests reported 96 passed with one existing ignored case, fixture/helper tests reported 20 passed, and UI tests reported 84 passed across 16 files. All requested implementation acceptance conditions are met. Only these task and plan records change after the isolated measurements; production code and test assertions remain byte-identical. The repository full check after composition remains a separate integration requirement. The existing enabled-split image dependency remains outside this implementation.

## Durable processing and denial evidence corrections

Behavioral controls confirm that redirects incorrectly acknowledge reports, effective policy hashes lose accepted desired intent, full replacement leaves never-installed rejected identities unresolved, and identity ordering can assign a credential before removing its former owner. Persist all removals before application, include unresolved user identities absent from the new full set, and apply removals before upserts after policy sections. Hash accepted desired policies with the existing initial-state behavior as fallback. Require the contract's exact accepted response for report and status delivery and retain report bytes through retry.

Traffic denial must include a protocol rejection witness and live positive transport controls instead of arbitrary command failures or process exits. Missing prerequisites and transport outages must fail. Preserve real packet, rotation, revocation, expiry and recovery assertions. Both records are reopened pending local verification and new isolated Docker acceptance with these stronger assertions.
