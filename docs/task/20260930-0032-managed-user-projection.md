# Managed user projection

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-09-30 00:32

## Description

Project complete rich users with supplied secrets and addresses. Preserve standalone issuance. Reject invalid addresses before persistence. Persist each user's metadata and grants atomically. Await live revocation and confirmed tunnel reap. Keep expired desired grants unusable over replay and restart.

## Investigation

Protocol repositories currently commit independently. Proxy auth requires the standalone generated password length, and authenticated sessions retain only a listener cancellation token. Tunnel reap notifications have no acknowledgment. Expiry removes protocol state but leaves desired intent untouched.

## Proposal

Add a supplied-value per-user repository transaction and a projector with fixed failure-code variants. Validate node-wide addresses inside the transaction before writes. Serialize user projection, expiry and driver mutation under a shared user guard with a fixed acquisition order. Retain unconfirmed tunnel removals durably for retries. Apply existing driver synchronization paths, then await per-user proxy session closure and tunnel reap confirmation. Supplied passwords use opaque bytes; standalone generators retain their existing lengths.

## Acceptance

Verify supplied secrets, rates, ports and addresses; replacement, deletion, replay and invalid-address atomic rejection; live revocation with other proxy users unaffected; tunnel acknowledgment errors; expiry replay, restart and extension; fixed-code durable retry and restart.

## Validation

The first regression exercises real SOCKS5 and HTTP CONNECT authentication with supplied 12- and 40-character passwords and verifies wrong-password rejection. The initial run failed because the stored 12-character password was rejected as the wrong length. After variable-length auth and per-user cancellation were added, the proxy suite passed: 39 tests, no failures or skips. New real-connection coverage verifies both supplied lengths, wrong credentials, closure of a removed user's SOCKS5 and HTTP sessions, and retained-user traffic. The QUIC suite passed 4 tests, WireGuard passed 92 tests with one pre-existing ignored case, the repository passed 60 tests, and standalone expiry passed 4 tests. Focused acceptance passed 3 supplied-user projection tests, 5 live-revocation and durable-retry tests, 3 expiry-partition tests, and 4 real QUIC reap tests, with no failures or ignored cases. The prior complete self-check passed 786 Rust tests and 84 UI tests; final confirmation includes the guarded expiry-deletion race.

## Risks

Authentication and revocation must order registration with removal. Database completion does not imply live revocation completion. Concurrent address validation needs transaction serialization across users. Expiry must not rewrite desired intent.

## Progress

Proxy auth now matches opaque supplied bytes in constant time. Authenticated sessions register against a revocable user lifetime; registration cannot succeed on a removed lifetime. Managed revocation removes auth, cancels the lifetime, and waits for registered sessions to finish. Standalone credential mutation does not invoke this cancellation.

Tunnel reap messages optionally carry an acknowledgment. The consumer answers after slot removal and cancellation, including missing slots. The managed driver operation uses the existing gateway channel, waits for capacity and confirmation under one bounded deadline, and fails on closure, dropped answers or timeout. Standalone notification behavior remains fire-and-forget.

Temporary database helpers retain a temporary-directory owner in the repository, expiry and WireGuard tests. The complete-user transaction validates address claims before changing grants, retains pending removals atomically, and stores sealed supplied values. Projection, expiry and credential mutations share fixed-order guards. Expiry latches prevent repeated intent from restoring access, while runtime repository reads exclude managed grants that expired during downtime. Live SS connections and authenticated proxy sessions are cancelled before successful revocation; proxy rebuilds are serialized with cancellation. Closed, dropped and timed-out tunnel acknowledgments retain retryable removals, including deleted users. Outcomes and durable report replay use fixed enum identifiers.

## Acceptance results

Supplied sealed SS, proxy, peer and tunnel values open to the expected plaintext; dedicated ports, rates and addresses remain exact. Issuance call counters do not increase. Replaying an unchanged user preserves credential rows and timestamps. Omitted grants and deleted users disappear from the repositories and live backend. Invalid IPv4 slice, reserved, duplicate and IPv6 addresses reject the whole user with its canonical digest while preserving existing grants.

Real encrypted SS, SOCKS5 and HTTP CONNECT connections close on managed removal. Other proxy users continue transferring data. Supplied 12- and 40-character passwords authenticate over both proxy protocols; incorrect passwords are refused. Confirmed reap uses the production driver constructor's channel. Closed channels, dropped acknowledgments and bounded timeouts produce a fixed failure and retain pending removal. Restart discovers a deleted user's pending removal, confirms it and resolves the durable failure. Retrying a partial replacement keeps the retained SS and proxy grants usable.

Expiry without center access removes usable grants without changing sealed desired intent. Replays and database reopening retain the expired latch; a later expiry extension restores grants. Protocol startup excludes grants that expired during downtime. Concurrent expiry and extension or deletion preserve the current authoritative intent. Diagnostic and synthetic credential variations yield the same fixed code through serialized outcomes, durable report rescheduling and database reopening.

## Earlier verification

The complete formatter, workspace Clippy with warnings denied, locked all-feature workspace tests, UI typecheck, lint and tests passed. Rust reported 786 passed, no failures and 6 existing ignored cases; the UI suite reported 84 passed across 16 files. Focused protocol acceptance reported 15 passed with zero failures or ignored cases, and the complete self-check repeated those acceptance paths successfully. No dependency or migration changes were needed.

Concurrency and live-removal behavior require additional load-profile validation before integration. Later shared-listener isolation coverage exposed a remaining correctness defect, recorded below.

## Revocation and expiry corrections

Three regression cases cover unavailable WireGuard runtime after final-peer removal, shared-listener Shadowsocks session isolation, and expiry progress despite a persistent tunnel-removal failure. Behavioral assertions are kept with the projector acceptance tests. Recovery markers must survive until live removal is confirmed; authenticated SS connections need user lifetimes independent of listener lifetime; expiry must aggregate failures after processing every due user.

## Correction results

WireGuard absence now checks the durable application marker in addition to installed flags. Final-peer omission and complete-user deletion retain the marker and return a fixed runtime-unavailable outcome until the available live driver removes the observed peer. The regression verifies both removal forms and subsequent confirmed retry.

Expiry accumulates per-user failures and processes every due user before returning a fixed failure. A closed tunnel channel remains retryable across repeated sweeps while later users lose their grants in the first sweep.

Shared-port SS isolation remains incomplete. The established-connection regression verifies Alice closes and Bob continues on the same listener. The locked protocol stream does not expose its authenticated identity: compiling a call to `ProxyServerStream::user_key()` fails with a missing-method error. The existing dependency's newer release provides that getter, but dependency declarations and the lockfile require additional scope before updating them. No protocol replacement, unsafe field access, or dependency modification was made. The earlier slot-wide cancellation remains and the retained-user regression stays failing.

## Current verification

The missing-runtime WG regression and failure-aggregating expiry regression each pass, and both pass again in workspace testing. Formatter and workspace Clippy with warnings denied pass. Locked all-feature workspace testing reports 121 passed and 1 failed in the node package, with the shared-port SS regression still failing because Bob's established connection closes. The preceding API package reports 44 passed. The self-check stops at that failure, so subsequent Rust packages and UI checks do not run. The task remains in progress until authenticated SS identity access and user-specific cancellation are implemented and the complete self-check passes.

## Enrolled runtime startup

Construct and retain a managed runtime only after an enrolled identity has been resolved. Reuse the production driver instances, including the existing tunnel-reap sender. Register those instances for local expiry and keep a bounded-interval durable-removal retry alive for the process lifetime. Standalone expiry checks registration and performs only its existing sweep. Behavior tests cover registered expiry, automatic durable retry, and standalone expiry with no managed outcomes.

## Startup acceptance results

The startup entry point constructs the projector from existing production drivers and registers it for local expiry. It retains the gateway reap sender already held by the WireGuard driver. Its owned handle keeps the projector alive and cancels the durable retry worker at shutdown. The retry interval starts immediately and continues every five seconds; pending removals and unresolved runtime outcomes remain durable across failures.

The three startup acceptance cases pass with no ignored tests. Production driver construction registers the runtime, an expired proxy grant is removed by the local expiry sweep with completed section outcomes, and a dropped tunnel acknowledgment is recovered automatically using the same driver's sender after restarting the managed runtime. An unregistered standalone sweep expires its standalone grant without querying managed expiry or recording managed outcomes, even when dormant managed rows are present.

The initial startup test compilation failed because the startup and registration entry points did not exist. After implementation, all three behavior tests passed. The startup call is conditional on an enrolled identity and retains its handle for the serve lifetime; the control client invocation is unchanged. Shared-listener SS isolation remains unresolved, so the overall implementation status remains in progress.

## Latest complete self-check

Formatter and workspace Clippy with warnings denied pass. Locked all-feature workspace tests report 44 passed in the API package and 124 passed, one failed, zero ignored in the node package. The three startup cases pass again within that node run. The sole failure remains shared-port SS isolation: Bob's established connection receives an unexpected end of stream after Alice is removed. The required chain stops at this failure; subsequent Rust packages and UI checks do not execute. The unresolved regression is retained without a skip or protocol stub. Dependency declarations and the lockfile remain unchanged because authenticated SS identity access requires additional edit scope.

The focused QUIC bridge-reap integration suite passes twice on the current source: four passed, zero failed, zero ignored in each run. Acknowledged live-slot removal, acknowledged missing keys and standalone notification behavior remain covered.
