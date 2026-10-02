# Managed user projection

- **status**: completed
- **priority**: P1
- **createdAt**: 2026-09-30 00:32

## Description

Project rich users with supplied secrets, ports, rates and addresses. Preserve standalone issuance. Validate addresses before changing state, persist complete-user changes atomically, await live removals, and prevent replay or restart from restoring expired grants.

## Investigation and proposal

Protocol repositories previously committed independently. Proxy authentication required generated-password length, live sessions lacked user cancellation, and tunnel notifications were unacknowledged. Add a supplied-value user transaction, a guarded projector, durable pending removal, fixed failure-code variants, opaque proxy passwords, and acknowledged tunnel removal. Register the projector only for enrolled startup and retry unconfirmed removals independently of center availability.

## Implemented behavior

One transaction validates IPv4 subnet membership, reserved addresses and node-wide uniqueness before replacing metadata and grants. SS, proxy, peer and tunnel secrets are sealed from supplied plaintext; managed projection invokes no standalone issuance. Unchanged replay preserves credential rows and timestamps. Invalid content produces a rejected user outcome with its canonical digest while preserving prior usable state.

Node and user guards precede the WireGuard peer-state guard. SS and proxy mutations share user guards. Pending live removals survive grant omission and complete deletion until all live applications complete. A missing WireGuard runtime retains its application marker even when the final peer row and user flags have disappeared.

Managed SS revocation closes connections on the affected slot and awaits its existing whole-slot swap. Alice's old credential cannot reconnect after removal; Bob reconnects on the shared port with unchanged credentials. A separately running dedicated listener retains its established connections. The retained shared-port session may close during the swap. Application errors produce fixed ss_apply_failure outcomes and retain recovery state. Standalone SS behavior and protocol dependencies remain unchanged.

Supplied proxy passwords are matched as opaque bytes in constant time. Authentication registers a session against a user lifetime ordered with removal. Managed cancellation waits for the removed user's SOCKS5 and HTTP sessions to finish; other users and listeners continue serving. Standalone mutation does not invoke managed cancellation.

Managed tunnel removal uses the existing production reap sender, waits for capacity and acknowledgment under one bounded deadline, and fails on channel closure, dropped acknowledgment or timeout. The gateway answers after slot removal and cancellation, including missing keys. No sender means no gateway can hold a tunnel. Standalone notifications remain fire-and-forget.

Expiry never modifies sealed desired intent. A persisted latch and runtime repository filtering prevent expired grants from becoming usable through replay or restart; a later expiry extension restores the supplied grants. Expiry processes all due users before returning aggregated failure, so one failed tunnel reap does not leave later users active.

Enrolled startup constructs and registers the projector from production drivers and descriptor reservations, retains its handle for the serve lifetime, and starts durable retries immediately and every five seconds. The worker uses the same WireGuard driver's gateway sender. Unenrolled standalone expiry makes no managed projection call and records no managed outcome, including with dormant managed rows. The control client invocation is unchanged.

## Acceptance and evidence

Real encrypted SS connections verify removed-credential rejection, retained-credential reconnect and independent dedicated-listener traffic. A corrupt retained credential forces the actual SS apply loop to fail; the failed outcome keeps pending removal until repair and successful retry. Proxy acceptance covers supplied 12- and 40-character passwords, wrong-password rejection, per-user session closure and retained-user traffic. WireGuard coverage observes the installed backend peer before and after confirmed removal. QUIC integration verifies acknowledgment after connection closure and acknowledgment of missing keys.

Supplied-value acceptance opens stored sealed secrets and compares plaintext, checks rates and ports, asserts issuance counters do not increase, and verifies atomic rejection and concurrent address claims. Expiry tests cover repeated sweeps, authoritative extension, partition replay, database reopening and cold startup. Production construction tests verify registration, completed local expiry, automatic retry after dropped acknowledgment and standalone behavior. Fixed-code tests vary synthetic credentials and diagnostic text through serialization, durable report retry and restart.

The original supplied-password test failed because the short password was rejected. The initial new shared-slot test compilation failed because captured-credential connection support did not exist; that support now reuses the same production protocol client construction. Earlier WireGuard and multi-user expiry failing-first evidence remains preserved. Temporary database helpers retain TempDir owners throughout each test, including panic cleanup.

## Validation status

Focused acceptance passes 22 cases with zero failures or ignored cases: supplied-user projection 3, managed revocation 8, expiry partition 4, enrolled startup 3, QUIC bridge reap 4. The complete required self-check passed. No dependency or migration changes are needed. Shared index and changelog updates are maintained separately from this execution record.

## Completion-path audit

The managed projector awaits affected-slot cancellation and then SS synchronization; the synchronization method waits for the apply loop acknowledgment. The loop sends its result only after the slot diff completes. Desired-slot construction, listener creation and restoration failures propagate through that acknowledgment. The projector maps errors to ss_apply_failure and clears pending removals only when every section completed. Existing proxy application uses equivalent awaited result delivery. Standalone SS API synchronization propagates its result; the generic reconciler logs failures and retries subsequent ticks. No additional same-class defect was found, and those standalone paths were not changed.

## Completion

Formatting, workspace Clippy with warnings denied, locked all-feature workspace tests, UI typecheck, lint and tests pass. Workspace Rust summaries report 793 passed, zero failed and six existing ignored cases. The node package reports 126 passed, zero failed and zero ignored. The UI suite reports 84 passed across 16 files. All 22 focused acceptance cases pass again in complete workspace testing, including both shared-slot cases, WireGuard pending removal, multi-user expiry, enrolled startup and acknowledged reap. No new test is ignored.

The original failing-first evidence remains unchanged. Captured-credential helper compilation failure is recorded in shared-swap-failing-first.log. The subsequent invalid fixture supplied a null optional port; correcting it to omit the field matches the rich-user contract. That diagnostic remains in shared-swap-invalid-fixture.log. Focused acceptance and complete self-check results are recorded in shared-swap-acceptance.log and shared-swap-self-check.log, with successful exit statuses. Executed artifact hashes are recorded separately.

Shared-slot completion and failure paths are verified without changing the driver swap algorithm, standalone behavior, dependency declarations or the lockfile. The implemented behavior and functional acceptance are complete. Additional load validation remains necessary for concurrent live-removal behavior; shared index and changelog updates remain separate.

## Processed failure retry investigation

The periodic removal worker currently selects unresolved runtime outcomes as well as convergence markers. This reprocesses unchanged failures without pending live work and creates new outcome sequences and reports on every tick. The expiry selector has the same failure-only predicate, even when an expired user has no remaining grant or convergence marker.

Select automatic removal retries only from durable SS, proxy, WireGuard and tunnel convergence markers. Expiry continues to select active grants and those same markers. A processed failure remains visible for reporting, while new desired content and explicit resynchronization still invoke projection. Preserve the first real failure and its report as a positive control, then assert both selectors leave sequence and report count unchanged without pending work.

## Processed failure retry results

The original reproduction is retained as a strengthened behavior assertion in the managed acceptance module. Before the selector fix, startup and the next timer tick increased report count from one to three. The initial real proxy runtime failure and its single report remain the positive control. After the fix, both outcome sequence and report count stay exactly unchanged through runtime restart and the following timer tick. Explicit resynchronization and later changed content each create one new processing result.

An independent expiry regression first creates a real SS application failure for an already expired user with no grant or convergence marker. The previous selector retried it and returned a runtime error. The corrected selector returns zero work on repeated sweeps and preserves all outcome sequences and report count. Both tests query durable state and keep the original failure visible; no result is rewritten to hide repeated processing.

Focused acceptance passes 24 cases with zero failures or ignored cases: user projection three, managed revocation eight, expiry partition five, enrolled startup four, and QUIC reap four. Existing shared-slot traffic, pending SS/proxy/WireGuard/tunnel removal, missing-runtime recovery, multi-user expiry, dropped acknowledgment, durable retry after restart, and fixed-code report replay all remain covered.

## Retry selector audit

The immediate startup tick and five-second removal timer call only the convergence-marker selector. The expiry timer calls a selector for due users with active grants or the same markers. Neither selector uses unresolved outcomes as retry work. Marker creation and cleanup are transactional and survive deletion; fixed prefix filtering identifies the affected user. Explicit projector calls remain available for new desired content and resynchronization.

The durable-control unresolved-failure query remains a read-only reporting view. Incomplete configuration work is selected by its completion flag, not a failed outcome. Report claiming and rescheduling retry delivery of existing payloads without invoking projection or advancing outcome sequences. Control configuration/status timers and standalone driver reconciliation remain unchanged. A processed grant failure without a convergence marker intentionally waits for new content or explicit resynchronization; outstanding live removals continue automatic retry. Separate load validation remains necessary for concurrency-sensitive behavior.

## Processed failure retry completion

Formatter, workspace Clippy with warnings denied, locked all-feature workspace tests, UI typecheck, lint and tests pass. Rust reports 795 passed, zero failed and six existing ignored cases; the node package reports 128 passed with zero failures or ignored cases. UI reports 84 passed across 16 files. All 24 focused acceptance cases pass again in workspace testing. No new test is ignored.

The two regressions failed before implementation: the periodic worker increased reports from one to three, and expiry retried a failure-only user and returned runtime_unavailable. Initial outcomes and reports remain positive controls. The failing-first output is retained in processed-retry-failing-first.log; successful focused and complete checks are retained in processed-retry-acceptance.log and processed-retry-self-check.log. The reproduced integration assertion now lives in the in-scope managed-user acceptance module. Shared-slot reconnect and dedicated-listener isolation coverage is unchanged, as are the Shadowsocks dependency and startup/control wiring.

Both failure-only selectors are corrected. Outstanding SS, proxy, WireGuard and tunnel convergence markers remain retryable, including deleted-user restart recovery. Reporting views and existing report-delivery retries remain unchanged. Functional implementation and acceptance are complete; concurrency-sensitive live-removal behavior still requires separate load validation.
