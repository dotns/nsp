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
