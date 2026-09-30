# Shadowsocks access isolation

- **status**: completed
- **priority**: P1
- **createdAt**: 2026-09-30 07:23

## Description

Require a user credential for every Shadowsocks connection, including empty startup and final-user removal. Reject supplied credentials that equal another user's credential anywhere on the node or the server identity key before persistence. Preserve per-user TCP cancellation and reset the shared UDP relay on revocation.

## Investigation

Empty desired state creates a default listener. Its configuration currently omits the user manager and permits identity-only traffic. All listener construction uses the same configuration builder. Supplied-key validation already holds a SQLite write reservation, but checks only key length and rate. UDP receive metadata exposes authenticated users; the embedded service does not expose selective association teardown.

## Proposal

Always install a user manager, including an empty one. Prove empty-manager denial over TCP and UDP across lifecycle transitions. Compare decrypted supplied credentials inside the existing managed transaction and reject the whole conflicting user with a fixed enum code. Preserve removal-before-cancellation ordering and completed acknowledgements. Reset all UDP associations when removing a live key; other users reconnect with unchanged credentials while their existing TCP connections continue.

## Acceptance

Failing-first evidence, focused traffic and reconciliation tests, and Rust/UI self-checks are complete. The standalone test previously accepting server identity authentication is changed to assert refusal. The duplicate-key behavioral reproductions first demonstrate the current defect, then their setup will assert atomic conflict rejection because equal keys cannot identify separate users. The UDP reproduction retains its attribution and stable-session controls, then asserts the required reset and revoked-user refusal.

## Implementation

The shared configuration builder always installs a user manager, including an empty one. The managed transaction compares supplied keys against all other credential rows, retained desired grants, and the persisted server identity key before changing state. Conflicts use the existing closed `invalid_user` code and include the rejected content digest. Standalone generation remains random.

The existing per-user TCP cancellation and UDP restart implementation is retained. UDP revocation resets every association in the shared relay; retained users resume with unchanged credentials. Authenticated UDP attribution is available, but selective association teardown is unavailable in the embedded service.

The authorized Shadowsocks service 1.25 dependency update and its build prerequisites are preserved without further dependency changes.

## Failing-first evidence

Real encrypted traffic reproduced all reported behaviors before the production fix. The final dedicated grant test returned encrypted `after!` data after removal. Equal-key tests observed the retained stream ending unexpectedly and the removed user's retired stream still returning `after!`. The standalone empty-user test received `hello` using only the identity key. The UDP attribution and repeated-read controls passed, then the old selective-session assertion failed because the shared relay changed Bob's server session. These were behavioral assertion failures, with no ignored tests or compilation failures. The durable validation artifact is `failing-first.log`.

The equal-key tests now use distinct accepted keys, reject the attempted duplicate update atomically, and retain the original retained-stream and retired-stream assertions. The UDP test preserves attribution and stable readings before and after the reset, then asserts the approved reset and denial of Alice's old credentials.

## Validation

Both focused acceptance runs and the complete Rust/UI self-check passed. Tests cover TCP and UDP at empty startup, final shared and dedicated grant removal, stop/start, and a fresh driver on the same database, for both standalone issuance and managed projection. Transactional tests compare sealed grant and desired-intent rows plus runtime URLs after conflicts on shared and dedicated ports and against the identity key. Existing managed tests cover other users' established TCP traffic, late authentication racing revocation, and failed removal acknowledgements.

## Acceptance results

- `cargo test -p nsp-ss-driver --locked`: both runs passed 83 tests, with zero failures and one existing ignored unit test. The new encrypted authentication and lifecycle suite passed all three tests with zero ignored tests.
- `cargo test -p nsp managed_revocation --locked`: both runs passed all 13 selected tests, with zero failures or ignored tests. These include the final dedicated-grant reproduction, retained TCP continuity, retired TCP cancellation, removal races, runtime failure reporting, shared UDP reset and revoked-credential denial.
- `cargo test -p nsp managed_user_reconcile --locked`: both runs passed all four selected tests, with zero failures or ignored tests. Supplied-key conflicts on shared and dedicated ports and against the node identity reject the whole user with its digest while preserving sealed grants, desired intent and runtime credentials.
- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- `cargo test --workspace --all-features --locked`: 807 passed, zero failed, six existing ignored tests across 50 suite summaries. No new test is ignored.
- `bun run typecheck` and `bun run lint`: passed.
- `bun run test`: 84 passed across 16 test files, with zero failures.

The complete validation script exited zero. Source and lockfile SHA-256 hashes and the encrypted protocol test binary hash matched the validation artifacts. The final acceptance metadata changes documentation only; executable source is unchanged from the validated revision.

An initial test construction error was corrected by default-constructing the upstream non-exhaustive UDP control type. Independent Alice and Bob client-session IDs prevent the positive controls from colliding in the upstream session map and replay window. Both retained server-session readings remain stable before and after the required reset; Alice's old association and a new association using her removed credential are refused.

## Concurrent validation

Repeated concurrent revocation validation failed in the positive encrypted UDP echo before revocation. The earlier focused and workspace passes remain historical validation, but completion is withdrawn until this failure is diagnosed and corrected. TCP positive control passed before the UDP timeout. The lifecycle test now records transport diagnostics and identifies shared versus dedicated listener failures while preserving its original protocol assertions and timeout. No source correction is claimed from a timeout alone.

## UDP client session correction

Transport diagnostics reproduced the dedicated-listener positive UDP failure and showed authenticated payload decryption rejection after the listener bound and TCP traffic passed. The upstream UDP cipher cache uses credential allocation addresses and session IDs. Reusing a default or fixed client-session ID across released credentials can select a cached cipher for the old allocation contents.

A deterministic real-crypto test first calibrates successful decryption, then changes a credential in the same allocation and requires an independently decrypted replacement-client packet to round-trip. With default session control it failed with `Aead2022Error(DecryptPayloadError)`, reproducing the transport mechanism without timing or allocator heuristics.

Every new UDP acceptance client now receives a cryptographically random session ID and starts at packet ID one, as required for a new protocol session. Retained associations keep their original session and advance packet IDs. All audited managed lifecycle, shared reset, standalone lifecycle, and driver authenticated-user controls use this constructor. Temporary global debug tracing is removed. The two-second positive bounds, successful TCP/UDP calibration, authenticated user attribution, stable repeated association readings, required shared reset and revoked-user refusal assertions are unchanged. This corrects protocol-client setup; it does not change the upstream pointer-keyed cache or server authorization behavior.

Validation of the corrected committed source is complete; results follow.

## Corrected-source acceptance results

The two concurrent focused runs and complete Rust/UI validation passed after the UDP session correction. Each `cargo test -p nsp-ss-driver --locked -- --test-threads=8` run passed 84 tests, with zero failures and one existing ignored unit test. All four encrypted integration tests ran with zero ignores, including the deterministic credential allocation reuse regression. Each `cargo test -p nsp managed_revocation --locked -- --test-threads=8` run passed all 13 selected tests with zero failures or ignores, preserving the original two-second positive UDP bound. Each managed reconciliation run passed all four selected tests with zero failures or ignores.

Format and Clippy passed. `cargo test --workspace --all-features --locked` passed 808 tests, with zero failures and six existing ignored tests across 50 suite summaries. UI typecheck and lint passed; all 84 UI tests across 16 files passed. The complete script exited zero. These corrected-source results supersede the earlier acceptance totals, which remain historical evidence.

The source and lockfile SHA-256 manifest matches the validated revision. Executed artifact identities were recorded from the actual focused and workspace test log paths after the complete run, excluding unrelated historical binaries. The completion commit changes only these acceptance documents. The deterministic regression and transport evidence identify the upstream pointer-keyed cache limitation, while fresh random protocol session IDs correct the affected acceptance-client setup without changing server cryptography, authorization or revocation behavior.

## Data-plane shutdown correction

Encrypted TCP reproductions showed that stop refused new connections but current and retired authenticated streams still echoed payloads. Both tests failed after their successful encrypted positive controls, including the retained-stream control after ordinary listener replacement.

Stopping now cancels the generation-wide session tokens for both current and retired listeners. It joins current listener tasks before closing and awaiting every generation task tracker, covering handshakes as well as authenticated relays. Startup and shutdown share a lifecycle mutex so a concurrent stop cannot acknowledge another incomplete stop, and a restart cannot overlap teardown. Ordinary listener replacement retains its separate listener token and does not cancel generation-wide sessions. Per-user removal continues to remove keys before canceling and awaiting that user's tracked tasks.

The driver trait shutdown and local protocol stop endpoint both await the corrected stop method. Tracker ownership, retired weak references, accept-task registration, authenticated user registration, listener removal, replacement and per-user cancellation have been inspected. Corrected-source acceptance is complete below; previous results remain historical evidence.

UDP proxy forwarding tasks also register in their listener generation's tracker, so the shutdown barrier waits for their existing abort-on-drop cleanup. The apply task is canceled while the state lock is held to prevent a queued configuration swap from installing another listener during teardown.

The first shutdown validation stopped at compilation because the UDP association-capacity test fixture omitted the new task tracker. Both UDP proxy fixtures now provide a tracker; their capacity, availability and closed-channel assertions are unchanged. No behavioral pass is claimed from that incomplete run. The corrected fixture and shutdown implementation passed the complete validation below.

## Shutdown acceptance results

The corrected source passed both concurrent focused iterations and the complete Rust/UI self-check. Each `cargo test -p nsp-ss-driver --locked -- --test-threads=8` run passed 86 tests with zero failures and one existing ignored unit test. Each run includes both encrypted shutdown regressions: current authenticated streams and retained streams from a replaced listener both close before stop returns, with two passed, zero failed and zero ignored. Their encrypted positive controls, including uninterrupted traffic after ordinary listener replacement, remain intact. All four encrypted authentication and UDP session controls also passed without skips.

Each `cargo test -p nsp managed_revocation --locked -- --test-threads=8` run passed 13 tests with zero failures or ignores. Each `cargo test -p nsp managed_user_reconcile --locked` run passed four tests with zero failures or ignores. These preserve empty-user TCP/UDP refusal, atomic duplicate-key rejection, retained TCP continuity, authenticated UDP attribution, association reset, revoked-user refusal and the original two-second positive UDP bound.

`cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` passed. `cargo test --workspace --all-features --locked` passed 830 tests, with zero failures and six existing ignored tests across 51 suite summaries. UI typecheck and lint passed, and all 84 UI tests across 16 files passed. Every validation stage and the complete script exited zero.

The ignored baseline is unchanged: the driver removal-error health assertion, default-route normalization assertion, driver add/rotate/remove round-trip, kernel bringup/teardown, rapid stop/start TUN release and real peer-spawn checks remain ignored. No added encrypted test is ignored.

The six source and lockfile hashes matched the validated committed source. Test binary identities were captured immediately after each test stage from its actual execution log; 67 execution hash entries resolve to 51 distinct final artifacts, all verified with zero mismatches. This completion changes only the two acceptance documents and leaves validated executable source unchanged. These results supersede earlier historical totals.
