# Shadowsocks access isolation

- **status**: completed
- **createdAt**: 2026-09-30 07:23
- **approvedAt**: 2026-09-30 07:23

## Context

Empty listener configuration authenticates the server identity alone. Equal supplied keys collapse to one protocol identity. UDP attribution is public but selective teardown is unavailable in the embedded relay.

## Proposal

Install an empty manager for empty users, enforce node-wide supplied credential uniqueness within the managed transaction, retain per-user TCP cancellation, and reset the shared UDP relay on key removal.

## Risks

Empty-manager rejection needs real traffic validation for both protocols. Credential conflicts must leave prior intent and runtime intact. UDP resets affect all users' associations but preserve credentials and established TCP sessions.

## Scope

Shadowsocks driver configuration and traffic tests, managed Shadowsocks validation tests, transactional credential validation, and the supplied-key rule in the control-center contract.

## Alternatives

If an empty manager accepts identity-only traffic, suppress the empty listener. Distinct user labels cannot disambiguate equal cryptographic credentials. Selective UDP teardown is unavailable through the current embedded service API.

## Results

The common configuration builder retains an empty user manager. Real TCP and UDP tests reject identity-only traffic at startup, after final shared and dedicated removal, after restart and with fresh drivers over the same database. Managed validation rejects node-wide duplicate credentials and the identity key before persistence. Existing per-user TCP cancellation preserves other users' established streams; UDP revocation resets the shared associations and retained users resume with unchanged credentials.

Two focused acceptance runs each passed 83 driver tests, 13 managed revocation tests and four managed reconciliation tests. The driver retains one existing ignored unit test; all new protocol tests ran without skips. Format and Clippy passed. Workspace tests passed 807 tests with six existing ignored tests and no failures. UI typecheck and lint passed; all 84 UI tests across 16 files passed. The complete validation exited zero and recorded source and executable SHA-256 identities.

## Concurrent validation

Concurrent validation exposed a positive UDP echo timeout before revocation. Completion is withdrawn pending transport diagnosis, a correction supported by evidence, and new validation of the corrected source. Existing positive controls and denial assertions remain required.

## UDP client session correction

Transport diagnostics reproduced the dedicated-listener positive UDP failure and showed authenticated payload decryption rejection after the listener bound and TCP traffic passed. The upstream UDP cipher cache uses credential allocation addresses and session IDs. Reusing a default or fixed client-session ID across released credentials can select a cached cipher for the old allocation contents.

A deterministic real-crypto test first calibrates successful decryption, then changes a credential in the same allocation and requires an independently decrypted replacement-client packet to round-trip. With default session control it failed with `Aead2022Error(DecryptPayloadError)`, reproducing the transport mechanism without timing or allocator heuristics.

Every new UDP acceptance client now receives a cryptographically random session ID and starts at packet ID one, as required for a new protocol session. Retained associations keep their original session and advance packet IDs. All audited managed lifecycle, shared reset, standalone lifecycle, and driver authenticated-user controls use this constructor. Temporary global debug tracing is removed. The two-second positive bounds, successful TCP/UDP calibration, authenticated user attribution, stable repeated association readings, required shared reset and revoked-user refusal assertions are unchanged. This corrects protocol-client setup; it does not change the upstream pointer-keyed cache or server authorization behavior.

Validation of the corrected committed source is complete; results follow.

## Corrected-source results

The deterministic encrypted session regression passes with fresh per-client random session IDs. Two focused concurrent runs each passed 84 driver tests, 13 managed revocation tests and four managed reconciliation tests. One existing driver unit test remains ignored; every new protocol test ran without skips. The original two-second positive UDP bound and all positive, reset, retained TCP and refusal assertions remain intact.

Format and Clippy passed. Workspace Rust tests passed 808 tests with no failures and six existing ignored tests; UI typecheck and lint passed, and 84 tests across 16 UI files passed. The complete script exited zero. Source hashes matched, and actual executed focused/workspace binaries were recorded independently of historical artifacts. These results supersede the earlier historical acceptance totals.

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
