# Shadowsocks access isolation

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-09-30 07:23

## Description

Require a user credential for every Shadowsocks connection, including empty startup and final-user removal. Reject supplied credentials that equal another user's credential anywhere on the node or the server identity key before persistence. Preserve per-user TCP cancellation and reset the shared UDP relay on revocation.

## Investigation

Empty desired state creates a default listener. Its configuration currently omits the user manager and permits identity-only traffic. All listener construction uses the same configuration builder. Supplied-key validation already holds a SQLite write reservation, but checks only key length and rate. UDP receive metadata exposes authenticated users; the embedded service does not expose selective association teardown.

## Proposal

Always install a user manager, including an empty one. Prove empty-manager denial over TCP and UDP across lifecycle transitions. Compare decrypted supplied credentials inside the existing managed transaction and reject the whole conflicting user with a fixed enum code. Preserve removal-before-cancellation ordering and completed acknowledgements. Reset all UDP associations when removing a live key; other users reconnect with unchanged credentials while their existing TCP connections continue.

## Acceptance

Pending failing-first evidence, focused traffic and reconciliation tests, and Rust/UI self-checks. The standalone test previously accepting server identity authentication is changed to assert refusal. The duplicate-key behavioral reproductions first demonstrate the current defect, then their setup will assert atomic conflict rejection because equal keys cannot identify separate users. The UDP reproduction retains its attribution and stable-session controls, then asserts the required reset and revoked-user refusal.

## Implementation

The shared configuration builder always installs a user manager, including an empty one. The managed transaction compares supplied keys against all other credential rows, retained desired grants, and the persisted server identity key before changing state. Conflicts use the existing closed `invalid_user` code and include the rejected content digest. Standalone generation remains random.

The existing per-user TCP cancellation and UDP restart implementation is retained. UDP revocation resets every association in the shared relay; retained users resume with unchanged credentials. Authenticated UDP attribution is available, but selective association teardown is unavailable in the embedded service.

The authorized Shadowsocks service 1.25 dependency update and its build prerequisites are preserved without further dependency changes.

## Failing-first evidence

Real encrypted traffic reproduced all reported behaviors before the production fix. The final dedicated grant test returned encrypted `after!` data after removal. Equal-key tests observed the retained stream ending unexpectedly and the removed user's retired stream still returning `after!`. The standalone empty-user test received `hello` using only the identity key. The UDP attribution and repeated-read controls passed, then the old selective-session assertion failed because the shared relay changed Bob's server session. These were behavioral assertion failures, with no ignored tests or compilation failures. The durable validation artifact is `failing-first.log`.

The equal-key tests now use distinct accepted keys, reject the attempted duplicate update atomically, and retain the original retained-stream and retired-stream assertions. The UDP test preserves attribution and stable readings before and after the reset, then asserts the approved reset and denial of Alice's old credentials.

## Validation

Pending detached focused acceptance runs and the complete Rust/UI self-check. Tests cover TCP and UDP at empty startup, final shared and dedicated grant removal, stop/start, and a fresh driver on the same database, for both standalone issuance and managed projection. Transactional tests compare sealed grant and desired-intent rows plus runtime URLs after conflicts on shared and dedicated ports and against the identity key. Existing managed tests cover other users' established TCP traffic, late authentication racing revocation, and failed removal acknowledgements.
