# 20261124-1400-newv-renewal-expiry-race Keep renewals pushed at the expiry from losing their peer

- **status**: completed
- **priority**: P1
- **owner**: main/2026-11-24
- **createdAt**: 2026-11-24 14:00

## Description

newv pushes renewals in bursts right when users expire. `apply_add` read the
user, then wrote the new expiry and added the peer; the module's sweep
(`sweep_expired`, every 10 min, outside the push lock) listed expired users
and deleted them by id. A sweep between the read and the write deleted the
user: the expiry update hit no row and `add_user_peer` failed with
`peer not found: newv-<id>`; a sweep that listed before the write deleted
the just-renewed user. newv does not retry, so the renewed user had no peer.
On hk-4 (43.239.85.4) 19919 lost 9 renewals on 2026-11-23 15:15 UTC and
19918 3 on 2026-11-24 13:17, 19921 one on 2026-11-21.

`apply_add` writes the expiry before it reads the user's peers and creates
the user when that write finds none; the sweep deletes a user only while it
is still expired, in the same statement.

Acceptance: renewals pushed while both expiry jobs run concurrently all
succeed and keep their user and peer.

## ActiveForm

Keeping renewals pushed at the expiry from losing their peer

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: apply_add (crates/nsp/src/newv/push.rs) renews first via update_expires_at and creates the user when it hit no row; sweep_expired uses the new UsersRepo::delete_expired (crates/db/src/repo.rs). renewals_racing_the_expiry_sweep_keep_their_users_and_peers failed on the old code (peer not found / renewed user deleted) and passes 8/8 runs now; nsp and nsp-db suites, clippy -D warnings and fmt pass.
