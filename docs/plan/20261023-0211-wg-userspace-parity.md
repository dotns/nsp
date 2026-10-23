# 20261023-0211-wg-userspace-parity Give the userspace WireGuard backend the newv node features

- **status**: approved
- **createdAt**: 2026-10-23 02:11
- **approvedAt**: 2026-10-23 02:15
- **relatedTask**: 20261023-0211-wg-userspace-parity

## Context

- A newv port switched to the userspace (gotatun, lazy peers) backend on
  156.146.56.201 on 2026-10-23 lost two features the kernel backend has:
  - `UserspaceBackend::add_secondary_address` returns `Unsupported`, so the
    DNS forwarder could not bind 22.0.0.2 and did not start. The newv
    clients' DNS stopped for about 100 s until the port went back to the
    kernel backend.
  - `install_baseline_tc` turns rate caps off for the userspace backend.
- Both gaps are deferrals, not limits of the TUN device:
  - The userspace backend already moves the interface address with
    `ip addr` (`set_interface_subnet` through `move_interface_address`).
  - PLAN-012 (git 09364c41, Risks) records that tc on a TUN device is a
    real shaping point. It deferred userspace only because HTB root plus
    ingress `mirred` to the ifb had not been validated on TUN.
- The userspace backend is needed for a like-for-like comparison with
  newv's wireguard-go, and for hosts without the WireGuard module.
- `crates/wg-driver/tests/netns.rs` already holds privileged userspace
  tests (`--features netns`, `#[ignore]`, CAP_NET_ADMIN).

## Proposal

1. **Secondary address on userspace**: `add_secondary_address` and
   `remove_secondary_address` use the same `ip addr add|del` helpers as
   the kernel backend, shared from `kernel.rs`; `supports_secondary_address`
   becomes true.
2. **Rate caps on userspace**: drop the userspace gate in
   `install_baseline_tc`, so baseline tc (HTB root on wg0, ingress redirect
   to the ifb) and the per-peer classes go on the TUN device as on the
   kernel one. Lazy mode needs nothing extra: the classes match addresses
   and the active-peer set comes from the backend stats, which list the
   peers currently installed.
3. **Tests first**:
   - netns tests: a started userspace driver adds and removes a secondary
     address; baseline tc and a peer's classes exist on the TUN device.
   - unit test: the userspace backend reports secondary address support,
     and `install_baseline_tc` no longer turns rate caps off for it.
   - The netns tests run in a sibling container with NET_ADMIN.
4. **Validation before production**, on the test instance nsp-newv-19731
   switched to userspace, with a WireGuard client container on 201:
   - handshake, gateway and DNS through 22.0.0.1 and 22.0.0.2;
   - a capped download holds the 30 Mbps peer rate;
   - ping latency under load and gotatun memory stay sane.
5. **Production trial**: switch one newv port (19225) to userspace through
   the deploy inventory. Compare it in the same daily window as yesterday's
   newv baseline (16:30-18:45 UTC) against newv and kernel-backend ports,
   using the existing sampler; with userspace the crypto CPU shows in the
   container's own CPU.

## Risks

- HTB stacked over gotatun's own queues may add burst or latency under
  load. Step 4 measures it before any user traffic. If it is unacceptable,
  rate caps stay off for userspace and the port does not move.
- The trial port's users run on the slower path for the trial; the switch
  back is one deploy, about 20 s of downtime.

## Scope

- `crates/wg-driver/src/backend/{kernel.rs,userspace.rs}` and
  `crates/wg-driver/src/lib.rs`, with their tests and `tests/netns.rs`.
- Docs (`docs/newv.md`, the changelog).
- Deploy: inventory only, for the trial.

No API, configuration or database changes.

## Annotations

- 2026-10-23 02:11: drafted after the 19225 userspace switch was rolled back; the user chose to close the gaps (option 1).
- 2026-10-23 02:15: approved by the user.
