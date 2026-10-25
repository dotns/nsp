# 20261025-1343-ss-lazy-tc-shaping Install Shadowsocks tc shaping lazily for active ports only

- **status**: implementing
- **createdAt**: 2026-10-25 13:43
- **approvedAt**: 2026-10-25 13:50
- **relatedTask**: 20261025-1343-ss-lazy-tc-shaping

## Context

Follow-up from the newv outline migration (pilot 124.71.35.6 on
`feat/newv-outline`). Raised by the owner: a node with thousands of keys but
only ~100 active clients should not carry thousands of tc rules.

- `build_ss_tc_desired_set_for_rates` (`crates/ss-driver/src/driver.rs:2349`)
  turns every slot with `rate_kbps > 0` into a tc class plus TCP/UDP filters
  on the listener dev, and, when `limit_upload` is on, the same again on each
  `nsp-ifb-<dev>`. It iterates all rated slots, not just active ones.
- The class ids come from `SsClassIdAllocator` in an owner range the netctl
  tc layer caps; `build_ss_tc_desired_set_for_rates` already errors when the
  rated-slot count exceeds that capacity (~4096 ports). So a node with more
  than ~4096 rated keys cannot start today, regardless of how few are active.
- The desired set feeds a declarative reconcile: `build_precommit_ss_tc_shaping_plan`
  (`driver.rs:2228`) diffs desired vs current and the netctl layer adds/removes
  the delta. Lazy shaping is a change to which ports are *desired*, not to the
  apply mechanism.
- Per-key client activity already exists from the outline work:
  `SsDriver::client_activity(window)` records `(user_id, port, ip, last_seen)`
  on TCP handshake and UDP receive, pruned after 300 s.
- The old outline node ran a 15 s loop that kept tc only for keys with traffic
  in the last 120 s (`user_track.py` / `update_active_users`), removing idle
  ports.
- The in-process limiter (`slot_in_process_limiter`, `driver.rs`) is separate
  and already per-port; this plan is about the kernel tc backend only. The
  in-process fallback must keep shaping every rated port (it has no 4096 cap).

## Proposal

1. Config (`crates/core/src/config.rs`, `[shadowsocks]`): add
   `tc_active_only` (bool, default `false` so current behaviour is unchanged)
   and `tc_active_window_secs` (default 120, matching the old node). OL nodes
   set `tc_active_only = true`.
2. ss-driver: when `tc_active_only` is set and the backend is the kernel tc
   backend, `build_ss_tc_desired_set_for_rates` includes a rated slot only
   when its port appears in the active set (a port seen within
   `tc_active_window_secs`, from the existing client-activity map). Idle ports
   produce no classes. The capacity check then applies to the active count,
   not the total.
3. A refresh driver: a task on a tick (reuse the activity cadence, ~15 s)
   recomputes the active set and, when it changed, triggers the existing
   tc reconcile so newly active ports gain a class and idle ones lose theirs.
   No new apply path — it calls the same desired-set build + reconcile.
4. Correctness details:
   - A port's class is added on its first activity; until then the port is
     unshaped for at most one tick. Acceptable and matches the old node.
   - When `tc_active_only` is off, behaviour is byte-for-byte as now.
   - The in-process backend ignores the flag (shapes all rated ports).
   - `limit_upload` interaction unchanged: active ports still get the IFB
     side when upload limiting is on.

RED tests first (`crates/ss-driver`):
- desired set with `tc_active_only`: only ports in the active set yield
  classes; an empty active set yields none; flag off yields all (current).
- capacity: 5000 rated keys with 100 active passes with the flag on, fails
  with it off.
- a port going active then idle across refreshes adds then removes its class
  (mock tc manager, assert the diff).
- `limit_upload=true` + active: IFB classes only for active ports.

## Risks

- A burst of newly active ports within one tick all reconcile together; the
  netctl apply is already batched, so this is one apply, not N.
- Activity is recorded for UDP before authentication (documented in the OL
  work); an unauthenticated UDP packet could briefly mark a port active. Low
  impact (a class with the user's own rate) and self-heals when it goes idle.
- If active ports themselves exceed the 4096 cap the node still fails; that is
  inherent to tc and is surfaced as the existing error.

## Scope

ss-driver `driver.rs` (~120 LOC), config.rs (~20), tests (~180). No netctl
or migration changes; deploy sets the two new vars for OL nodes
(handled in the migration plan's role, a few lines).

## Alternatives

- Raise the tc cap: does not help the "thousands of rules for ~100 active"
  waste, and tc has practical limits. Rejected.
- Always use the in-process limiter on big nodes: loses kernel offload and the
  per-port tc semantics the fleet expects. Rejected.

## Annotations

(none)
