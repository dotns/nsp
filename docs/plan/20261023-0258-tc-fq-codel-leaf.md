# 20261023-0258-tc-fq-codel-leaf Keep latency low when a rate-limited peer fills its cap

- **status**: completed
- **createdAt**: 2026-10-23 02:58
- **approvedAt**: 2026-10-23 02:58
- **relatedTask**: 20261023-0258-tc-fq-codel-leaf

## Context

- The tc manager (`crates/netctl/src/tc.rs`) shapes a peer with an HTB
  class plus a u32 filter on the WireGuard device (egress) and on its ifb
  (ingress). The class gets no leaf qdisc, so the kernel attaches a
  default FIFO as long as the device's tx queue.
- 2026-10-23 on 156.146.56.201, 30 Mbit newv default rate, one saturating
  download through a capped peer:
  - kernel backend: ping from 0.2 ms to avg 299 ms, max 634 ms;
  - userspace backend: avg 481 ms, max 882 ms.

  Uploads stayed at about 5 ms. Every capped user on the migrated ports
  sees this when they fill their cap; newv did not shape on this host.
  tk #622.
- A rule counts as present in the kernel when its filter is listed.
  `apply` (changed-only) and `reconcile` reinstall only rules whose filter
  is missing.

## Proposal

1. **Leaf qdisc in the rule.** `ensure_command_plan` adds, after the
   class:

   ```
   tc qdisc replace dev <dev> parent 1:<class> fq_codel flows 64
   ```

   - The class stays at its HTB rate; fq_codel keeps that user's own
     queue short (5 ms target) and shares it fairly between their flows.
   - `flows 64`: one user's traffic needs no 1024 hash buckets (the
     default, about 68 KB per qdisc). With active-only shaping, about 150
     active peers per port times two directions means about 20 MB per
     instance at the default, 1.3 MB with 64.
   - Deleting the class deletes its leaf.
2. **Presence includes the leaf.** `ShellTcKernel::list` also reads each
   device's qdiscs (`tc -j qdisc show dev <dev>`, one call per device) and
   marks a live rule as complete only when an fq_codel sits on its class.
   `apply` and `reconcile` treat an incomplete rule as missing and
   reinstall it. As a result:
   - classes left without a leaf by older versions, for example on a host
     network namespace, get one on the next apply or reconcile;
   - a leaf removed by hand comes back.

   Stale-rule deletion still sees every filter.
3. **Tests first**:
   - the ensure plan includes the leaf command;
   - the qdisc inventory parser maps fq_codel leaves to classes;
   - `apply` reinstalls a live rule whose leaf is missing and leaves a
     complete one alone.
4. **Live check** with the 19731 / 19730 client setup: ping under a
   saturating download on both backends, before and after.

## Risks

- fq_codel drops packets to keep the delay target; a bulk flow at the cap
  sees drops instead of delay, which is the intended trade.
- One extra `tc` call per device per `list`; a container has four or five
  devices.

## Scope

`crates/netctl/src/tc.rs` and its tests, docs (changelog). Production
rollout through the deploy playbook (container restart per port, about
1-2 s with the fast exit).

## Annotations

- 2026-10-23 02:58: the user asked to push and then handle the rate-cap latency (tk #622); the fq_codel leaf was the proposed fix.
- 2026-10-23 03:18: implemented as proposed and rolled out on 201.
