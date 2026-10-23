# 20261023-0258-tc-fq-codel-leaf Keep latency low when a rate-limited peer fills its cap

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-23-userspace
- **createdAt**: 2026-10-23 02:58

## Description

Rate-limited peers that fill their cap see hundreds of milliseconds of
queueing delay, because the HTB classes the tc manager creates fall back
to a long FIFO. tk #622.

Acceptance:

- Every shaped class carries an fq_codel leaf, on the device and on its
  ifb.
- A rule without its leaf is reinstalled by `apply` and `reconcile`.
- Ping under a saturating download through a 30 Mbit cap stays within
  tens of milliseconds on both backends.

## ActiveForm

Keeping latency low when a rate-limited peer fills its cap

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261023-0258-tc-fq-codel-leaf.md`.

- implemented (afc44cd7): `ensure_command_plan` adds `tc qdisc replace ... parent 1:<class> fq_codel flows 64`; `LiveTcRule.leaf` from a per-device `tc -j qdisc show`; `apply` and `reconcile` reinstall rules without a leaf. Unit tests `every_class_gets_an_fq_codel_leaf`, `fq_codel_leaves_are_read_from_the_qdisc_inventory`, `apply_and_reconcile_reinstall_a_rule_without_its_leaf`; netns `rate_caps_on_tun` checks real leaves and that reconcile reads them back. Workspace tests and clippy pass.
- verified 2026-10-23 03:15 on 156.146.56.201 with a 30 Mbit test peer, saturating download / upload: kernel (19730) ping avg 1.3 ms max 4.7 ms, userspace (19731) avg 1.4 ms max 3.7 ms (before: 299/634 and 481/882 ms); throughput 28 / 28.8 Mbit/s as before.
- rolled out 2026-10-23 03:08-03:18 to all 16 newv instances on 156.146.56.201 (image afc44cd7): every HTB class on wg0 and nsp-ifb-wg0 carries its fq_codel leaf, no errors.
