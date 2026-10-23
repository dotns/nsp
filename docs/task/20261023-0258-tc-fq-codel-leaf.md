# 20261023-0258-tc-fq-codel-leaf Keep latency low when a rate-limited peer fills its cap

- **status**: in_progress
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
