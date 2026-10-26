# 20261026-0220-wg-baseline-rule-dedupe Replace the WG baseline iptables rules at start instead of adding another copy

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-26-perf
- **createdAt**: 2026-10-26 02:20

## Description

`WgDriver::install_baseline_rules` registers the baseline FORWARD ACCEPT,
TCPMSS, MASQUERADE and DNS-redirect rules through
`IptablesManager::register`, which always inserts new rows with fresh ids.
Only `stop` and the subnet reload remove the `wg-driver` rows first. When an
instance exits without running `stop` (SIGKILL after the stop timeout, crash,
host reboot, `docker rm -f`), the rows stay; the next start's `reconcile`
reinstalls them and `install_baseline_rules` adds one more copy. On
43.239.85.79 (hk-79) nsp-newv-19390 had eight copies of each rule on
2026-10-26, so every forwarded packet walks eight times the rules, part of the
~6.7% of CPU perf attributed to interface-name matching (`strnlen`,
`sized_strscpy`, `nft_meta_store_ifname`).

Acceptance:

- After start, the `wg-driver` source holds exactly one copy of each baseline
  rule, in the DB and in the kernel, whatever rows a previous run left.
- The subnet reload keeps working (one copy after reload).
- A test covers a start with leftover `wg-driver` rows.

## ActiveForm

Deduplicating the WG baseline iptables rules

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- Fix: `crates/wg-driver/src/lib.rs` `install_baseline_rules` calls
  `remove_by_source(Source::WgDriver)` before `register`; the subnet reload no
  longer removes on its own. Test
  `baseline_rules_replace_those_a_previous_run_left` (failed with 10 rules vs
  5 before the fix). Verified: `cargo test -p nsp-wg-driver` (127 lib + 16
  integration), `cargo test -p nsp-netctl` (57), clippy `-D warnings`, fmt.

- Evidence: `iptables-save` in the netns of nsp-newv-19390 on hk-79, perf
  profile 2026-10-26 01:54 UTC.

- complete: replace baseline rules at start; tests green
