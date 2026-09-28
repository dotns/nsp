# 20260610-0000-allowlist-iptables-rules Allowlist iptables rule tables/chains/options

- **status**: completed
- **priority**: P1
- **owner**: ijs
- **createdAt**: 2026-06-10 00:00

## Description

Finding `netctl-1` (Medium). `DefaultManager::validate_tokens`
(`crates/netctl/src/manager.rs`) is a blocklist: it rejects only
`; | ` $` per token and applies no table/chain/option allowlist. A token
like `--modprobe=/tmp/x.sh` survives and iptables runs it as root. This is
the single validation choke point for both the admin API and the
control-center poller (`register()` calls it), so an allowlist here closes
both vectors.

Acceptance criteria:
- Tables restricted to an allowlist (`filter`, `nat`, `mangle`, `raw`).
- Chains restricted to built-ins (`INPUT`, `OUTPUT`, `FORWARD`,
  `PREROUTING`, `POSTROUTING`).
- Spec tokens: any `-`/`--` flag must be in an allowlist of safe
  match/target options; `--modprobe` and friends are rejected. Value
  tokens keep the shell-metacharacter rejection.
- All internal rule constructions still validate (WG nat MASQUERADE,
  filter ACCEPT/DROP, split-driver mangle MARK/--match-set, ssh-guard).
- New tests: reject `--modprobe`, accept mangle/nat specs.
- `cargo test -p nsp-netctl` passes.

## ActiveForm

Replacing the iptables spec blocklist with table/chain/option allowlists.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Linked report: `docs/code-review-2026-06-10.md` §2 (`netctl-1`). A
structured rule DTO is the longer-term fix; this task does the allowlist.
