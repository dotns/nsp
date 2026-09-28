# 20260610-0000-canonicalize-ipv4-mapped-proxy-filter Canonicalize IPv4-mapped IPv6 in proxy destination filter

- **status**: completed
- **priority**: P0
- **owner**: ijs
- **createdAt**: 2026-06-10 00:00

## Description

Finding `proxy-1` (High). `DestinationPolicy::blocks`
(`crates/proxy-driver/src/driver.rs`) classifies the raw `IpAddr` without
canonicalizing IPv4-mapped IPv6 (`::ffff:127.0.0.1`). The V6 arm's
predicates all return false for a mapped address, so the loopback /
link-local / metadata filter is bypassed: an authenticated proxy user can
reach the colocated admin API on `127.0.0.1` and cloud IMDS at
`169.254.169.254`. Reachable via SOCKS5 `ATYP_IPV6` and via any host that
resolves to a mapped address through `lookup_host`.

Acceptance criteria:
- `blocks()` canonicalizes mapped/compat V6 to V4 before classification.
- The SOCKS5 `ATYP_IPV6` decode normalizes mapped addresses too, so the
  literal target and the resolved target are filtered identically.
- New tests cover `::ffff:127.0.0.1`, `::ffff:169.254.169.254`,
  `::ffff:10.0.0.1` (the last only under `block_private`).
- `cargo test -p nsp-proxy-driver` passes.

## ActiveForm

Hardening the proxy destination filter against IPv4-mapped IPv6 bypass.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Linked report: `docs/code-review-2026-06-10.md` §2 (`proxy-1`).
