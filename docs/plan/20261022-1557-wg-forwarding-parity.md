# 20261022-1557-wg-forwarding-parity Clamp tunnel TCP MSS and redirect client DNS like newv

- **status**: completed
- **createdAt**: 2026-10-22 15:57
- **approvedAt**: 2026-10-22 15:57
- **relatedTask**: 20261022-1557-wg-forwarding-parity

## Context

- newv (19724, iptables-legacy in the container):
  `-A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1300` and
  `-t nat -A PREROUTING ! -d 22.0.0.0/30 -p udp --dport 53 -j DNAT
  --to-destination 8.8.8.128` (its first resolver group). Both wg0 MTUs are
  1420.
- nsp's WireGuard driver registers baseline rules (`install_baseline_rules`:
  MASQUERADE and two FORWARD accepts) through the iptables manager, whose
  option allowlist lacks `--set-mss` and `--dst-type`.
- With the newv MSS rule added by hand on 19731, the stalled download was
  retried by the user.

## Proposal

1. `WireguardConfig.tcp_mss: Option<u16>` and `dns_redirect: Option<Ipv4Addr>`
   (TOML; env `NSP_WG_TCP_MSS`, `NSP_WG_DNS_REDIRECT`); `tcp_mss` within
   536..=1460.
2. `WgDriver::with_tcp_mss` / `with_dns_redirect` builders, like
   `with_server_private_key`.
3. Baseline rules, when set:
   - `mangle FORWARD -i <wg> -p tcp --tcp-flags SYN,RST SYN -j TCPMSS
     --set-mss N` and the same with `-o <wg>`;
   - `nat PREROUTING -i <wg> -p udp --dport 53 -m addrtype ! --dst-type
     LOCAL -j DNAT --to-destination <ip>`: queries to the node's own
     addresses (the DNS binds) keep their target, the rest go to <ip>.
4. Allow `--set-mss` and `--dst-type` in the iptables manager.

Tests first: allowlist accepts both specs; baseline rules with and without
the settings; configuration validation.

## Risks

- Clamping lowers the MSS for every tunnelled TCP connection, as newv did.
- DNS to other resolvers is answered by the node's forwarder; DNS over TCP
  or DoH is not redirected, as with newv.

## Scope

`crates/core/src/config.rs`, `crates/nsp/src/{cli,main}.rs`,
`crates/wg-driver/src/lib.rs`, `crates/netctl/src/{manager,lib}.rs`, docs;
the deploy inventory for 19731.

## Annotations

- 2026-10-22 15:57: approved by the user ("要").
- 2026-10-22: implemented as proposed; deployment on 19731 follows.
