# 20261024-1606-dns-fallback-upstreams Fall back to backup DNS upstreams while the main ones fail

- **status**: completed
- **createdAt**: 2026-10-24 16:06
- **approvedAt**: 2026-10-24 16:10
- **relatedTask**: 20261024-1604-dns-fallback-upstreams

## Context

- Each listener (primary 22.0.0.1, secondary 22.0.0.2) owns one
  `UpstreamSet` (`crates/dns-driver/src/lib.rs` `desired_listeners`, built
  around line 574). `forwarder::forward` races every upstream of the set in
  parallel and returns the first NOERROR/NXDOMAIN reply; when none arrives
  within `query_timeout_ms` (default 2500 ms) the client gets a synthesised
  SERVFAIL (`forwarder.rs` 79-152). List order has no effect, there is no
  retry, no health memory, and no fallback to the other group.
- So adding 1.1.1.1 to `secondary_upstreams` today would race it on every
  query: it would answer much of the traffic even while zdns is healthy,
  bypassing zdns. A separate tier is needed.
- Upstream entries are `nsp_core::config::DnsUpstream` (`crates/core/src/config.rs`
  1209-1226, `deny_unknown_fields`), validated by `dns_driver::validate`
  (`lib.rs:114`). `[dns]` in nsp.toml seeds the `dns_settings` row only on
  first init (`crates/nsp/src/main.rs` 287-297, 741); afterwards the row is
  authoritative and `PUT /api/dns` hot-reloads the driver through
  `DnsDriver::apply` (`crates/api/src/dns.rs`). The upstream lists are JSON
  columns (`crates/db/src/dns.rs`), so a new field on `DnsUpstream` needs no
  schema migration.
- nsp-center's managed `DnsPolicy` carries the same `DnsUpstream` type
  (`nsp-center/src/contract.rs:523`); managed nodes get their DNS from it.
- Incident on 2026-10-24, about 14:40-15:40 UTC: 43.239.85.2/.5 accepted TCP
  on 853 but never finished the TLS handshake, so every 22.0.0.2 query on 9
  hosts (about 200 ports) took 2.5 s and returned SERVFAIL.

## Proposal

1. **Config**: `DnsUpstream` gains `fallback: bool`
   (`#[serde(default, skip_serializing_if = "is_false")]`), so stored rows,
   API bodies and nsp.toml without it keep their meaning, and JSON written
   for configs without backups stays byte-identical.

   ```toml
   [[dns.secondary_upstreams]]
   url = "tls://1.1.1.1"
   tls_server_name = "cloudflare-dns.com"
   fallback = true
   ```

   `validate` rejects an enabled group whose upstreams are all `fallback`.
2. **Forwarder**: `UpstreamSet` splits into `upstreams` (main) and
   `fallback`, plus a shared `Arc<TierHealth>` (atomics: consecutive main
   failures, consecutive probe successes, `down` flag, last probe instant)
   and a `FallbackPolicy` (constants with `Default`, overridable in tests
   only): `hedge_after = timeout / 2`, `down_after = 3`, `up_after = 2`,
   `probe_interval = 5 s`. With an empty `fallback` list `forward` runs
   exactly as today.
   - **Main up**: race the main upstreams. If no acceptable reply has
     arrived after `hedge_after`, also race the fallback upstreams; the first
     acceptable reply from either tier wins, within the same overall
     timeout, so the worst case stays `query_timeout_ms`.
   - The main tier's outcome for the query (an acceptable reply within the
     timeout or not) is recorded when it settles, without delaying the
     client. `down_after` consecutive failures mark the group down and log
     a WARN naming the group and its main upstreams.
   - **Main down**: clients are answered by the fallback tier only. At most
     once per `probe_interval`, the current query is also sent to the main
     tier in the background, and its reply is not used. `up_after`
     consecutive probe successes mark the group up again, logged at INFO.
     A probe failure resets the success count.
   - A config apply builds fresh sets, so health starts as up.
3. **Tests**:
   - `forwarder.rs`, with local UDP fake upstreams that count queries and
     a black-hole socket that never answers:
     - healthy main: the fallback receives no queries;
     - dead main: answers come from the fallback before the timeout, and
       after `down_after` failures they come at once;
     - main recovers: the group returns to it and the fallback count stops
       growing;
     - no fallback configured: the behaviour matches today.
   - `lib.rs`: validation of an all-fallback group, and parsing of the new
     field.
   - `core`: the serde default and the field omitted on serialisation.
4. **Docs**: describe `fallback` in the DNS section of the config docs.

Rollout, done in the deploy repo after the nsp release, which restarts
each port once for about 10 s:
- the nsp.toml template gets `fallback` entries from a new
  `nsp_dns_fallback_upstreams` variable, for new instances;
- existing instances get the entries through `PUT /api/dns` (GET, append
  the entries to both groups if they are absent, PUT). That hot-reloads
  without a restart.
- Proposed backups for both groups: `tls://1.1.1.1` and `tls://1.0.0.1`,
  with `tls_server_name = "cloudflare-dns.com"` and the public roots.

## Risks

- While a group is down, its answers come from Cloudflare, not zdns:
  whatever zdns does differently (filtering, regional answers, private
  names) is lost for that time. The queries leave through each instance's
  egress IP.
- Hedging at `timeout / 2` (1.25 s) lets a slow but healthy main answer
  lose to the fallback for that one query. A main reply after 1.25 s is
  already unusually slow.
- A main tier that fails intermittently could flap between up and down;
  the thresholds of 3 down and 2 up, and the 5 s probe interval, bound the
  flapping, and every transition is logged.
- The line status DNS bit probes the primary listener. With a working
  fallback it stays healthy during an upstream outage, so the backend no
  longer sees one. The WARN log is the signal.
- nsp-center pins nsp-core: managed nodes cannot express `fallback` until
  center bumps nsp-core, and they are otherwise unaffected because the
  field defaults to false.

## Scope

- `crates/core/src/config.rs`: the field and its tests.
- `crates/dns-driver/src/forwarder.rs`: the tiers, health, hedging and
  probing, with tests.
- `crates/dns-driver/src/lib.rs`: build both tiers and validate them.
- The DNS config docs and the changelog.
- About 300-400 lines including tests. No DB migration and no new
  dependency.

## Alternatives

- **Put 1.1.1.1 in the existing lists**: no code, but it races on every
  query and bypasses zdns while zdns is healthy. Rejected.
- **Fail over only after the full timeout, without hedging**: simpler, but
  the first queries of an outage take two timeouts (5 s), and clients give
  up first. Rejected.
- **Separate `*_fallback_upstreams` lists**: clearer in TOML, but they need
  new DB columns, API fields and center contract fields. The per-entry flag
  rides the existing JSON. Rejected.
- **Serve stale answers and a separate DoT handshake timeout**: both would
  have softened this incident, and they are worth doing separately (follow-up
  task); they do not provide a working resolver during an outage.

## Annotations

- 2026-10-24: approved (proceed); backups on both groups: tls://1.1.1.1 and tls://1.0.0.1.
- 2026-10-24: completed. Tests `backups_get_no_queries_while_the_main_upstreams_answer`, `backups_answer_while_the_main_upstreams_are_silent`, `the_group_returns_to_main_upstreams_that_answer_again`, `a_failing_backup_leaves_servfail_within_the_timeout` (forwarder), `validate_wants_a_main_upstream_beside_fallback_ones`, `build_set_splits_main_and_fallback_upstreams` (lib) and the config round trip; the forwarder tests fail with the group never marked down or never probed (checked). Rollout in the deploy repo follows.
- 2026-10-24 16:40: revised after the canary on 43.239.85.79 port 19390. Counting a main SERVFAIL as a failure and hedging at half the timeout sent part of the healthy traffic to Cloudflare (about 27 connections in 40 s) and tripped `down_after` under concurrency; replies to queries sent before the group went down then brought it back within milliseconds, so it flapped. Now a query fails the main tier only when no main upstream replies at all; a main reply of any RCODE is the answer; there is no hedging (backups get what is left of the timeout after the main tier went silent); and while down only probes count. The fallback was taken off 19390 until the fix shipped.
- 2026-10-24 16:50: second canary on 19390 still went down every 15-30 s on the secondary group: three silent queries in a row are common on a busy node (one name that never resolves, retried). The rule is now time-based: down only once the main upstreams have replied to nothing for `dead_after` (10 s) over at least three queries; any reply resets it. Fresh DoT connections to all four zdns were healthy (40/40 each, p95 about 60 ms) at the time.
