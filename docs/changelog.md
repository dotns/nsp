# Changelog

## 2026-11-24 15:40 [completed]

newv pushes are answered without reading every peer. On nodes with
thousands of users each push took about a second; newv sends a hundred at
once and gave up on most of them after 5-10 s, so those users got no peer.
A push now reads only the user's peers and the address's holder. See [20261124-1520-newv-push-latency](task/20261124-1520-newv-push-latency.md).

## 2026-11-24 15:30 [completed]

A request cancelled while it starts a database transaction (newv closing a
slow push) no longer leaves its connection inside the transaction. That
connection held the write lock and failed every later transaction for
minutes with "non-zero transaction depth": on hk-4 newv `add_peer` failed,
the WireGuard reconcile failed and traffic samples were lost. sqlx is now
0.9, which starts transactions atomically. See [20261124-1500-sqlx-cancelled-begin](task/20261124-1500-sqlx-cancelled-begin.md).

## 2026-11-24 14:20 [completed]

A newv renewal pushed while the expired user is being swept keeps its user
and peer. Before, the module's sweep could delete the user between the
push's read and write, failing the push with `peer not found: newv-<id>`,
or delete a user that had just been renewed; newv does not retry, so these
users lost their peer (13 on hk-4 in four days). See [20261124-1400-newv-renewal-expiry-race](task/20261124-1400-newv-renewal-expiry-race.md).

## 2026-11-21 09:10 [completed]

A Shadowsocks TCP connection now stays active while it carries data, not
only at its handshake. With `shadowsocks.tc_active_only` a connection that
downloaded for over two minutes without a new handshake lost its tc class
and ran unshaped (83 Mbit/s on a 2 Mbit/s OL key), and such clients were
missing from the OL online count. See [20261121-0900-ss-tc-activity-on-traffic](task/20261121-0900-ss-tc-activity-on-traffic.md).

## 2026-11-21 07:40 [completed]

The Shadowsocks UDP relay lets the kernel fragment a datagram larger than
the egress path instead of dropping it with `Message too large`. On the OL
nodes 1402-byte QUIC initial packets did not fit btun0 (MTU 1420), so QUIC
to foreign sites failed and clients fell back to TCP. See [20261121-0730-ss-udp-relay-fragmentation](task/20261121-0730-ss-udp-relay-fragmentation.md).

## 2026-11-21 07:10 [completed]

The Shadowsocks TCP relay ends a connection whose remaining direction stays
silent for 60 s after the other side closed. Before, a target that never
closed after the client left kept the relay and both sockets for good: an
OL node held 12k sockets after three weeks. Relays with both halves open are
not timed out. See [20261121-0700-ss-relay-half-close-timeout](task/20261121-0700-ss-relay-half-close-timeout.md).

## 2026-11-21 05:40 [completed]

The outline-compatible traffic counter is now
`shadowsocks_data_bytes{access_key, dir, status="OK"}`, as the old outline
containers export it. The newv line system's active-key and online-ratio
queries select `status="OK"`, so users of nsp OL nodes did not count there.
See [20261121-0530-outline-metric-status-label](task/20261121-0530-outline-metric-status-label.md).

## 2026-11-11 04:30 [completed]

A WireGuard user peer added on a requested address no longer fails with
`address ... is already leased to a peer` when the address was freed by the
expiry and the reconcile has not run yet: the driver converges with the
database and asks again. On the newv fleet renewals pushed right after the
expiry were refused this way and not retried, leaving the user without a peer
on that node. See [20261111-0420-newv-renewal-address-leased](task/20261111-0420-newv-renewal-address-leased.md).

## 2026-11-10 03:20 [completed]

The newv push and metrics listeners and the Outline metrics listener close
a connection that has not sent a complete request head within 30 s, before
its first request or between keep-alive requests. They ran on
`axum::serve`, which never times a connection out: on the newv fleet the
published push port collected about 10k silent connections a day, one
process held 288k sockets, and 43.239.85.4 ran out of system file
descriptors. See [20261110-0255-http-idle-connection-timeout](task/20261110-0255-http-idle-connection-timeout.md).

## 2026-10-30 10:19 [BUG-P1]

Outline VIP rate selection now ignores ASCII case in the backend line type.
Uppercase `CN2XX-VIP` and mixed-case variants receive the configured VIP
rate instead of the ordinary tier; expired and limited groups retain
priority. Regression coverage exercises node-info parsing and credential
preservation alongside the rate selection. Workspace Rust verification
passed (1038 tests, 15 ignored).
See [20261030-1014-ol-vip-case](task/20261030-1014-ol-vip-case.md).

## 2026-10-26 13:23 [completed]

`wg.backend = "gotatun"` is no longer accepted: the userspace backend runs
nsplane, so the old name is rejected like any unknown backend (use
`userspace`). The phase 26 e2e comment now gives the real reason it skips
under the userspace backend: peers are installed lazily, on the client's
handshake. See [20261026-1321-drop-gotatun-remnants](task/20261026-1321-drop-gotatun-remnants.md).

## 2026-10-26 07:10 [completed]

Release 0.2.0. The userspace WireGuard backend and the upstream client's
userspace path run on nsplane 0.19.2 instead of gotatun: TUN and UDP
segmentation offloads, lazy peers as before, read-only UAPI for `wg show`.
On hk-79 (3.5 Gbit/s) host CPU per 100 Mbit/s fell from 1.60-1.75% to
1.28-1.32%. Also in this release: baseline iptables rules replaced rather
than added at start. The rollout to the remaining hosts is tracked in
[20261026-0226-userspace-wg-nsplane](task/20261026-0226-userspace-wg-nsplane.md).

## 2026-10-26 02:40 [completed]

The WireGuard driver now replaces its baseline iptables rules at start
instead of adding another copy. `install_baseline_rules` removes the
`wg-driver` rows before registering, so rows left by a run that exited without
`stop` (SIGKILL, crash, host reboot), which startup's reconcile reinstalls, no
longer accumulate; the subnet reload goes through the same path. On hk-79 an
instance carried eight copies of each FORWARD/TCPMSS rule, matched by
interface name on every forwarded packet. Existing duplicates go away when an
instance restarts on the new build. See
[20261026-0220-wg-baseline-rule-dedupe](task/20261026-0220-wg-baseline-rule-dedupe.md).

## 2026-10-25 17:30 [completed]

The split driver's own CN-set download now follows split routing: its socket
carries the split mark for the destination (APNIC is non-CN, so it leaves
through `interface_default`, e.g. the upstream tunnel). On a Guangzhou node
the file took 38 s direct and 5 s through the tunnel. The fetch uses a direct
hyper HTTP/1.1 client over a marked socket because reqwest exposes no socket
hook. The last good CN set is cached at `<work_dir>/split/cn-ipv4.cidr`; a
start with a valid cache applies it immediately and refreshes in the
background, and a failed refresh keeps the applied set and retries every
5 minutes. A file source holding the raw APNIC delegated file is detected
again. See
[20261025-1700-split-cn-set-cache](task/20261025-1700-split-cn-set-cache.md).

## 2026-10-25 14:30 [completed]

Two follow-ups from the outline migration. (1) Shadowsocks tc shaping can run
lazily: `shadowsocks.tc_active_only` (with `tc_active_window_secs`, 1..=300)
installs kernel tc classes only for ports active within the window and a 15 s
refresh adds/removes them, so a node with far more rated keys than the 4096
tc-port cap still starts as long as active ports stay under it; the in-process
limiter is unchanged. (2) An outline-compatible metrics endpoint exports
`shadowsocks_data_bytes{access_key,dir}` (`c<p`/`c>p`) on an allowlist-gated
listener so the existing central Prometheus keeps scraping unchanged. Both are
off by default. See
[20261025-1343-ss-lazy-tc-shaping](task/20261025-1343-ss-lazy-tc-shaping.md)
and
[20261025-1343-ss-outline-compat-metrics](task/20261025-1343-ss-outline-compat-metrics.md).

## 2026-10-25 07:10 [completed]

The newv module has an outline mode (`newv.mode = "ol"`, `[newv.ol]`): it
pulls users from the line server's `/v3/api/ol/node_info` every 30 s,
derives each key's password, serves the keys as legacy
`chacha20-ietf-poly1305` keys on their dedicated ports with rate and
expiry, and reports `line_info`, `traffic_info` and `online_client_ip` like
the newv outline container. The Shadowsocks driver records client activity,
can leave uploads unshaped (`shadowsocks.limit_upload = false`) and can
resolve through a configured DNS server (`shadowsocks.dns_server`). The
split driver now runs without server-side WireGuard. See
[20261025-0454-newv-outline-mode](task/20261025-0454-newv-outline-mode.md).

## 2026-10-25 06:45 [completed]

Shadowsocks UDP stays on while split-tunnel outbound marking is active. The
UDP relay's sockets carry one fixed mark (`split_tunnel.mark_udp_relay`,
default 0x102, migration 0025) that is routed by destination: a new table
`nsp_cn_dst` holds the CN prefixes via `interface_cn` (filled with
`ip -batch`), and other destinations fall through to `nsp_default`. The
split driver probes SO_MARK once before activating the marker and rejects
the apply when it fails. See
[20261025-0454-ss-udp-split-marking](task/20261025-0454-ss-udp-split-marking.md).

## 2026-10-25 06:30 [completed]

An `[upstream]` section makes nsp create and own a single-peer WireGuard
client interface (kernel or userspace) for `split_tunnel.interface_default`.
It is adopted in place across restarts and on every 30 s reconcile, so the
session survives; only a new link or a changed key/port reconfigures the
interface. Split policy tables now carry `unreachable default metric
4294967295`, so traffic marked for a missing egress interface is dropped
instead of leaving through the main table; this applies to every split node.
Upstream health is exported as `nsp_upstream_*` metrics. See
[20261025-0454-upstream-wg-tunnel](task/20261025-0454-upstream-wg-tunnel.md).

## 2026-10-25 06:30 [completed]

The Shadowsocks driver serves legacy AEAD keys (`chacha20-ietf-poly1305`,
`aes-128-gcm`, `aes-256-gcm`) with imported passwords, each on its own
dedicated port, next to the 2022 keys (migration 0024 adds
`ss_credentials.method`). Imports go through the batch
`apply_legacy_users`/`remove_users` calls; legacy keys get replay
protection, SIP002 links, and are refused in managed mode. See
[20261025-0454-ss-legacy-aead-keys](task/20261025-0454-ss-legacy-aead-keys.md).

## 2026-10-24 16:30 [completed]

A DNS config apply (`PUT /api/dns`) works on kernels that report an existing
address as "Address already assigned": the secondary DNS address is added
with `ip addr replace`, which keeps an address already present. Every apply
on the newv hosts failed and rolled back before. See
[20261024-1630-dns-apply-readd-secondary](task/20261024-1630-dns-apply-readd-secondary.md).

## 2026-10-24 16:21 [completed]

`wg show` works on the userspace WireGuard backend: nsp serves a read-only
UAPI socket at `/var/run/wireguard/<interface>.sock`, answering `get` from the
gotatun device and refusing `set`. It used to print nothing, as newv's
wireguard-go had served the socket and nsp did not. See
[20261024-1604-userspace-wg-uapi](task/20261024-1604-userspace-wg-uapi.md).

## 2026-10-24 16:16 [completed]

A DNS upstream can be marked `fallback = true`: it stays out of its group's
race and is asked only for queries no main upstream replies to (a main
SERVFAIL stays the answer); once the main upstreams have replied to nothing
for 10 s the backups answer alone until the main upstreams reply to two
probes in a row. On 2026-10-24 the DoT
resolvers behind 22.0.0.2 hung in the TLS handshake for about an hour and
every query to them returned SERVFAIL after 2.5 s. See
[20261024-1606-dns-fallback-upstreams](plan/20261024-1606-dns-fallback-upstreams.md).

## 2026-10-24 06:10 [completed]

On shutdown the driver reconciler also stops before the drivers and the
database pool. It was left running, and a sync during a restart logged
"reconcile failed ... attempted to acquire a connection on a closed pool". See
[20261024-0610-stop-reconciler-before-pool](task/20261024-0610-stop-reconciler-before-pool.md).

## 2026-10-24 02:20 [completed]

On shutdown, background tasks that use the database (the newv push and
metrics listeners, backups, the expiry sweeper, the control client) stop
before the drivers and the database pool. They used to run until after the
pool had closed, so a newv push arriving during a restart was answered with
"attempted to acquire a connection on a closed pool". See
[20261024-0215-stop-background-before-pool](task/20261024-0215-stop-background-before-pool.md).

## 2026-10-23 17:00 [completed]

Rate-limit classes are created with an explicit quantum (1514 bytes). HTB
derived it from rate / r2q, which at 30 Mbit exceeds the kernel's limit and
logged "quantum of class ... is big" for every class created, about 230
kernel log lines an hour on a newv host. The classes never borrow, so
shaping is unchanged. See [20261023-1700-tc-class-quantum](task/20261023-1700-tc-class-quantum.md).

## 2026-10-23 13:20 [completed]

The lazy userspace WireGuard backend installs a peer without an endpoint
only through its client's handshake. The reconciler used to install every
offline peer each 30 s and eviction removed them each minute: on a newv
port about 900 peers per tick, with a gotatun "No endpoint" error for each
packet routed to them (about 1700 an hour, now about 100) and the CPU of
the churn. Updating an installed userspace peer without an endpoint keeps
its endpoint, as the kernel does. See
[20261023-1243-wg-lazy-no-eager-install](task/20261023-1243-wg-lazy-no-eager-install.md).

## 2026-10-23 05:50 [completed]

The fq_codel leaf of a rate-limit class is added, and kept when it exists,
instead of replaced. fq_codel rejects a change of its flow count, so
reinstalling a rule whose class already had its leaf failed with EINVAL;
one such rule failed every later tc apply on the instance, which left new
peers unshaped and made newv pushes answer with an error. Seen on one
newv port about 1.5 h after the leaf rollout. See
[20261023-0258-tc-fq-codel-leaf](task/20261023-0258-tc-fq-codel-leaf.md).

## 2026-10-23 03:20 [completed]

Every rate-limit class carries an fq_codel leaf (64 flows) on the device and
on its ifb. The classes had none and fell back to a long FIFO: a peer
filling a 30 Mbit cap saw its ping rise from 0.2 ms to 300-630 ms on the
kernel backend and 480-880 ms on userspace; with the leaf it stays at
1-5 ms at the same throughput. A rule whose class lacks the leaf counts as
missing, so apply and reconcile add it to classes made by older versions.
See [20261023-0258-tc-fq-codel-leaf](task/20261023-0258-tc-fq-codel-leaf.md).

## 2026-10-23 02:45 [completed]

The userspace (gotatun) WireGuard backend adds and removes secondary
interface addresses, so the DNS forwarder binds its second address on it,
and rate caps install on its TUN device as on a kernel device. Both were
refused before. See
[20261023-0211-wg-userspace-parity](task/20261023-0211-wg-userspace-parity.md).

## 2026-10-22 20:00 [completed]

On process exit the kernel WireGuard device is set down and left to the
network namespace instead of being deleted; turning WireGuard off at runtime
still deletes it. Deleting a device frees its peers one RCU grace period at
a time in a call SIGKILL cannot interrupt: a container with about 1200 peers
took 70-90 s to stop (3000 peers: 105 s, against 3 s without the delete),
past Docker's stop timeout. On a host network namespace the down device
stays until the next start removes it. See
[20261022-1946-wg-fast-exit](task/20261022-1946-wg-fast-exit.md).

## 2026-10-22 18:39 [completed]

Every database transaction begins with `BEGIN IMMEDIATE`. Transactions that
read and then wrote began deferred; in WAL mode such a transaction fails at
once with `database is locked` when another connection wrote in between,
without waiting for the lock. Bursts of newv pushes alongside the WireGuard
traffic sampler hit this on 11 of 1800 pushes. See
[20261022-1835-sqlite-immediate-tx](task/20261022-1835-sqlite-immediate-tx.md).

## 2026-10-22 18:40 [completed]

WireGuard rate limits are installed in tc only for active peers, those with
a handshake in the last 180 s; a refresher checks every 10 s and reapplies
when the set changes. Stored rates are unchanged. A newv port holds about
1800 pushed peers with 85-185 online; shaping all of them put 3600 linearly
matched u32 filters in every packet's path and made each peer add handle the
whole set. When the device is not started or its stats cannot be read,
every rated peer is shaped as before. See
[20261022-1819-wg-rate-active-peers](task/20261022-1819-wg-rate-active-peers.md).

## 2026-10-22 17:40 [completed]

The tc manager runs `tc` only for rules that are new, differ from the
persisted rule, or are missing from the kernel; it ran it for every desired
rule on every apply. The WireGuard driver applies its whole rate set on each
peer add, so with rate-limited peers each newv push cost grew with the peer
count (100 pushes in 63 s on a test node, against 300 in 4.8 s without
rates). See [20261022-1725-tc-apply-changed-only](task/20261022-1725-tc-apply-changed-only.md).

## 2026-10-22 17:45 [completed]

The DNS forwarder no longer aborts the upstreams that lose a race: they run
to completion within their timeout, so their DoT connection goes back to
the pool instead of being dropped, which had kept about 10 new connections
per second on 19731. See [20261022-1648-dns-reuse-and-cache](task/20261022-1648-dns-reuse-and-cache.md).

## 2026-10-22 17:20 [completed]

The DNS forwarder reuses DoT connections and caches answers. Each upstream
keeps up to 8 idle connections for 20 s; a query takes one or connects, and
a connection the server closed is replaced. Each upstream group caches
NOERROR and NXDOMAIN answers for their lowest TTL, at most 120 s (served
TTLs capped as well), up to 10000 entries, answering later askers with
their own ID and question. On a node with 34 clients the forwarder had
opened a mutual-TLS connection per query and upstream, about 65 per second.
See [20261022-1648-dns-reuse-and-cache](task/20261022-1648-dns-reuse-and-cache.md).

## 2026-10-22 17:40 [completed]

Peers pushed through the newv module are rate limited to
`newv.peer_rate_kbps`, 30000 kbit/s unless configured (0 leaves them
unlimited). The rate is set when a push changes or creates a peer, and peers
pushed before a change are aligned when the module starts. newv nodes had
rate tiers configured but ran with `ENABLE_TC=False`. See
[20261022-1009-newv-compat-module](task/20261022-1009-newv-compat-module.md).

## 2026-10-22 17:10 [completed]

`wireguard.tcp_mss` (`NSP_WG_TCP_MSS`) clamps the MSS of TCP SYNs entering
and leaving the WireGuard interface (mangle FORWARD), and
`wireguard.dns_redirect` (`NSP_WG_DNS_REDIRECT`) DNATs client UDP 53 that is
not addressed to the node to the given address. Both are off unless set.
The iptables manager now allows `--set-mss` and `--dst-type`. newv nodes did
both (MSS 1300, DNS to their resolver); a newv client on nsp stalled on
downloads. See [20261022-1557-wg-forwarding-parity](task/20261022-1557-wg-forwarding-parity.md).

## 2026-10-22 16:30 [completed]

The DNS forwarder can resolve the way newv nodes did. A `tls://` upstream
takes `tls_ca` (a private CA bundle that replaces the public roots) and
`tls_client_cert` / `tls_client_key` (a client certificate for resolvers
that require one), as PEM paths read per query and checked when the
settings are saved. `dns.hosts` (name -> IPv4) is answered locally by both
listeners: A queries get the address, other types an empty NOERROR. The
settings persist (migration 0023 adds `dns_settings.hosts`), and the admin
UI keeps the new fields when it saves. A newv client on nsp had no DNS:
newv's resolvers refuse a handshake without its client certificate. See
[20261022-1533-dns-newv-parity](task/20261022-1533-dns-newv-parity.md).

## 2026-10-22 15:00 [completed]

`wireguard.private_key` (`NSP_WG_PRIVATE_KEY`, base64 of 32 bytes) sets the
WireGuard server key; it replaces a different stored key at start, and a
later start without it keeps the stored key. Without it nothing changes.
newv nodes all run with one fallback server key that the newv backend's
client configs carry, so an nsp instance with its own key never completed a
handshake with them (seen on port 19731). See
[20261022-1445-wg-configured-server-key](task/20261022-1445-wg-configured-server-key.md).

## 2026-10-22 15:30 [completed]

The optional newv module now also accepts the newv backend's peer pushes
and can serve WireGuard exporter compatible metrics. `POST /api/add_peer`
and `POST /api/del_peer` on `newv.listen` keep newv's request bodies,
plain `Authorization` key and `{"code", "msg", "data"}` answers (`200`,
`1001`, `1003`, `1004`); each pushed key becomes a local user `newv-<hex>`
with one peer at the pushed address, without a pre-shared key, expiring
at the pushed time, and the module deletes those users once expired.
`newv.metrics_listen` serves `wireguard_sent_bytes_total`,
`wireguard_received_bytes_total` and `wireguard_latest_handshake_seconds`
labelled like `prometheus_wireguard_exporter`. The contract was confirmed
by capture and probing on a newv host. See [docs/newv.md](newv.md) and
[20261022-1009-newv-compat-module](task/20261022-1009-newv-compat-module.md).

## 2026-10-22 14:00 [progress]

nsp can send the two reports a newv central backend expects from a
WireGuard node: the online count every 60 s and the line status every
10 s, with newv's bodies, `APIKEY` header and `check_status` bits. The
optional `[newv]` section enables it on standalone nodes with WireGuard;
it is rejected together with managed mode. Accepting the backend's peer
pushes follows once their request format is confirmed. See
[docs/newv.md](newv.md) and
[20261022-1009-newv-compat-module](task/20261022-1009-newv-compat-module.md).

## 2026-10-22 13:00 [completed]

The WireGuard driver can add a user peer at an address chosen by the
caller and without a pre-shared key. The address must be a free host of
the configured subnet other than the server and the DNS secondary; the
allocator then skips it, and a failed add releases it. Peers created
without a pre-shared key keep none across rotation. This is the driver
side of the newv compatibility module; the admin API is unchanged. See
[20261022-1000-wg-peer-explicit-address](task/20261022-1000-wg-peer-explicit-address.md).

## 2026-10-22 04:38 [completed]

Two fixes found while deploying a node with the new deploy playbook. On
a host with the bonding module loaded, tc state was read from every
entry of /sys/class/net including the bonding_masters control file, the
apply failed and no WireGuard user could be enabled; only network
devices are read now. Configured Shadowsocks and WireGuard listen ports
never took effect because startup replaced them with the ports stored
in the settings row; the configuration is now authoritative, the row
records the ports in use, and the admin API and UI no longer change
them. A real WireGuard client passed traffic through the fixed node.
See [20261022-0406-tc-net-devices](task/20261022-0406-tc-net-devices.md) and [20261022-0427-config-listen-ports](task/20261022-0427-config-listen-ports.md).

## 2026-10-08 01:40 [completed]

The userspace WireGuard backend now sets its interface MTU to 1420, the value
the kernel backend uses. Large packets toward a client are fragmented or
refused before encryption instead of leaving the node as fragmented encrypted
packets. End-to-end phases 21 and 27 assert the MTU. See
[Set the userspace WireGuard interface MTU](task/20261008-0100-wg-userspace-mtu.md).

## 2026-10-07 18:50 [completed]

The userspace WireGuard backend now assigns the gateway address to its TUN
interface and raises the link at start, and moves the address on a subnet
change, as the kernel backend does. A userspace-backend node carries traffic
without manual addressing. End-to-end phases 21 and 27 assert on the address
the node set instead of assigning it. See
[Address the userspace WireGuard interface](plan/20261007-1840-wg-userspace-addressing.md).

## 2026-10-07 18:30 [completed]

A managed node now accepts a no-op response that carries the center's current
cursor: it records the cursor as processed without applying anything and
reports its status at once. A center write that changes no content no longer
leaves the node failing every pull and shown as out of sync. The specification
states the rule. See
[Accept the current cursor on a managed no-op response](plan/20261007-0900-managed-noop-cursor.md).

## 2026-10-03 04:58 [completed]

A WireGuard subnet change now moves the kernel interface gateway address to
the new subnet instead of leaving the start-up address until a restart. A
freshly enrolled managed node carries WireGuard traffic as soon as the center
allocates its slice. A failed address change fails the settings change and
keeps the previous subnet. The userspace backend still leaves interface
addressing to the operator. See
[Re-address the WireGuard interface on a subnet change](plan/20261003-0410-wg-subnet-interface-address.md).

## 2026-10-03 02:55 [completed]

The QUIC tunnel companion now prints its client warnings to stderr, with a
`warn` default and a `RUST_LOG` override, and keeps running when stderr is
closed. A client whose forced mode differs from the mode the server selects
stops after one retry with an error naming both modes instead of reconnecting
silently forever. See
[QUIC tunnel client diagnostics](task/20261003-0248-quic-tun-client-diagnostics.md).

## 2026-10-02 12:30 [completed]

Managed node mode is complete across the node and the center. An enrolled node
is center-managed for users, credentials and settings and rejects local business
writes; a standalone node behaves as before. All ten scope items are delivered,
including the real-node interoperability and partition journeys in the center
repository. See
[Managed node mode](plan/20260928-1331-managed-node-mode.md).

## 2026-10-01 23:38 [completed]

The end-to-end runner removes its four exact image tags after container cleanup
on completion, exceptions and signals, and sweeps stale tags before building.
Intermediate mode cleanup retains images for subsequent modes. Removal uses no
force flag; images still in use are retained and reported. `NO_BUILD=1` retains
all image tags, and BuildKit caches and other scopes remain untouched. Ownership
tests and the complete Rust and UI checks passed. See
[Remove run-owned end-to-end image tags](task/20261001-2317-e2e-image-cleanup.md).

## 2026-10-01 22:56 [completed]

Dedicated Shadowsocks shaping uses complete observed kernel selector handles
when settings are reapplied, preserving rates, accounting and shared classes.
Failed inspection or teardown retains persisted recovery intent. DNS listeners
publish their independently bound UDP and TCP addresses for real forwarding
checks. WireGuard peers receive the full installation idle interval; lazy
validation failures remain eligible for lookup, and rejected replacement peers
are removed from the live backend. Native checks and two complete managed
traffic suites passed with the original failure controls preserved. See
[Idempotent SS shaping](task/20261001-1813-idempotent-ss-shaping.md).

## 2026-10-01 10:45 [completed]

Published QUIC listener addresses clear when the gateway future returns, unwinds
or is aborted. A lifetime guard preserves existing binding, readiness and policy
publication behavior. Real cancellation, abort, address reclamation and unwind
checks passed, alongside repeated listener and reconnect tests. See
[QUIC listener publication lifetime](task/20261001-1009-quic-listener-publication-lifetime.md).

## 2026-10-01 10:02 [completed]

Authenticated bounded event notifications prompt managed configuration pulls
through the serialized periodic processing loop. Distinct pending announcements
survive duplicate cursors and in-flight responses. Fetch spacing, reconnect
convergence, periodic outage recovery and enrolled write ownership are preserved.
Stream redirects refuse credential forwarding, and delivery and recovery tests
retain independent controls. See
[Managed event delivery](task/20261001-0131-managed-event-delivery.md).

## 2026-10-01 09:17 [completed]

QUIC fixtures use live bound addresses and retain socket ownership across server
restarts. Policy re-enablement binds the configured address while ownership
controls retain the original socket. Policy and ipset command spawning share
five retries spaced ten milliseconds for transient executable-writer exclusion,
preserving started-command handling and fixed-address startup errors. Real
ownership, protocol traffic and executable-writer regression checks passed. See
[Test fixture ownership](task/20261001-0455-test-fixture-ownership.md).

## 2026-10-01 00:36 [completed]

Managed control stores envelopes before runtime projection, resumes incomplete
work, queues correlated outcomes and reports, and advances cursors after
processing. User removals precede policy changes and user upserts. Policy
snapshots validate complete JSON documents and consumed field domains while
preserving live rule masks and next-hop families for reconciliation. Isolated
managed traffic and standalone inventories passed within their recorded coverage;
skipped behavior remains outside accepted coverage. See
[20260930-0943-managed-control-processing](task/20260930-0943-managed-control-processing.md).

The installation guard still rejects an unspecified default destination with an
IPv6 gateway. Current default producers and split/WireGuard data paths use IPv4;
gateway-based family inference remains follow-up work.

## 2026-09-30 16:13 [completed]

The runtime image now includes ipset for enabled split tunnels. The bootstrap
suite checks the executable in the running node image; the rebuilt image passed
the check without changing the default-mode skip count. See
[20260930-1613-runtime-ipset](task/20260930-1613-runtime-ipset.md).

## 2026-09-30 07:23 [completed]

Shadowsocks listeners require an authenticated user key even when no users
remain. Managed credentials must be unique across the node and cannot equal
the server identity key. Revocation closes the removed user's TCP sessions
while preserving other users' established TCP streams. Shared UDP associations
reset and retained users resume with their existing credentials. Stopping the
data plane now waits for current and retired relay tasks to close. See
[20260930-0723-shadowsocks-access-isolation](task/20260930-0723-shadowsocks-access-isolation.md).

## 2026-09-30 04:24 [completed]

The managed policy projector applies settings to running DNS, split tunnel,
WireGuard and QUIC drivers and persists one effective policy for restart.
Invalid addresses and host-owned fields are rejected before runtime changes.
Firewall rules reconcile by stable identity and priority while preserving unchanged rules
and driver-owned baselines. Failed persistence restores prior runtime state,
including WireGuard secondary address ownership. See
[20260930-0424-managed-policy-projection](task/20260930-0424-managed-policy-projection.md).

## 2026-09-30 04:23 [completed]

Managed Shadowsocks revocation tracks authenticated TCP sessions per user,
including sessions on retired listeners, and rejects late handshakes after
key removal. Listener metadata keeps stable user identities while refreshing
display names. See
[20260930-0423-shadowsocks-user-session-cancellation](task/20260930-0423-shadowsocks-user-session-cancellation.md).

## 2026-09-30 02:23 [completed]

Docker end-to-end runs now use distinct Compose projects, containers, images,
volumes, bridges, addresses, and cleanup labels derived from their checkout.
Two default suites ran concurrently from separate checkouts without resource
collisions. See
[20260930-0223-isolate-docker-e2e-resources](task/20260930-0223-isolate-docker-e2e-resources.md).

## 2026-09-30 00:32 [completed]

Managed users now apply supplied credentials, peers, addresses, and rates in
one guarded transaction and confirm live removal through the protocol drivers.
Expired grants remain unusable across replay and restart; pending removals are
retried without reprocessing unchanged failures. Enrolled startup registers
the runtime and preserves standalone behavior on unenrolled nodes. See
[20260930-0032-managed-user-projection](task/20260930-0032-managed-user-projection.md).

## 2026-09-30 00:03 [completed]

The enrollment control-path and DNS reservation regression tests now live in
their respective test modules. Their names and assertions are unchanged, and
the separate included source files have been removed. See
[20260930-0003-inline-enrollment-tests](task/20260930-0003-inline-enrollment-tests.md).

## 2026-09-29 21:51 [completed]

Center-assigned node identifiers now use a path-safe ASCII grammar in the
managed contract. Registration responses reject dot segments, path separators,
spaces, empty identifiers, and values over 64 characters. Other managed
identifiers retain their existing rules. See
[20260929-2151-path-safe-node-identifiers](task/20260929-2151-path-safe-node-identifiers.md).

## 2026-09-29 20:34 [completed]

Managed status and report machine codes now use a checked first-byte read.
Empty, malformed, and non-string values receive a consistent path-bearing
validation error. Short-string tests cover all three code fields while valid
unknown identifiers remain accepted. See
[20260929-2034-reject-empty-machine-codes](task/20260929-2034-reject-empty-machine-codes.md).

## 2026-09-29 20:00 [completed]

API, database, network control, proxy, Shadowsocks, and managed control tests
now retain temporary directory owners until their files are no longer needed.
The affected test directories are removed at test completion, including on
panic. Existing test behavior and production code remain unchanged. See
[20260929-2000-clean-test-temporary-directories](task/20260929-2000-clean-test-temporary-directories.md).

## 2026-09-29 16:50 [completed]

The remaining DNS driver and node server test databases now receive distinct
paths for each call. A process-wide sequence isolates DNS driver tests, and
fresh UUIDs isolate the node server tests. Production behavior is unchanged.
See [20260929-1650-unique-test-database-paths](task/20260929-1650-unique-test-database-paths.md).

## 2026-09-29 16:28 [completed]

Managed control work, desired state, outcomes, and report retries now have
durable storage. Cursor advancement waits for a contiguous sequence of
completed work and preserves the reset boundary; report claims use a durable
generation to prevent stale delivery or rescheduling. Secret content is sealed
before storage. See
[20260929-1628-managed-control-state](task/20260929-1628-managed-control-state.md).

## 2026-09-29 16:28 [completed]

Managed Shadowsocks user and service identity keys now use canonical base64 of
16 bytes, matching the node cipher. WireGuard and tunnel keys remain 32 bytes.
Contract vectors and the desired-user storage test cover the revised key size.
See [20260929-1628-shadowsocks-managed-keys](task/20260929-1628-shadowsocks-managed-keys.md).

## 2026-09-29 16:21 [completed]

The node UI now shows managed ownership and disables business editing across
users, services, firewall, DNS, split tunnel, and product settings. Read access,
logout, and password maintenance remain available. A stale write rejected by
the server displays the ownership message and refreshes deployment mode.
See [20260929-1621-managed-node-ui](task/20260929-1621-managed-node-ui.md).

## 2026-09-29 16:09 [completed]

Empty nodes can enroll with a per-node bootstrap token and retain a sealed
identity and bearer across restarts. Enrollment rejects local business state,
keeps failed registration attempts pending, and requires an active master key.
The node sends its current service descriptor and uses the assigned identity
for authenticated control requests. See
[20260929-1609-managed-node-enrollment](task/20260929-1609-managed-node-enrollment.md).

## 2026-09-29 13:23 [completed]

The end-to-end image build now caches Cargo downloads and dependency output
across source changes while rebuilding the workspace binary for each image.
Three image builds verified a temporary source marker appeared only in the
changed binary and that subsequent release compiles reused cached dependencies.
See [20260929-1323-cache-e2e-cargo-build](task/20260929-1323-cache-e2e-cargo-build.md).

## 2026-09-29 13:01 [completed]

Core managed-control types now validate message shapes and content during
deserialization. Canonical hashes match the golden fixtures, secret values
are redacted in debug output, and event data is bounded by the serialized
frame size. Wire address parsing accepts valid IPv4 and IPv6 syntax; runtime
address policy is applied when users and settings are processed. See
[20260929-1301-managed-contract-core](task/20260929-1301-managed-contract-core.md).

## 2026-09-29 11:45 [completed]

DNS API tests now serialize real listener setup, check candidate ports for
both UDP and TCP availability, and retry reported bind conflicts during
successful startup. A TCP-only occupancy test and 50 consecutive DNS test
runs verify the change. See
[20260929-1145-stabilize-dns-listener-tests](task/20260929-1145-stabilize-dns-listener-tests.md).

## 2026-09-29 11:14 [completed]

Status now carries the current unresolved managed failure set with outcome
identities, safe codes, and the cursor of each failure. Node-sent machine codes
share a bounded grammar, while producers select fixed identifiers that cannot
contain credentials or diagnostic text. Contract fixtures cover failure
identities and code boundaries. See
[20260929-1114-managed-status-failures](task/20260929-1114-managed-status-failures.md).

## 2026-09-29 10:31 [completed]

The local API now uses durable enrollment state to reject business writes
while enrollment is pending or complete. An ownership lock serializes writes
with enrollment; host settings and password maintenance remain available.
The route matrix covers mounted API methods and standalone settings behavior.
See [20260929-1031-managed-local-api-ownership](task/20260929-1031-managed-local-api-ownership.md).

## 2026-09-29 09:09 [completed]

The backup end-to-end test now selects the newest hourly snapshot when it
waits for a rewrite and restores the selected file. Focused tests cover a
UTC hour change and the older retention fixture. See
[20260929-0909-select-newest-backup-snapshot](task/20260929-0909-select-newest-backup-snapshot.md).

## 2026-09-29 08:30 [completed]

Database unit tests now create separate directories with a process ID and
version 7 UUID. The shared helper no longer removes a directory that another
test may use. A concurrent regression test checks that each database has its
own path and applied migrations. See
[20260929-0830-unique-test-database-directories](task/20260929-0830-unique-test-database-directories.md).

## 2026-09-29 08:01 [completed]

The managed control contract now represents DNS and split tunnel policy,
service-specific descriptors, report identities, and registration behavior.
Golden vectors check nullable values, numeric limits, duplicate identities,
and semantic digests. See
[20260929-0801-managed-contract-policy-shapes](task/20260929-0801-managed-contract-policy-shapes.md).

## 2026-09-29 06:48 [completed]

The QUIC gateway now applies validated policy changes while running. Updates
change new connection limits, Hello accounting, and the listener state while
preserving active tunnels for limits-only changes. The API reads the effective
policy, and startup publishes the QUIC certificate pin for later enablement.
See [20260929-0648-runtime-quic-policy](task/20260929-0648-runtime-quic-policy.md).

## 2026-09-29 06:45 [completed]

The managed control protocol now defines enrollment, node authentication,
configuration messages, semantic hashes, outcome reports, event delivery,
and local API mutation classes. Golden fixtures and an independent validator
check signed hash encoding, all mounted routes, duplicate identities, invalid
payloads, and the documented field tables. See
[20260929-0645-managed-control-contract](task/20260929-0645-managed-control-contract.md).

## 2026-09-29 05:14 [completed]

The docker end-to-end suite no longer installs packages at test time. The
SQL helper used by the audit and backup phases and the certificate step
of the static TLS mode ran `apk add` in a throwaway Alpine container on
every run, so a package mirror hiccup failed a whole check. Both now run
the tester image, which carries sqlite and openssl from its cached build.
See [20260929-0509-e2e-offline-tools](task/20260929-0509-e2e-offline-tools.md).

## 2026-09-29 04:32 [completed]

The docker end-to-end suite passes again under the login throttle. Every
phase file used to log in on its own, about thirty logins from one
tester address against a limit of ten per minute, so the four full-suite
modes failed with HTTP 429. Phase files now share one admin session and
log in again only when nsp stops accepting it, for example after the
password rotation phase. The throttle is unchanged. See [20260929-0414-e2e-login-throttle](task/20260929-0414-e2e-login-throttle.md).

## 2026-09-29 02:58 [decision]

Approved plan 20260928-1331-managed-node-mode: a node enrolled with
nsp-center becomes center-managed for all business state (users,
protocol grants and credentials, rates, expiry, WireGuard peers and
IPAM, iptables and product settings), its local API rejects business
writes, and a standalone node is unchanged. The owner's decisions
O1-O10 are recorded in the plan: seconds-level delivery through an SSE
doorbell, strict managed mode, enrollment of empty nodes only, QUIC
obfuscation policy and a shared SS port by default under the center,
the protocol rewritten in place without versioning, single-use
per-node bootstrap tokens, a cursor that advances past per-user
failures, WireGuard client private keys that never leave the browser,
and node-local listen ports. It supersedes plan
20260522-0000-registry-center, now rejected, and closes task
20260522-0000-registry-center-node-integration. Work items are
implemented as separate tasks in nsp and nsp-center.

## 2026-09-28 12:35 [decision]

Renamed plan and task records from `PREFIX-NNN` sequence IDs to the
`<timestamp>-<feature-slug>` format (UTC minute precision). Timestamps
come from each record's `createdAt`; records that carried only a date
use `0000`. Links in `docs/` and `README.md` now use the new IDs; code,
test and migration comments keep the old IDs, so use this table to
resolve them. IDs not listed here (for example `PLAN-005`, `PLAN-006`)
belong to records that were not carried over from the former monorepo.

| Old ID | New ID |
|---|---|
| `PLAN-017` | `20260522-0000-registry-center` |
| `REG-001` | `20260522-0000-registry-center-node-integration` |
| `SEC-001` | `20260610-0000-canonicalize-ipv4-mapped-proxy-filter` |
| `SEC-002` | `20260610-0000-per-process-dev-jwt-key` |
| `SEC-003` | `20260610-0000-rate-limit-admin-login` |
| `SEC-004` | `20260610-0000-allowlist-iptables-rules` |
