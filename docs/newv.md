# newv node contract

An nsp instance can stand in for a newv WireGuard container that a newv
central backend drives. The backend keeps owning users, client addresses and
expiry; nsp runs standalone with the `[newv]` section enabled. The section is
off by default and cannot be combined with managed mode (`control.enabled`).

The module accepts the backend's peer pushes, sends the two reports the
backend expects, can serve WireGuard exporter compatible metrics, and
deletes the users it created once they expire.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `newv.enabled` (`NSP_NEWV`) | `false` | Turn the module on. Needs `wireguard.enabled`. |
| `newv.listen` | `0.0.0.0:45996` | Listener for the peer pushes. |
| `newv.verify_key` (`NSP_NEWV_VERIFY_KEY`) | unset | Shared key the backend sends in `Authorization`; required and non-empty. |
| `newv.allow_from` | `[]` | Networks allowed to push; empty allows any. |
| `newv.metrics_listen` | unset | Listener for the exporter compatible metrics; unset disables it. |
| `newv.metrics_allow_from` | `[]` | Networks allowed to scrape; empty allows any. |
| `newv.peer_rate_kbps` | `30000` | Rate limit of every pushed peer in kbit/s (30 Mbit/s); `0` leaves them unlimited. Stored on push and, for peers pushed before a change, at start; tc shapes a peer only while it is active (handshake in the last 180 s), as newv did for online users. |
| `newv.route_id` | `<http.domain>:<wireguard.port>` | Line id in both reports. |
| `newv.report_url` | unset | Online-count URL; unset disables that report. |
| `newv.line_api_url` | unset | Line-status URL; unset disables that report. |
| `newv.line_api_key` (`NSP_NEWV_LINE_API_KEY`) | unset | `APIKEY` header; required with `line_api_url`. |
| `newv.dns_probe_name` | `google.com` | Name resolved through the local DNS forwarder for the DNS bit. |
| `newv.net_probes` | `[]` | URLs probed for the network bit; a URL without a scheme uses `http://`. |

Set `wireguard.subnet` to the range the backend assigns from
(`22.0.0.0/8`): nsp puts the server at its first host, `22.0.0.1`, as newv
did. Set `wireguard.private_key` (`NSP_WG_PRIVATE_KEY`) to the newv server
key: the backend's client configs carry its public key, and newv nodes run
with the fallback key of their start script. With a key of its own, nsp
never completes a handshake with those clients.

## DNS

newv clients resolve through the node: they send DNS to 22.0.0.1 and
22.0.0.2. newv's coredns forwarded 22.0.0.1 to one pair of DoT resolvers
and 22.0.0.2 to another, presenting a client certificate (the resolvers
refuse a handshake without one), verifying them with a private CA under the
name `www.example.net`, and answered `k.cloud.com` with 22.0.0.1. The same
in nsp:

```toml
[dns]
enabled = true
primary_bind = "22.0.0.1"
secondary_bind = "22.0.0.2"

[[dns.primary_upstreams]]
url = "tls://<DNS_SERVER1>"
tls_server_name = "www.example.net"
tls_ca = "/etc/nsp/dns/ca.pem"
tls_client_cert = "/etc/nsp/dns/client.pem"
tls_client_key = "/etc/nsp/dns/client-key.pem"
# ... DNS_SERVER2 alike; secondary_upstreams with DNS_SERVER3 and 4

[dns.hosts]
"k.cloud.com" = "22.0.0.1"
```

newv also sent client DNS addressed elsewhere (UDP 53 to anything outside
22.0.0.0/30) to its resolver, and clamped the MSS of every tunnelled TCP
SYN to 1300; without the clamp, clients on smaller-MTU links stall on large
transfers. In nsp:

```toml
[wireguard]
tcp_mss = 1300
dns_redirect = "22.0.0.1"
```

Like newv's coredns, the forwarder keeps DoT connections open for later
queries and caches answers per upstream group for up to 120 s.

A group's upstreams are raced, so each answers part of the traffic. An
upstream marked `fallback = true` stays out of the race while the others
answer:

```toml
[[dns.secondary_upstreams]]
url = "tls://1.1.1.1"
tls_server_name = "cloudflare-dns.com"
fallback = true
```

Backups are asked only while no main upstream replies: a main reply of any
RCODE, SERVFAIL included, is the answer. A query that gets no main reply
goes to the backups in what is left of `query_timeout_ms`. Once the main
upstreams have replied to nothing for 10 s (and at least three queries) the
group answers from its backups alone and, every 5 s, also probes the main
upstreams with one query; replies to two probes in a row bring it back. A
name that never resolves does not trip it while other queries get replies. Both switches are logged (`main upstreams not replying`,
`main upstreams reply again`). A group needs at least one upstream that is
not a backup.

The certificate files come from the newv image (`/etc/coredns/client/`,
`/etc/coredns/ca/`). DNS settings live in the database: `[dns]` in
`nsp.toml` seeds them on a node whose settings were never set; change them
later through `PUT /api/dns`.

## Peer pushes

Plain HTTP/1.1 on `newv.listen`. A source outside `allow_from` gets HTTP
403; everything else gets HTTP 200 with `{"code", "msg", "data": {}}`. A
connection that sends no complete request head for 30 s is closed, as on
the metrics listener.

| Request | Effect |
|---|---|
| `POST /api/add_peer` `{"public_key", "allow_ip": "a.b.c.d/32", "expire_time"}` | Ensure user `newv-<hex key>` with `expires_at = expire_time` and one peer with that key at that address, without a pre-shared key. A repeat renews the expiry; a new address moves the peer. An address held by another pushed key moves to the new key. |
| `POST /api/del_peer` `{"public_key"}` | Delete that user and its peer; an unknown key also succeeds. |

| `code` | Meaning |
|---|---|
| `200` | Done |
| `1001` | Malformed JSON, `allow_ip` not a `/32`, bad public key, or the address cannot be used (outside the subnet, held by a user the module does not own); `msg` says which |
| `1003` | Missing or wrong `Authorization` (`msg` "字段无效") |
| `1004` | `expire_time` is not in the future (`msg` "时间已失效") |

The key travels in clear, as in newv: restrict `allow_from` to the backend's
addresses. Every 10 minutes the module deletes its users whose expiry has
passed; the expiry sweep has already removed their peers. A renewal pushed
while either runs keeps or recreates the user and its peer: `add_peer`
writes the new expiry first, and the module deletes a user only if it is
still expired.

## Exporter compatible metrics

With `metrics_listen` set, `GET /metrics` there serves, without
authentication, the families `prometheus_wireguard_exporter` 3.2.2 exposed on
newv nodes, read from the driver at scrape time:

| Family | Type | Value |
|---|---|---|
| `wireguard_sent_bytes_total` | counter | Bytes sent to the peer |
| `wireguard_received_bytes_total` | counter | Bytes received from the peer |
| `wireguard_latest_handshake_seconds` | gauge | UNIX time of the last handshake, `0` if none |

Each series carries `interface`, `public_key` (base64) and `allowed_ips`.
Only peers with a handshake in the last 600 s are listed: newv removed idle
peers from its interface after 600 s, so this keeps the series count at the
newv level rather than one series per pushed, unexpired peer. A peer's
series stops while it is idle and resumes under the same labels; its
counters keep counting instead of restarting at 0, which `rate()` and
`increase()` treat the same. The nsp `/metrics` endpoint on the admin
listener is unchanged.

## Reports

Online count, every 60 s:

```http
POST <report_url>
{"online": 12, "route_id": "203.0.113.10:19724"}
```

Line status, every 10 s:

```http
PUT <line_api_url>
APIKEY: <line_api_key>
{"endpoint": "203.0.113.10:19724", "check_status": 0, "now_num": 12, "bandwidth": 3.25, "load": 0.4}
```

- `online` and `now_num` count WireGuard peers with a handshake in the last
  120 s.
- `bandwidth` is the WireGuard interface's transmit rate in Mbit/s since the
  previous report.
- `load` is the 15-minute load average.
- `check_status` is a bitmask:

| Bit | Set when |
|---|---|
| 1 | WireGuard is not running |
| 2 | The local DNS forwarder does not answer `dns_probe_name` with an A record within 2 s; never set without a forwarder |
| 4 | Never: it marks a relay line, and nsp serves direct lines only |
| 8 | None of `net_probes` answers within 1.5 s; never set when the list is empty |

A failed report is logged and retried on the next tick.

## OL mode

Set `newv.mode = "ol"` to replace the Outline management container.
OL requires Shadowsocks, `newv.route_id` (host:port), `newv.line_api_key`
and the OL API URL and management secret. WireGuard and `verify_key` are
not required. The default mode remains `"wg"`; managed control is
incompatible with either mode.

```toml
[shadowsocks]
enabled = true
bind = "0.0.0.0"
port = 11000
port_range = "11000-19999"
limit_upload = false
dns_server = "127.0.0.1:5353"

[newv]
enabled = true
mode = "ol"
route_id = "203.0.113.10:10001"
# Set NSP_NEWV_LINE_API_KEY.

[newv.ol]
api_url = "https://line.example"
# Set NSP_NEWV_OL_MGMT_SECRET.
rate_mbps = 2
vip_rate_mbps = 8
limited_rate_mbps = 1
bandwidth_interface = "" # Default-route interface.
sync_interval_secs = 30
```

Every 30 s, `GET /v3/api/ol/node_info?host=<host>` with the `APIKEY`
header imports list or group-dictionary users as `newvol-<id>`.
Each dedicated port serves `chacha20-ietf-poly1305` with password
`md5_hex(MGMT_SECRET + id + group + port)`. The group is the node group
for a list, or the dictionary key for grouped users. VIP lines use 8
Mbit/s; EXPIRE_OLT/LIMIT_OLT groups use 1 Mbit/s, overriding VIP.
Missing users remain until expiry; a 60 s sweep deletes expired OL users
and frees their ports. A port owned by another OL user moves to the new
holder; non-OL and out-of-range ports are skipped. The default shared
listener port cannot host an imported key. A password change rebuilds
that slot and closes its connections.

OL sends `PUT /v3/api/ol/line_info` every 10 s and posts
`traffic_info` and `online_client_ip` under the same prefix every 120 s.
All requests carry `APIKEY`. Line status uses SS health (bit 1), DNS
(bit 2), configured upstream tunnel state (bit 4), and network probes
(bit 8). Load is the 15-minute average divided by CPU count; bandwidth
is the selected public interface's transmit rate. Online count is distinct
(user, client IP) activity within 120 s. TCP activity records the
authenticated handshake and then, every 15 s, data relayed in either
direction; UDP arrivals are recorded before authentication. Activity is
retained for at most 300 s. The same activity selects the ports that
`shadowsocks.tc_active_only` shapes.

With `shadowsocks.outline_compat`, `shadowsocks.metrics_listen` serves
`shadowsocks_data_bytes{access_key, dir, status="OK"}` (`dir` is `c<p` or
`c>p`) for the central outline Prometheus; the line system's active-key and
online-ratio queries select `status="OK"`. TCP and UDP are counted together,
so there is no `proto` label.

Traffic reports contain per-user increments: `transmit` is download
(to client), `receive` is upload. The first report establishes a baseline;
reset counters count from zero. Only non-zero increments are reported.
Totals can lag by 5 s; slot rebuilds or deletions can lose unflushed bytes.

`limit_upload = false` keeps download shaping while leaving upload
unlimited, for both tc and the in-process shaper. Point `dns_server` at
the nsp DNS forwarder with explicit loopback binds (for example
`primary_bind = "127.0.0.1"`, `secondary_bind = "127.0.0.2"`,
`port = 5353`). Configure primary DoT upstreams
`tls://122.9.201.129` and `tls://116.63.80.186` with the private CA,
server name, client certificate and key described above. This avoids the
host resolver for SS outbound names. Split routing and proxy marking work
without server-side WireGuard; only WG-ingress mangle rules are skipped.
The management host's old `docker exec ... sync_user_info()` is replaced
by the periodic pull.
