# newv node contract

An nsp instance can stand in for a newv WireGuard container that a newv
central backend drives. The backend keeps owning users, client addresses and
expiry; nsp runs standalone with the `[newv]` section enabled. The section is
off by default and cannot be combined with managed mode (`control.enabled`).

Status: the two reports below are implemented. Accepting the backend's peer
pushes (`/api/add_peer`, `/api/del_peer`, `/verify_peer`) follows once their
request format is confirmed.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `newv.enabled` (`NSP_NEWV`) | `false` | Turn the module on. Needs `wireguard.enabled`. |
| `newv.route_id` | `<http.domain>:<wireguard.port>` | Line id in both reports. |
| `newv.report_url` | unset | Online-count URL; unset disables that report. |
| `newv.line_api_url` | unset | Line-status URL; unset disables that report. |
| `newv.line_api_key` (`NSP_NEWV_LINE_API_KEY`) | unset | `APIKEY` header; required with `line_api_url`. |
| `newv.dns_probe_name` | `google.com` | Name resolved through the local DNS forwarder for the DNS bit. |
| `newv.net_probes` | `[]` | URLs probed for the network bit; a URL without a scheme uses `http://`. |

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
