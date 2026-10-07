# Managed control protocol

This document is the sole wire specification for managed nsp nodes under `/api/v1`. JSON is UTF-8. Unknown business fields are errors; implementations do not parse earlier managed payloads. A node uses periodic pull as a floor and an outbound event stream as a prompt to pull sooner. The center is authoritative for business state; a standalone node retains its local behavior.

## Transport and enrollment

HTTPS with certificate validation is mandatory. `NSP_CONTROL_ALLOW_INSECURE_HTTP=true` permits plain HTTP only for explicit local development and tests. Redirects to another origin MUST NOT carry bootstrap or bearer credentials. Tokens MUST NOT appear in URLs, logs, status, reports, or events. The node reads its bootstrap input from `NSP_CONTROL_BOOTSTRAP_TOKEN` or TOML `control.bootstrap_token` at enrollment only; it is never persisted or logged. `POST /api/v1/nodes/register` takes `X-NSP-Bootstrap-Token: <token>` and a service descriptor. The center stores only a token hash, issues a token for one node, and consumes it only on successful enrollment. Default lifetime is 10 minutes; issuance MUST cap lifetime at 15 minutes. Issuing a replacement invalidates earlier unused tokens for that node. A lost successful response is recovered only with newly issued bootstrap credentials. The response returns an assigned `node_id` and node bearer with `Cache-Control: no-store`. The node stores the bearer sealed.

The center rejects registration with `bootstrap_expired` (410), `bootstrap_consumed` (409), `bootstrap_unknown` (401, including a replaced token), or `node_not_empty` (409). These codes have JSON error bodies. A token never authorizes a different node. The center assigns `node_id` values matching the grammar below and rejects non-conforming IDs at creation. A node treats a registration response with a non-conforming `node_id` as invalid.

Enrollment requires no local business content: users, credentials, orphan WG peers, user-owned firewall rules, and persisted business overrides all count, whether enabled or disabled. Default singleton rows, admin authentication, host configuration, driver baseline rules, and node-generated server identity do not count. There is no in-place standalone migration.

The node bearer is sent as `Authorization: Bearer <token>` to `/config`, `/status`, `/report`, and the event stream. It is bound to the assigned path node. A cross-origin redirect MUST drop the header; clients SHOULD reject that redirect instead of following it. Authentication failures are 401 with `unauthorized`.

## Wire field tables

Tables in this section are normative. `key16` is standard base64 of exactly 16 bytes; `key32` is standard base64 of exactly 32 bytes. `required` means present and non-null. `optional` means absent is allowed but null is not. `nullable` means present with null is allowed and has the meaning specified below. No additional object keys are permitted. An empty array is distinct from an absent section. Every path below uses `[]` for an array element. `uint32` is an unsigned integer in 0..4294967295 and uses the canonical unsigned integer encoding. Identifiers other than `node_id` are nonempty UTF-8 strings and never occupy URL path segments. The `node_id` type is 1 to 64 ASCII characters matching `^[A-Za-z0-9][A-Za-z0-9._-]*$`. Every `{node_id}` path segment below uses this same grammar. Its characters are RFC 3986 unreserved and need no percent-encoding; the first character excludes the special `.` and `..` segments. All ports are integers 1..65535, all digests are 64 lowercase hexadecimal characters, and all secret examples are synthetic. The `code` type is a fixed, non-secret machine identifier of 1 to 64 characters matching `^[a-z][a-z0-9_]*$`; it never contains credentials, user input, or diagnostic text. Producers select node-sent codes from closed enums of fixed strings defined in source. They never build a code from credentials, request content, user text, or diagnostics. Receivers validate the grammar only; grammatical validity is not evidence that a payload is credential-free. The error response `code` is a separate closed enum.

### Registration request

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `service` | object | required | Node service descriptor. |
| `service.public_host` | string | required | Public DNS name or IP. |
| `service.ss_shared_port` | port | ss capability | Shared SS listener. |
| `service.ss_dedicated_port_start` | port | ss capability | First dedicated SS port. |
| `service.ss_dedicated_port_end` | port | ss capability | Last dedicated SS port; not below start. |
| `service.wg_port` | port | wg capability | WG listener. |
| `service.socks5_port` | port | socks5 capability | SOCKS5 listener. |
| `service.http_connect_port` | port | http_connect capability | HTTP CONNECT listener. |
| `service.quic_port` | port | quic capability | QUIC listener. |
| `service.wg_public_key` | key32 | wg capability | Server public key. |
| `service.wg_reserved_addresses` | array<ip> | wg capability | Distinct WG service addresses reserved within the node slice. |
| `service.ss_identity_key` | key16 | ss capability | Client-facing SS identity key; the sole descriptor secret. |
| `service.quic_cert_pin` | digest | quic capability | SHA-256 certificate pin. |
| `service.quic_profile` | object | quic capability | Client-facing QUIC profile metadata. |
| `service.quic_profile.alpn` | string | required | ALPN identifier. |
| `service.quic_profile.server_name` | string | required | TLS server name. |
| `service.capabilities` | array<string> | required | Supported protocol capabilities, sorted and unique. |

The only capabilities are `ss`, `wg`, `socks5`, `http_connect`, and `quic`. Each service field is present exactly when its named capability is advertised and absent otherwise; this includes all nested QUIC profile fields. A descriptor advertising a capability without all its fields, or carrying a field without its capability, is invalid. The center blocks a grant or export that needs an absent capability or an incomplete descriptor and gives an explicit reason. SS grants need `ss`, proxy grants need the corresponding SOCKS5 or HTTP CONNECT capability, WG peers need `wg`, and tunnel exports need `quic` and `wg`.

### Registration response

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `node_id` | node_id | required | Center-assigned identity; the same value is used in every `{node_id}` path segment. |
| `bearer` | string | required | Secret node bearer; only this response carries it. |

### Error

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `code` | enum | required | `bootstrap_expired`, `bootstrap_consumed`, `bootstrap_unknown`, `node_not_empty`, or `unauthorized`. |
| `message` | string | required | Safe human-readable explanation. |

### Config request

`POST /api/v1/nodes/{node_id}/config` carries the last *processed* cursor. Processing means every section and user was attempted and outcomes were durably recorded; individual rejects and runtime failures do not block cursor advancement. Omit cursor before first processing or after reset. The cursor is opaque: compare for equality only, never parse or order it. Hashes summarize the node's current plaintext semantic business state.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `cursor` | string | optional | Last processed cursor. |
| `state` | object | required | Current section hashes. |
| `state.users_hash` | digest | required | Rich users. |
| `state.settings_hash` | digest | required | Managed settings. |
| `state.firewall_hash` | digest | required | User-owned firewall rules. |

### Config response

`kind` is the sole discriminator. `noop` has no content. It may carry the center's current cursor, which the node records as its processed cursor without applying anything; a no-op cursor is valid only in answer to a request that carried a cursor. `full` replaces the complete business state and includes all three sections. `delta` carries whole-user upserts and identity deletes and optional complete settings/firewall sections. A `reset` clears the processed cursor and requires the next pull without one; it carries no business content. A full response is never also a delta or reset. Empty optional delta sections mean a deliberate empty replacement, not omission. User identities in `delete` are unique and cannot also appear in `upsert`; firewall rule identities are unique within each section.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `kind` | enum | required | `full`, `delta`, `reset`, `noop`. |
| `cursor` | string | optional | New opaque cursor; required for full and delta. |
| `users` | array<user> | full | Complete users. |
| `upsert` | array<user> | optional delta | Complete replacements for these users. |
| `delete` | array<string> | optional delta | User identities removed. |
| `settings` | object | full, optional delta | Complete managed settings. |
| `firewall` | array<rule> | full, optional delta | Complete user-owned rules. |

### Rich user

Grant object omission disables that grant and removes it on reconcile. A delta upsert replaces the whole user. WG client private keys never enter either server. Expiry is a Unix timestamp in seconds. A rate of zero means unlimited. `ss.port` is assigned by the center within the advertised range only when dedicated accounting or rate control is required; omission uses the shared listener. An SS grant with `rate_kbps > 0` and no `port` is invalid. A supplied `ss.psk` must differ from the node's SS identity key and every other SS user's PSK on the node, across shared and dedicated ports; a conflict rejects the whole user with `invalid_user` before persistence and preserves prior state.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `id` | string | required | Stable user identity. |
| `name` | string | required | Display name. |
| `note` | string | nullable | Null clears the note. |
| `expires_at` | uint | nullable | Null means no expiry. |
| `ss` | object | optional | SS grant. |
| `ss.psk` | key16 | required in grant | SS credential. |
| `ss.port` | port | optional in grant | Dedicated port. |
| `ss.rate_kbps` | uint | optional in grant | Zero means unlimited. |
| `proxy` | object | optional | Proxy grant. |
| `proxy.username` | string | required in grant | Login name. |
| `proxy.password` | string | required in grant | Password. |
| `wg_peers` | array<peer> | required | Zero or more peers. |
| `wg_peers[].id` | string | required | Stable peer identity. |
| `wg_peers[].label` | string | required | Display label. |
| `wg_peers[].public_key` | key32 | required | Client public key. |
| `wg_peers[].psk` | key32 | nullable | Null disables a preshared key. |
| `wg_peers[].allowed_ip` | ip | required | Center-assigned address. |
| `wg_peers[].rate_kbps` | uint | required | Zero means unlimited. |
| `wg_peers[].tunnel` | object | optional | QUIC tunnel grant. |
| `wg_peers[].tunnel.psk` | key32 | required in grant | Tunnel credential. |

### Managed settings

A full settings object contains every field. A delta settings object is also complete. For every nullable field, absence is invalid *inside* settings, JSON null clears the value, and a value replaces it. Omission of the entire delta `settings` section leaves all settings unchanged. For non-nullable fields, null is invalid. DNS `port`, `primary_bind`, and `secondary_bind`, and split tunnel `interface_cn` and `interface_default` are node-local and excluded from settings and its digest. Other host addresses, interfaces, bind and listen ports, TLS/ACME, storage, security API, master key, backup, metrics and logging remain node-local. QUIC `listen` and loopback `upstream` remain host-local.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `domain` | string | nullable | Public product domain. |
| `wg_subnet` | cidr | nullable | Center-assigned node slice. |
| `dns` | object | required | DNS policy. |
| `dns.enabled` | bool | required | DNS service policy. |
| `dns.primary_upstreams` | array<upstream> | required | Ordered primary upstream resolvers. |
| `dns.primary_upstreams[].url` | string | required | Resolver URL. |
| `dns.primary_upstreams[].tls_insecure` | bool | required | Permit invalid upstream TLS certificates. |
| `dns.secondary_upstreams` | array<upstream> | required | Ordered secondary upstream resolvers. |
| `dns.secondary_upstreams[].url` | string | required | Resolver URL. |
| `dns.secondary_upstreams[].tls_insecure` | bool | required | Permit invalid upstream TLS certificates. |
| `dns.query_timeout_ms` | uint | nullable | Per-query timeout in milliseconds; null restores the node default of 2500 ms. |
| `split_tunnel` | object | required | Split tunnel policy. |
| `split_tunnel.enabled` | bool | nullable | Enable policy; null restores the node default of false. |
| `split_tunnel.source` | enum | nullable | `auto` or a file path (`file://` URI or bare path), matching SplitTunnelSource; null restores `auto`. Empty paths and other URI schemes are invalid. |
| `split_tunnel.refresh_interval_secs` | uint | nullable | 60..31536000 seconds; null restores the node default of 86400 seconds. |
| `split_tunnel.mark_outbound_proxies` | bool | nullable | Null restores the node default of true. |
| `split_tunnel.mark_cn` | uint32 | nullable | 1..4294967295 and distinct from mark_default; null restores the node default of 256. |
| `split_tunnel.mark_default` | uint32 | nullable | 1..4294967295 and distinct from mark_cn; null restores the node default of 257. |
| `quic` | object | required | QUIC policy. |
| `quic.enabled` | bool | required | Enable policy. |
| `quic.mode` | enum | required | `auto`, `datagram`, or `stream`. |
| `quic.max_conns` | uint32 | required | Maximum connections; at least 1 when enabled. |
| `quic.idle_timeout_secs` | uint32 | required | Idle timeout; at least 1 second when enabled. |
| `quic.max_streams_per_conn` | uint32 | required | Maximum streams per connection; at least 1 when enabled. |
| `quic.hello_rate_per_ip_per_min` | uint32 | required | Per-IP Hello limit; at least 1 when enabled. |
| `quic.hello_rate_global_per_min` | uint32 | required | Global Hello limit; at least the per-IP limit when enabled. |

### Firewall rule

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `id` | string | required | Stable rule identity. |
| `priority` | int | required | Ordering priority. |
| `table` | string | required | Firewall table. |
| `chain` | string | required | Firewall chain. |
| `spec` | string | required | Exact semantic rule specification. |
| `comment` | string | nullable | Null clears the comment. |

### Status request

`POST /api/v1/nodes/{node_id}/status` returns 204. It carries the service descriptor defined above on every call, including changes to node-local public endpoints. Telemetry has no credential fields. The optional cursor is the last processed cursor. `runtime.managed_failures` is the node's current unresolved managed failure set, empty on a standalone node. `/report` remains the delivery path for outcomes; the status set lets the center reconcile after lost reports. Each failure uses the report outcome identity rules, appears at most once per identity, and disappears when a later completed outcome for the same identity resolves it. Each entry records the processed cursor at which its failure was recorded and contains no credentials.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `cursor` | string | optional | Last processed cursor. |
| `service` | descriptor | required | Same shape as registration request. |
| `runtime` | object | required | Current runtime observation. |
| `runtime.ss_running` | bool | required | SS service state. |
| `runtime.wg_running` | bool | required | WG service state. |
| `runtime.proxy_running` | bool | required | Proxy service state. |
| `runtime.quic_running` | bool | required | QUIC service state. |
| `runtime.issues` | array<code> | required | Stable host capability issue codes. |
| `runtime.managed_failures` | array<managed_failure> | required | Currently unresolved managed failures; empty when none exist. |
| `runtime.managed_failures[].section` | enum | required | `settings`, `firewall`, `user`, `ss`, `proxy`, `wg`, or `tunnel`. |
| `runtime.managed_failures[].user_id` | string | user/grant sections | Required for `user`, `ss`, `proxy`, `wg`, and `tunnel`; absent otherwise. |
| `runtime.managed_failures[].rule_id` | string | optional firewall | Individual firewall rule identity; absent for other sections. |
| `runtime.managed_failures[].result` | enum | required | `rejected` or `runtime_failure`. |
| `runtime.managed_failures[].code` | code | required | Stable safe error code. |
| `runtime.managed_failures[].cursor` | string | required | Processed cursor at which the failure was recorded. |
| `runtime.managed_failures[].content_digest` | digest | rejected only | Digest of rejected plaintext section; absent for runtime failures. |

### Report request

`POST /api/v1/nodes/{node_id}/report` returns 204. Every outcome is correlated by authenticated node, section, the applicable `user_id` or `rule_id`, and cursor. Each `(section, user_id or rule_id)` identity appears at most once in a report; settings and firewall without a rule ID use the section alone. `completed` means applied. `rejected` means content could not be accepted and carries a digest of the rejected plaintext section. `runtime_failure` means accepted content failed to become operational. A later completed outcome for the same identity resolves a prior failure. The center stores an outcome only if its cursor is the same as or later than the latest delivered cursor for that identity in its own sequence; arrival order never defines freshness. A delayed older report cannot overwrite a newer outcome. The report must contain no credentials. The `user` section rejects a whole user whose invalid content cannot be attributed to one grant, including an out-of-slice peer address or invalid expiry.

`settings` requires no identity key; `firewall` permits `rule_id` to name one rule and otherwise applies to the section; `user`, `ss`, `proxy`, `wg`, and `tunnel` require `user_id`. No other identity keys are allowed. Every section requires `section` and `result`; `rejected` also requires `content_digest` and `code`, `runtime_failure` requires `code`, and `completed` requires neither. The other result-specific keys are absent.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `cursor` | string | required | Processed config cursor. |
| `outcomes` | array<outcome> | required | Section outcomes. |
| `outcomes[].user_id` | string | user/grant sections | Required for `user`, `ss`, `proxy`, `wg`, and `tunnel`; absent otherwise. |
| `outcomes[].rule_id` | string | optional firewall | Individual firewall rule identity; absent for other sections. |
| `outcomes[].section` | enum | required | `settings`, `firewall`, `user`, `ss`, `proxy`, `wg`, or `tunnel`. |
| `outcomes[].result` | enum | required | `completed`, `rejected`, `runtime_failure`. |
| `outcomes[].content_digest` | digest | rejected only | Digest of rejected section. |
| `outcomes[].code` | code | non-completed only | Stable safe error code. |

### Event stream

`GET /api/v1/nodes/{node_id}/events` uses the node bearer. The center immediately sends a `config_changed` current-cursor announcement, then sends the same event whenever configuration changes. Each frame is `event: config_changed\ndata: {"cursor":"..."}\n\n`; JSON string escaping applies. The SSE `data` value is JSON with the following closed shape. Each frame, including line prefixes and delimiters, is at most 4096 UTF-8 bytes. Events carry no secrets; the cursor is opaque and prompts a `/config` fetch. Duplicate announcements may be ignored by equality. Reconnect and periodic pull guarantee recovery from a missed event.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `cursor` | string | required | Opaque current cursor in `config_changed` data. |

## Canonical hashes

Each section digest is lowercase hexadecimal SHA-256. Canonical encoding is a typed, length-prefixed byte stream: emit ASCII section tag as a length-prefixed UTF-8 string, then object keys in ascending UTF-8 byte order, each as a length-prefixed string followed by its value. The wire types use one-byte tags: `s` plus unsigned 64-bit big-endian UTF-8 byte length and the exact string bytes; `u` plus unsigned 64-bit big-endian integer; `i` plus signed 64-bit big-endian integer; `t` or `f` for booleans; `n` for null; `a` plus unsigned 64-bit big-endian count and encoded array elements; `o` plus unsigned 64-bit big-endian key count and encoded key/value pairs. Integer tags follow the field table's declared type, including a positive value in an `int` field such as firewall `priority`. An absent optional field has no key/value pair, while null has an `n` value. Objects are keyed in ascending UTF-8 byte order. This distinguishes embedded delimiters, null, absent, and empty text. Reject values outside their declared ranges before hashing. Hash plaintext semantic values in memory; randomized sealing cannot change the digest.

String normalization is the identity function: preserve exact UTF-8 bytes, including case, whitespace, embedded delimiters and Unicode scalar spelling; no trimming or case folding is performed. Users are sorted by `id` UTF-8 byte order, and peers within each user by `id`; duplicate identities are invalid. The users digest covers every rich-user field, including all credentials, absent grant markers and optional fields. Firewall rules are sorted by `id`, and their IDs are unique in both payloads and hash input; the firewall digest covers every rule field. Settings use exactly the managed settings table and exclude every host address, listener and port. DNS upstream order is semantic. Hash fields themselves are never included in their sections. A full/delta ambiguity, malformed key, duplicate identity, unknown business field, old field, or mismatched digest is invalid.

WG peer addresses are assigned by the center within the node's `wg_subnet` slice. The node validates that each is a single address inside the slice, does not duplicate another peer, and is not one of the descriptor's reserved WG service addresses. The center must choose nonoverlapping node slices. A peer outside its slice or on a reserved address is rejected and reported.

## Local API mutation classification

In managed mode, business mutations return HTTP 409 with JSON code `managed_by_center`. Host mutations remain local. Auth mutations administer local authentication. Read routes remain readable subject to local API security. A mixed `/api/settings` PATCH with any business field is business, even if it also contains host fields. Protocol start/stop, reload, split-tunnel refresh and firewall reconcile change business operation and are business. The table covers every mounted local API router; `:id` and `:peer_id` are path parameters.

| Method | Path | Class |
|---|---|---|
| GET | /api/healthz | read |
| POST | /api/auth/login | auth |
| GET | /api/me | auth |
| GET | /api/status | read |
| GET | /api/audit | read |
| GET | /api/assets/nsp-quic-tun | read |
| GET | /api/settings | read |
| PATCH | /api/settings | business |
| POST | /api/reload | business |
| GET | /api/dns | read |
| PUT | /api/dns | business |
| GET | /api/split-tunnel/status | read |
| PUT | /api/split-tunnel | business |
| POST | /api/split-tunnel/refresh | business |
| GET | /api/wg/quic/status | read |
| GET | /api/protocol/ss/status | read |
| POST | /api/protocol/ss/start | business |
| POST | /api/protocol/ss/stop | business |
| GET | /api/protocol/wg/status | read |
| POST | /api/protocol/wg/start | business |
| POST | /api/protocol/wg/stop | business |
| GET | /api/protocol/proxy/status | read |
| POST | /api/protocol/proxy/start | business |
| POST | /api/protocol/proxy/stop | business |
| GET | /api/ss/status | read |
| POST | /api/ss/users/:id/port-preflight | read |
| PUT | /api/users/:id/ss/port | business |
| GET | /api/users/:id/ss/rate | read |
| PUT | /api/users/:id/ss/rate | business |
| GET | /api/wg/status | read |
| GET | /api/users/ | read |
| POST | /api/users/ | business |
| GET | /api/users/:id | read |
| PATCH | /api/users/:id | business |
| DELETE | /api/users/:id | business |
| GET | /api/users/:id/ss | read |
| POST | /api/users/:id/ss | business |
| DELETE | /api/users/:id/ss | business |
| POST | /api/users/:id/ss/rotate | business |
| GET | /api/users/:id/ss/qr | read |
| GET | /api/users/:id/ss/traffic | read |
| GET | /api/users/:id/wg | read |
| POST | /api/users/:id/wg | business |
| DELETE | /api/users/:id/wg | business |
| GET | /api/users/:id/wg/peers | read |
| POST | /api/users/:id/wg/peers | business |
| GET | /api/users/:id/wg/peers/:peer_id | read |
| DELETE | /api/users/:id/wg/peers/:peer_id | business |
| PATCH | /api/users/:id/wg/peers/:peer_id | business |
| POST | /api/users/:id/wg/peers/:peer_id/tunnel | business |
| DELETE | /api/users/:id/wg/peers/:peer_id/tunnel | business |
| POST | /api/users/:id/wg/peers/:peer_id/tunnel/rotate | business |
| GET | /api/users/:id/wg/peers/:peer_id/profile | read |
| GET | /api/users/:id/wg/peers/:peer_id/profile.png | read |
| GET | /api/users/:id/wg/peers/:peer_id/rate | read |
| PUT | /api/users/:id/wg/peers/:peer_id/rate | business |
| POST | /api/users/:id/wg/peers/:peer_id/rotate | business |
| GET | /api/users/:id/wg/peers/:peer_id/traffic | read |
| GET | /api/users/:id/wg/rate | read |
| PUT | /api/users/:id/wg/rate | business |
| POST | /api/users/:id/wg/rotate | business |
| GET | /api/users/:id/wg/traffic | read |
| GET | /api/users/:id/proxy | read |
| POST | /api/users/:id/proxy | business |
| DELETE | /api/users/:id/proxy | business |
| POST | /api/users/:id/proxy/rotate | business |
| GET | /api/users/:id/proxy/traffic | read |
| GET | /api/iptables/ | read |
| POST | /api/iptables/ | business |
| DELETE | /api/iptables/:id | business |
| POST | /api/iptables/verify | read |
| POST | /api/iptables/reconcile | business |

## Removed configuration

The old `NSP_CONTROL_NODE_ID`, `NSP_CONTROL_TOKEN`, and `NSP_CONTROL_CONFLICT_POLICY` environment variables and the `control.node_id`, `control.token`, and `control.conflict_policy` TOML keys are removed. The replacement node-side bootstrap input is env `NSP_CONTROL_BOOTSTRAP_TOKEN` or TOML `control.bootstrap_token`, read only at enrollment and never persisted or logged; it is supplied in the registration request header. The assigned node identity and bearer are then stored sealed. Static node credentials, conflict policy, additive ownership modes, and merge/replace mode are absent from this protocol.
