// Shared API DTO shapes mirroring crates/api/src/{routes,ss,wg,users}.rs.
// All user-scoped material lives under /api/users; protocol namespaces
// only carry service-level status/start/stop.

export interface LoginRequest {
  password: string;
}

export interface LoginResponse {
  token: string;
  expires_at: number;
}

export interface MeResponse {
  sub: string;
}

export interface StatusResponse {
  version: string;
  deployment_mode: 'managed' | 'standalone';
  ss_enabled: boolean;
  wg_enabled: boolean;
  proxy_enabled: boolean;
}

// ---- Users ----

/**
 * Origin of a user row. `local` rows are mutable through the admin
 * API; `control` rows are owned by the reverse-API control center and
 * the admin API refuses to PATCH or DELETE them. The UI uses this to
 * render edit affordances (including the `expires_at` field) as
 * read-only when `source === 'control'`.
 */
export type UserSource = 'local' | 'control';

export interface UserEntry {
  id: string;
  name: string;
  created_at: number;
  ss_enabled: boolean;
  wg_enabled: boolean;
  proxy_enabled: boolean;
  note?: string | null;
  source?: UserSource;
  /** Soft-expiry deadline as epoch seconds; omitted when the row has no expiry. */
  expires_at?: number | null;
}

export interface UserCreateRequest {
  name: string;
  note?: string | null;
  /** Epoch seconds; omit or send null for no expiry. */
  expires_at?: number | null;
}

export interface UserUpdateRequest {
  name?: string;
  note?: string | null;
  /** Tri-state: omit to leave untouched, null to clear, value to set. */
  expires_at?: number | null;
}

export interface UserProtocolAck {
  pending: boolean;
}

export interface UserSsEnabled {
  user_id: string;
  name: string;
  /** Hex of the per-user iPSK. */
  psk: string;
  /** Hex of the shared server uPSK. */
  server_psk: string;
  url: string;
  pending: boolean;
}

/** `GET /api/users/:id/ss` — public SS detail; no PSK. */
export interface UserSsDetail {
  user_id: string;
  name: string;
  created_at: number;
  url: string;
}

/** `POST /api/users/:id/proxy[/rotate]` response. */
export interface UserProxyEnabled {
  user_id: string;
  name: string;
  username: string;
  /** One-shot password; the server never returns plaintext again. */
  password: string;
  socks5_url: string;
  http_url: string;
  pending: boolean;
}

/** `GET /api/users/:id/proxy` — no password. */
export interface UserProxyDetail {
  user_id: string;
  name: string;
  username: string;
  socks5_url: string;
  http_url: string;
  created_at: number;
  updated_at: number;
}

// ---- Proxy (protocol status only) ----

export interface ProxyStatus {
  running: boolean;
  socks5_port: number;
  http_port: number;
  public_host: string;
  users: number;
  reload_count: number;
  last_swap_ms: number;
  available: boolean;
  reason?: string | null;
}

// ---- Shadowsocks (protocol status only) ----

export interface SsStatus {
  running: boolean;
  listen_port: number;
  public_host: string;
  method: string;
  users: number;
  reload_count: number;
  last_swap_ms: number;
  udp_enabled: boolean;
  udp_disabled_reason?: string | null;
  available: boolean;
  reason?: string | null;
  /**
   * Per-listener slot membership. Populated by SS-001 P5; sorted by
   * port ascending with user names sorted alphabetically inside each
   * slot. Empty when the driver is not running.
   */
  slots?: SsSlot[];
}

/** One Shadowsocks listener slot: a port and the user names bound to it. */
export interface SsSlot {
  port: number;
  users: string[];
}

/** Body for POST /api/ss/users/{id}/port-preflight. */
export interface SsPortPreflightRequest {
  port: number;
}

/** Response from POST /api/ss/users/{id}/port-preflight (HTTP 200). */
export interface SsPortPreflightResponse {
  ok: boolean;
}

/** Body for PUT /api/users/{id}/ss/port. Null clears the override. */
export interface SsUserPortRequest {
  port: number | null;
}

// ---- WireGuard (protocol status only) ----

export interface WgStatus {
  running: boolean;
  interface: string;
  listen_port: number;
  subnet: string;
  server_public_key: string;
  total_peers: number;
  endpoint_host?: string | null;
  available: boolean;
  reason?: string | null;
}

/** Peer public fields exposed under `/api/users/:id/wg`. */
export interface WgPeer {
  id: string;
  user_id?: string | null;
  name?: string | null;
  /**
   * Optional operator-set label, distinct from `name` (which mirrors the
   * user's display name). Trimmed and capped at 64 chars server-side;
   * blank submissions are persisted as null.
   */
  label?: string | null;
  public_key: string; // base64
  allowed_ip: string;
  endpoint?: string | null;
  keepalive?: number | null;
  has_psk: boolean;
  created_at: number;
  updated_at: number;
  rx_bytes: number;
  tx_bytes: number;
  last_handshake_secs?: number | null;
  /**
   * QUIC obfuscation tunnel toggle. When `true`, an operator has
   * provisioned a per-peer PSK and the companion client can dial the
   * QUIC gateway on UDP `:443` for this peer. Defaults to `false`
   * server-side; older API responses may omit the field entirely.
   */
  tunnel_enabled?: boolean;
}

/**
 * QUIC obfuscation profile returned by
 * `GET /api/users/:id/wg/peers/:peerId/profile?mode=quic`. The PSK is
 * never present in this standalone GET — it is only handed out once
 * through the enable / rotate mutation responses. `wg_quick` carries the
 * literal placeholder `<client-private-key>` because the server cannot
 * reconstruct the peer's private half; the SPA substitutes it locally
 * before rendering QR / download.
 */
export interface WgQuicProfile {
  endpoint: string;
  sni: string;
  alpn: string;
  /** Lowercase hex sha256 of the leaf cert; null when ACME is active. */
  pin?: string | null;
  mode: 'auto' | 'datagram' | 'stream';
  /** Loopback UDP socket the companion exposes for `wg-quick`. */
  local: string;
  /** Rendered `wg-quick` config with `Endpoint = <local>` and `MTU = 1280`. */
  wg_quick: string;
}

/**
 * Response of `POST /api/users/:id/wg/peers/:peerId/tunnel` and its
 * `/rotate` twin. The `psk` is base64-encoded and shown ONCE; the SPA
 * holds it in ephemeral component state, never in TanStack Query cache.
 */
export interface UserWgPeerTunnelEnabled {
  psk: string;
  profile: WgQuicProfile;
}

/**
 * Status of the QUIC obfuscation gateway, exposed by
 * `GET /api/wg/quic/status`. Drives the admin status widget.
 */
export interface WgQuicStatus {
  enabled: boolean;
  listen: string;
  mode: 'auto' | 'datagram' | 'stream';
  /** Number of QUIC connections currently bridged. */
  conns: number;
  /** Active per-peer bridge slots (one per authenticated peer). */
  active_slots?: number;
  /** ACME | Static | SelfSigned. */
  cert_source: string;
}

/** Body for POST /api/users/:id/wg/peers (and the existing /wg enable). */
export interface UserWgPeerCreate {
  /** Optional base64 (44-char) public key paste; omit to let the server generate one. */
  public_key?: string;
  /** Optional human label, trimmed and length-capped server-side. */
  label?: string;
}

/** Body for PUT /api/users/:id/wg/peers/:peerId/rate. */
export interface WgPeerRateUpdate {
  /** 0 = unlimited, clamped server-side to 1_000_000. */
  kbps: number;
}

/** Per-peer traffic response from `/api/users/:id/wg/peers/:peerId/traffic`. */
export interface WgPeerTrafficSample {
  bucket_ts: number;
  rx_bytes: number;
  tx_bytes: number;
}

export interface WgPeerTraffic {
  user_id: string;
  peer_id: string;
  total_rx_bytes: number;
  total_tx_bytes: number;
  last_rx_seen: number;
  last_tx_seen: number;
  last_handshake_at?: number | null;
  updated_at: number;
  samples: WgPeerTrafficSample[];
}

/**
 * One-shot secrets from WG enable/rotate. `private_key` is present only
 * when the server generated the keypair because the caller did not
 * supply their own public key.
 */
export interface WgPeerSecrets {
  private_key?: string | null;
  preshared_key?: string | null;
}

export interface UserWgEnabled {
  user_id: string;
  peer: WgPeer;
  secrets?: WgPeerSecrets | null;
  pending: boolean;
}

/** Optional request body for WG enable / rotate. */
export interface UserWgEnableRequest {
  public_key?: string;
}

// ---- Settings ----

export interface ServerSettings {
  domain: string | null;
  wg_subnet: string | null;
  ss_listen_port: number;
  wg_listen_port: number;
  token_generation: number;
  updated_at: number;
}

/** Tri-state PATCH body: omit to leave untouched, null to clear, value to set. */
export interface ServerSettingsPatch {
  domain?: string | null;
  wg_subnet?: string | null;
  ss_listen_port?: number;
  wg_listen_port?: number;
  new_password?: string;
}

export interface WgSubnetConflictBody {
  code: 'wg-subnet-conflict';
  conflicts: string[];
}

// ---- DNS forwarder ----

/**
 * One upstream resolver entry. `url` is parsed server-side by
 * `dns_driver::upstream::url::parse`; supported schemes today are
 * `udp://host[:port]`, `tcp://host[:port]`, and `tls://host[:port]`.
 * Bare hosts (no scheme) are treated as `udp://`.
 */
export interface DnsUpstream {
  url: string;
  tls_insecure?: boolean;
  tls_server_name?: string | null;
  /** `tls://` only: PEM paths on the node; set through the API or nsp.toml. */
  tls_ca?: string | null;
  tls_client_cert?: string | null;
  tls_client_key?: string | null;
}

/**
 * Mirrors `nsp_core::config::DnsConfig`. Numeric fields are optional —
 * the server fills `port` with 53 and `query_timeout_ms` with 2500 when
 * absent. Binds are optional and derived from the WireGuard subnet
 * (`.1` / `.2`) when unset; both must be IPv4 or IPv6 addresses, never
 * wildcards (`0.0.0.0` / `::`).
 */
export interface DnsConfig {
  enabled: boolean;
  port?: number | null;
  primary_bind?: string | null;
  secondary_bind?: string | null;
  query_timeout_ms?: number | null;
  primary_upstreams: DnsUpstream[];
  secondary_upstreams: DnsUpstream[];
  /** Names answered locally, name -> IPv4. Not edited by the UI. */
  hosts?: Record<string, string>;
}

// ---- Split tunnel ----

/**
 * `GET /api/split-tunnel/status` response. Mirrors
 * `SplitTunnelStatusResponse` in `crates/api/src/split_tunnel.rs`.
 */
export interface SplitTunnelStatus {
  enabled: boolean;
  interface_cn: string;
  interface_default: string;
  source: string;
  refresh_interval_secs: number;
  mark_cn: number;
  mark_default: number;
  mark_outbound_proxies: boolean;
  ipset: SplitTunnelIpSetStatus | null;
  userspace_wg_mangle_skipped: boolean;
  degraded: boolean;
  degraded_reason: string | null;
}

export interface SplitTunnelIpSetStatus {
  name: string;
  entries: number;
  content_hash: string | null;
  age_secs: number | null;
  last_refresh_at: number | null;
}

/**
 * Wire shape for `PUT /api/split-tunnel`. The server accepts the full
 * `SplitTunnelConfig` (see `crates/core/src/config.rs`) and re-validates
 * it before persisting. `source` is a string: `"auto"` for the APNIC
 * fetcher, otherwise a file path (with or without the `file://` prefix).
 */
export interface SplitTunnelSettings {
  enabled: boolean;
  interface_cn: string;
  interface_default: string;
  source: string;
  refresh_interval_secs: number;
  mark_outbound_proxies: boolean;
  mark_cn: number;
  mark_default: number;
}

export interface SplitTunnelRefreshResponse {
  content_hash: string;
  fetched_at: number;
  entries_count: number;
}

// ---- Iptables ----

export type IptablesSource = 'user' | 'wg-driver' | 'split-driver';

export interface IptablesRule {
  id: string;
  source: IptablesSource;
  priority: number;
  table: string;
  chain: string;
  spec: string;
  comment?: string | null;
  comment_tag: string;
  created_at: number;
  updated_at: number;
}

export interface IptablesCreateRequest {
  table: string;
  chain: string;
  spec: string;
  comment?: string | null;
  priority?: number;
  force?: boolean;
}

export interface IptablesVerifyRequest {
  table: string;
  chain: string;
  spec: string;
  force?: boolean;
}

export interface IptablesReconcileReport {
  reinserted: number;
  pruned: number;
  kept: number;
}

export interface IptablesSshGuardBody {
  code: 'ssh-guard';
  warn: string;
}

// ---- Audit log ----

export interface AuditEntry {
  id: number;
  ts: number;
  actor: string;
  action: string;
  target?: string | null;
  detail?: string | null;
}
