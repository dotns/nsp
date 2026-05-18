// Subset of the nsp HTTP API DTOs the e2e suite reads. Kept loose
// (mostly optional / `unknown` for nested fields) so a server-side
// schema add doesn't break the suite — only fields the assertions
// actually check are typed.

export interface Healthz {
  ok: boolean;
}

export interface Status {
  version: string;
  wg_enabled: boolean;
  ss_enabled: boolean;
}

export interface WgStatus {
  running: boolean;
  available: boolean;
  backend: string;
  interface: string;
  subnet: string | null;
  listen_port: number;
  server_public_key: string;
  total_peers: number;
  endpoint_host?: string | null;
}

export interface Settings {
  domain: string | null;
  wg_subnet: string | null;
  wg_listen_port: number;
  ss_listen_port: number;
  token_generation: number;
}

export interface User {
  id: string;
  name: string;
  note: string | null;
  wg_enabled: boolean;
  ss_enabled?: boolean;
  proxy_enabled?: boolean;
  source?: "local" | "control" | string;
  expires_at?: number | null;
}

export interface WgPeerDto {
  id: string;
  user_id?: string | null;
  public_key: string;
  allowed_ip: string;
  has_psk: boolean;
  rx_bytes: number;
  tx_bytes: number;
}

export interface WgEnableResponse {
  peer: WgPeerDto;
  secrets?: {
    private_key?: string;
    preshared_key?: string;
  };
}

export interface SsStatus {
  running: boolean;
  listen_port?: number;
  public_host?: string;
  method?: string;
  users?: number;
  reload_count?: number;
  available?: boolean;
}

export interface SsEnableResponse {
  /** Hex of the per-user iPSK. Embedded as the trailing b64 segment in `url`. */
  psk: string;
  /** Hex of the shared server uPSK. Embedded as the leading b64 segment in `url`. */
  server_psk: string;
  url: string;
}

export interface SsDetail {
  user_id: string;
  psk?: string;
  url?: string;
}

export interface WgTrafficResponse {
  user_id: string;
  peer_id: string;
  total_rx_bytes: number;
  total_tx_bytes: number;
  last_rx_seen: number | null;
  last_tx_seen: number | null;
  last_handshake_at: number | null;
  updated_at: number | null;
  samples: Array<{
    at: number;
    rx_bytes: number;
    tx_bytes: number;
  }>;
}

export interface AuditEntry {
  id: number;
  ts: number;
  actor: string;
  action: string;
  target?: string | null;
  detail?: string | null;
}

export interface IptablesRule {
  id: string;
  source: "wg-driver" | "user" | string;
  table: string;
  chain: string;
  spec: string;
}

export interface IptablesVerify {
  ok: boolean;
}

export interface ReconcileReport {
  reinserted: number;
}

export interface SubnetConflict {
  code: string;
  conflicts: string[];
}

export interface DisableAck {
  pending: boolean;
}

export interface AuthLogin {
  token: string;
}

export interface Me {
  sub: string;
}

export interface ProxyStatus {
  running: boolean;
  available: boolean;
  socks5_port: number;
  http_port: number;
  public_host: string;
  users: number;
  reload_count: number;
  reason?: string | null;
}

export interface ProxyEnableResponse {
  user_id: string;
  name: string;
  username: string;
  password: string;
  socks5_url: string;
  http_url: string;
  pending: boolean;
}

export interface ProxyDisableAck {
  pending: boolean;
}
