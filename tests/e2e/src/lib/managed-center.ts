import { runValue } from "./run-scope.ts";
import { waitUntil } from "./wait.ts";

export type Capture = { at: number; node_id: string; body: Record<string, any>; response_status?: number };
export type Captures = { register: Capture[]; config: Capture[]; status: Capture[]; report: Capture[] };

export async function center(path: string, method = "GET", body?: unknown): Promise<any> {
  const response = await fetch(`${runValue("MOCK_CONTROL_BASE")}/__test__/${path}`, {
    signal: AbortSignal.timeout(5_000), method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`mock ${path}: ${response.status}`);
  return response.json();
}
export async function captures(): Promise<Captures> { return center("captures"); }
export function richUser(id: string): Record<string, any> { return { id, name: id, note: null, expires_at: null, wg_peers: [] }; }
export function managedSettings(service: Record<string, any>): Record<string, any> {
  return {
    domain: service.public_host, wg_subnet: runValue("E2E_WG_SUBNET"),
    dns: { enabled: false, primary_upstreams: [], secondary_upstreams: [], query_timeout_ms: null },
    split_tunnel: { enabled: null, source: null, refresh_interval_secs: null, mark_outbound_proxies: null, mark_cn: null, mark_default: null },
    quic: { enabled: service.capabilities.includes("quic"), mode: "auto", max_conns: 1024, idle_timeout_secs: 60, max_streams_per_conn: 32, hello_rate_per_ip_per_min: 30, hello_rate_global_per_min: 300 },
  };
}
export async function descriptor(): Promise<Record<string, any>> {
  return waitUntil(30_000, async () => (await captures()).status.at(-1)?.body.service, { label: "registered managed descriptor" });
}
export async function publish(snapshot: Record<string, unknown>): Promise<void> {
  await center("snapshot", "PUT", snapshot);
  if (snapshot.kind === "reset") return;
  await waitUntil(30_000, async () => (await captures()).status.some((capture) => capture.body.cursor === snapshot.cursor), { label: "processed managed cursor" });
}
