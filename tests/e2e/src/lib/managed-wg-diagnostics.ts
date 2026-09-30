import type { Captures } from "./managed-center.ts";
import { sh } from "./sh.ts";

/** Read-only probes must preserve failures without suppressing later evidence. */
export async function captureCommands(commands: string[][]) {
  return Promise.all(commands.map(async (argv) => {
    try { return { argv, ...await sh(argv, { failOk: true }) }; }
    catch (error) { return { argv, code: null, stdout: "", stderr: String(error) }; }
  }));
}

export function selectFields(value: Record<string, any> | undefined, fields: readonly string[]) {
  return Object.fromEntries(fields.filter((field) => value?.[field] !== undefined).map((field) => [field, value![field]]));
}

const outcomeFields = ["section", "user_id", "rule_id", "result", "code", "content_digest", "cursor", "sequence"];

/** Never copy the entire service descriptor or a configuration payload. */
export function managedPacketSummary(captures: Captures, cursor: string) {
  return {
    status: captures.status.filter((entry) => entry.body.cursor === cursor).map((entry) => ({
      at: entry.at, node_id: entry.node_id, cursor: entry.body.cursor,
      service: selectFields(entry.body.service, ["capabilities", "wg_public_key", "wg_reserved_addresses", "wg_port", "quic_port"]),
      runtime: {
        ...selectFields(entry.body.runtime, ["wg_running", "quic_running", "issues"]),
        managed_failures: (entry.body.runtime?.managed_failures ?? []).map((failure: Record<string, any>) => selectFields(failure, outcomeFields)),
      },
    })),
    report: captures.report.filter((entry) => entry.body.cursor === cursor).map((entry) => ({
      at: entry.at, node_id: entry.node_id, cursor: entry.body.cursor, response_status: entry.response_status,
      outcomes: (entry.body.outcomes ?? []).map((outcome: Record<string, any>) => selectFields(outcome, outcomeFields)),
    })),
  };
}

export async function captureWgPacket(options: {
  client: import("./client.ts").Client;
  clientInterface: string;
  nodeInterface: string;
  userId: string;
  peerId: string;
  cursor: string;
  since: string;
  ping: import("./sh.ts").ShResult;
  desired: { subnet: string; peer_address: string; peer_public_key: string };
}) {
  const { captures } = await import("./managed-center.ts");
  const { runValue } = await import("./run-scope.ts");
  const { sqliteAgainstNspDb } = await import("./docker.ts");
  const node = runValue("E2E_NSP_CONTAINER");
  const client = options.clientInterface;
  const server = options.nodeInterface;
  const api = async (path: string, fields: string[]) => {
    try {
      const response = await options.client.request<Record<string, any>>("GET", path);
      const body = Array.isArray(response.body)
        ? response.body.map((peer) => selectFields(peer, fields))
        : selectFields(response.body, fields);
      return { path, status: response.status, body };
    } catch (error) { return { path, error: String(error) }; }
  };
  const commands = await captureCommands([
    ...["public-key", "peers", "endpoints", "allowed-ips", "latest-handshakes", "transfer", "listen-port"].map((field) => ["wg", "show", client, field]),
    ["ip", "-j", "link", "show", "dev", client],
    ["ip", "-j", "address", "show", "dev", client],
    ["ip", "-j", "route", "show", "table", "all"],
    ["docker", "inspect", "--format", "{{.Image}}", node],
    ["docker", "exec", node, "ip", "-j", "link", "show", "dev", server],
    ["docker", "exec", node, "ip", "-j", "address", "show", "dev", server],
    ["docker", "exec", node, "ip", "-j", "rule", "show"],
    ["docker", "exec", node, "ip", "-j", "route", "show", "table", "all"],
    ["docker", "exec", node, "ip", "-j", "route", "get", options.desired.peer_address],
    ...["nsp_cn", "nsp_default"].map((table) => ["docker", "exec", node, "ip", "-j", "route", "show", "table", table]),
    ["docker", "logs", "--since", options.since, "--tail", "200", node],
  ]);
  const peerPath = `/api/users/${encodeURIComponent(options.userId)}/wg/peers`;
  const views = await Promise.all([
    api("/api/protocol/wg/status", ["backend", "interface", "running", "available", "subnet", "listen_port", "server_public_key", "total_peers"]),
    api("/api/split-tunnel/status", ["enabled", "userspace_wg_mangle_skipped", "degraded", "degraded_reason"]),
    api(peerPath, ["id", "user_id", "public_key", "allowed_ip", "endpoint", "has_psk", "rx_bytes", "tx_bytes", "last_handshake_secs", "total_rx_bytes", "total_tx_bytes"]),
    api(`${peerPath}/${encodeURIComponent(options.peerId)}/traffic`, ["user_id", "peer_id", "total_rx_bytes", "total_tx_bytes", "last_handshake_at", "last_rx_seen", "last_tx_seen"]),
  ]);
  const cursor = options.cursor.replaceAll("'", "''");
  const outcomes = await sqliteAgainstNspDb(`SELECT json_group_array(json_object('section',section,'user_id',user_id,'rule_id',rule_id,'result',result,'code',code,'cursor',cursor,'sequence',sequence,'resolved',resolved)) FROM managed_outcomes WHERE cursor='${cursor}';`, { failOk: true });
  return {
    at: new Date().toISOString(), since: options.since, run_id: runValue("E2E_RUN_ID"),
    tester_source_sha256: new Bun.CryptoHasher("sha256").update(await Bun.file(new URL("../27-managed-traffic.test.ts", import.meta.url)).arrayBuffer()).digest("hex"),
    ping: options.ping, desired: options.desired, commands, views, outcomes,
    managed: managedPacketSummary(await captures(), options.cursor),
  };
}
