#!/usr/bin/env bun
// Private control-center fixture with per-node, single-use bootstrap tokens.

const PORT = Number(Bun.env.PORT ?? 9090);

type Capture = { at: number; node_id: string; body: unknown; response_status?: number };
type NodeRecord = {
  node_id: string;
  tokenHash: string | null;
  expiresAt: number;
  bearer: string | null;
  service: unknown;
};

const nodes = new Map<string, NodeRecord>();
const consumedTokens = new Set<string>();
const captures: Record<"register" | "config" | "status" | "report", Capture[]> = {
  register: [], config: [], status: [], report: [],
};
let scriptedSnapshot: Record<string, unknown> = { kind: "noop" };
let rejectedReports = 0;
let rejectedReportCursor: string | null = null;
let configOutage = false;
let eventReject = 0;
let eventStall = false;
let eventGeneration = 0;
const eventClients = new Set<ReadableStreamDefaultController<Uint8Array>>();
function emit(cursor: string): void {
  if (eventStall) return;
  const frame = new TextEncoder().encode(`event: config_changed\ndata: ${JSON.stringify({ cursor })}\n\n`);
  for (const controller of eventClients) {
    try { controller.enqueue(frame); } catch { eventClients.delete(controller); }
  }
}
function dropEvents(): void {
  for (const controller of eventClients) {
    try { controller.close(); } finally { eventClients.delete(controller); }
  }
}
function events(req: Request, nodeId: string): Response {
  if (req.method !== "GET") return new Response(null, { status: 405 });
  const node = nodes.get(nodeId);
  if (!node?.bearer || req.headers.get("authorization") !== `Bearer ${node.bearer}`) return error("unauthorized", "Invalid node bearer", 401);
  if (eventReject) return new Response(null, { status: eventReject });
  let active: ReadableStreamDefaultController<Uint8Array>;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      active = controller;
      eventClients.add(controller);
      eventGeneration++;
      // A comment flushes response headers even while announcements are stalled.
      if (eventStall) controller.enqueue(new TextEncoder().encode(": connected\n\n"));
      else controller.enqueue(new TextEncoder().encode(`event: config_changed\ndata: ${JSON.stringify({ cursor: scriptedSnapshot["cursor"] ?? "" })}\n\n`));
    },
    cancel() { eventClients.delete(active); },
  });
  return new Response(stream, { headers: { "content-type": "text/event-stream", "cache-control": "no-cache" } });
}

function object(value: unknown, keys: string[], required = keys): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("expected object");
  const row = value as Record<string, unknown>;
  if (Object.keys(row).some((key) => !keys.includes(key)) || required.some((key) => !(key in row))) throw new Error("invalid object fields");
  return row;
}
function key(value: unknown, bytes: number): void {
  if (typeof value !== "string" || Buffer.from(value, "base64").length !== bytes || Buffer.from(value, "base64").toString("base64") !== value) throw new Error("invalid key encoding");
}
function rich(value: unknown): void {
  const user = object(value, ["id", "name", "note", "expires_at", "ss", "proxy", "wg_peers"], ["id", "name", "note", "expires_at", "wg_peers"]);
  if (typeof user["name"] !== "string" || !user["name"] || !Array.isArray(user["wg_peers"])) throw new Error("invalid rich user");
  if ("ss" in user) { const ss = object(user["ss"], ["psk", "port", "rate_kbps"], ["psk"]); key(ss["psk"], 16); }
  if ("proxy" in user) {
    const proxy = object(user["proxy"], ["username", "password"]);
    if (Object.values(proxy).some((field) => typeof field !== "string" || !field)) throw new Error("invalid proxy grant");
  }
  for (const value of user["wg_peers"] as unknown[]) {
    const peer = object(value, ["id", "label", "public_key", "psk", "allowed_ip", "rate_kbps", "tunnel"], ["id", "label", "public_key", "psk", "allowed_ip", "rate_kbps"]);
    key(peer["public_key"], 32); if (peer["psk"] !== null) key(peer["psk"], 32);
    if ("tunnel" in peer) key(object(peer["tunnel"], ["psk"])["psk"], 32);
  }
}

function assertConfig(value: Record<string, unknown>): void {
  const kind = value["kind"];
  const fields = kind === "full" ? ["kind", "cursor", "users", "settings", "firewall"]
    : kind === "delta" ? ["kind", "cursor", "upsert", "delete", "settings", "firewall"]
    : kind === "noop" ? ["kind", "cursor"] : kind === "reset" ? ["kind"] : [];
  if (!fields.length || Object.keys(value).some((key) => !fields.includes(key) || value[key] === null)) throw new Error("invalid config envelope");
  if (kind === "full" && fields.some((key) => !(key in value))) throw new Error("incomplete full config");
  if ((kind === "full" || kind === "delta") && (typeof value["cursor"] !== "string" || !value["cursor"])) throw new Error("missing cursor");
  if (kind === "delta" && Object.keys(value).length < 3) throw new Error("empty delta");
  for (const key of ["users", "upsert", "delete", "firewall"]) if (key in value && !Array.isArray(value[key])) throw new Error(`invalid ${key}`);
  for (const key of ["users", "upsert", "firewall"]) {
    const rows = (value[key] ?? []) as Array<Record<string, unknown>>;
    const ids = rows.map((row) => row["id"]);
    if (ids.some((id) => typeof id !== "string" || !id) || new Set(ids).size !== ids.length) throw new Error("invalid identities");
  }
  for (const name of ["users", "upsert"]) for (const user of (value[name] ?? []) as unknown[]) rich(user);
  if ("settings" in value) {
    const settings = object(value["settings"], ["domain", "wg_subnet", "dns", "split_tunnel", "quic"]);
    object(settings["dns"], ["enabled", "primary_upstreams", "secondary_upstreams", "query_timeout_ms"]);
    object(settings["split_tunnel"], ["enabled", "source", "refresh_interval_secs", "mark_outbound_proxies", "mark_cn", "mark_default"]);
    object(settings["quic"], ["enabled", "mode", "max_conns", "idle_timeout_secs", "max_streams_per_conn", "hello_rate_per_ip_per_min", "hello_rate_global_per_min"]);
  }
  for (const rule of (value["firewall"] ?? []) as unknown[]) object(rule, ["id", "priority", "table", "chain", "spec", "comment"]);

}

function assertRequest(kind: "config" | "status" | "report", body: Record<string, unknown>): void {
  const keys = kind === "config" ? ["cursor", "state"] : kind === "status" ? ["cursor", "service", "runtime"] : ["cursor", "outcomes"];
  if (Object.keys(body).some((key) => !keys.includes(key))) throw new Error("unknown request field");
  if (kind === "config") {
    const state = body["state"] as Record<string, unknown>;
    if (!state || Object.keys(state).sort().join() !== "firewall_hash,settings_hash,users_hash" || Object.values(state).some((value) => typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value))) throw new Error("invalid section digests");
  } else if (kind === "report") {
    if (typeof body["cursor"] !== "string" || !Array.isArray(body["outcomes"])) throw new Error("invalid correlated report");
    for (const outcome of body["outcomes"] as Array<Record<string, unknown>>) {
      if (Object.keys(outcome).some((key) => !["section", "user_id", "rule_id", "result", "code", "content_digest"].includes(key))) throw new Error("unsafe outcome fields");
      if (outcome["result"] !== "completed" && (typeof outcome["code"] !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(outcome["code"]))) throw new Error("invalid outcome code");
    }
  } else {
    const runtime = body["runtime"] as Record<string, unknown>;
    if (!body["service"] || !runtime || !Array.isArray(runtime["managed_failures"]) || !Array.isArray(runtime["issues"])) throw new Error("invalid managed status");
  }
}

function json(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  return Response.json(body, { status, headers });
}

function error(code: string, message: string, status: number): Response {
  return json({ code, message }, status);
}

async function hash(token: string): Promise<string> {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return Buffer.from(bytes).toString("hex");
}

async function register(req: Request): Promise<Response> {
  if (req.method !== "POST") return new Response(null, { status: 405 });
  const token = req.headers.get("x-nsp-bootstrap-token");
  if (!token) return error("bootstrap_unknown", "Unknown bootstrap token", 401);
  const tokenHash = await hash(token);
  const node = [...nodes.values()].find((entry) => entry.tokenHash === tokenHash);
  if (!node) return consumedTokens.has(tokenHash)
    ? error("bootstrap_consumed", "Bootstrap token was consumed", 409)
    : error("bootstrap_unknown", "Unknown bootstrap token", 401);
  if (node.expiresAt <= Date.now()) return error("bootstrap_expired", "Bootstrap token expired", 410);
  if (node.bearer) return error("bootstrap_consumed", "Bootstrap token was consumed", 409);
  const body = await req.json() as { service?: unknown };
  if (!body.service || typeof body.service !== "object") {
    return error("node_not_empty", "Missing service descriptor", 409);
  }
  node.service = body.service;
  node.bearer = crypto.randomUUID();
  consumedTokens.add(tokenHash);
  node.tokenHash = null;
  captures.register.push({ at: Date.now(), node_id: node.node_id, body });
  return json({ node_id: node.node_id, bearer: node.bearer }, 200, { "Cache-Control": "no-store" });
}

async function reverseApi(req: Request, nodeId: string, kind: "config" | "status" | "report"): Promise<Response> {
  if (req.method !== "POST") return new Response(null, { status: 405 });
  const node = nodes.get(nodeId);
  if (!node?.bearer || req.headers.get("authorization") !== `Bearer ${node.bearer}`) {
    return error("unauthorized", "Invalid node bearer", 401);
  }
  const body = await req.json() as Record<string, unknown>;
  assertRequest(kind, body);
  const capture: Capture = { at: Date.now(), node_id: nodeId, body };
  captures[kind].push(capture);
  if (kind === "config") {
    if (configOutage) return new Response(null, { status: 503 });
    if (scriptedSnapshot["kind"] === "reset") {
      scriptedSnapshot = { kind: "noop" };
      return json({ kind: "reset" });
    }
    if (scriptedSnapshot["cursor"] === body["cursor"] || scriptedSnapshot["kind"] === "noop") return json({ kind: "noop" });
    return json(scriptedSnapshot);
  }
  if (kind === "report" && rejectedReports > 0 && (rejectedReportCursor === null || body["cursor"] === rejectedReportCursor)) {
    rejectedReports--;
    capture.response_status = 503;
    return new Response(null, { status: 503 });
  }
  capture.response_status = 204;
  return new Response(null, { status: 204 });
}

async function testHook(req: Request, path: string): Promise<Response> {
  if (path === "/__test__/stream") {
    let timer: ReturnType<typeof setInterval>;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) { timer = setInterval(() => controller.enqueue(new TextEncoder().encode("live\n")), 100); },
      cancel() { clearInterval(timer); },
    });
    return new Response(stream, { headers: { "content-type": "text/plain" } });
  }
  if (path === "/__test__/events") {
    if (req.method === "GET") return json({ connections: eventClients.size, generation: eventGeneration, reject: eventReject, stall: eventStall });
    if (req.method === "PUT") {
      const body = await req.json() as { emit?: string; stall?: boolean; drop?: boolean; reject?: number };
      if (body.reject !== undefined) {
        if (![0, 401, 503].includes(body.reject)) return new Response(null, { status: 400 });
        eventReject = body.reject;
      }
      eventStall = body.stall ?? eventStall;
      if (body.drop || eventReject) dropEvents();
      if (body.emit !== undefined) emit(body.emit);
      return json({ ok: true });
    }
    return new Response(null, { status: 405 });
  }
  if (path === "/__test__/health") return json({ status: "ok" });
  if (path === "/__test__/bootstrap" && req.method === "POST") {
    const body = await req.json() as { node_id?: string };
    const nodeId = body.node_id;
    if (!nodeId) return new Response("node_id required", { status: 400 });
    const token = crypto.randomUUID();
    nodes.set(nodeId, {
      node_id: nodeId, tokenHash: await hash(token), expiresAt: Date.now() + 600_000,
      bearer: null, service: null,
    });
    return json({ node_id: nodeId, bootstrap_token: token }, 200, { "Cache-Control": "no-store" });
  }
  if (path === "/__test__/nodes" && req.method === "GET") {
    return json([...nodes.values()].map(({ node_id, bearer, service }) => ({ node_id, enrolled: bearer !== null, service })));
  }
  if (path === "/__test__/snapshot") {
    if (req.method === "PUT") {
      const value = await req.json() as Record<string, unknown>;
      assertConfig(value);
      scriptedSnapshot = value;
      emit(typeof value["cursor"] === "string" ? value["cursor"] : "");
      return json({ ok: true });
    }
    if (req.method === "GET") return json(scriptedSnapshot);
    if (req.method === "DELETE") {
      scriptedSnapshot = { kind: "noop" };
      return json({ ok: true });
    }
  }
  if (path === "/__test__/transport" && req.method === "PUT") {
    const body = await req.json() as { reject_reports?: number; reject_report_cursor?: string; config_outage?: boolean };
    if (body.reject_reports !== undefined) {
      rejectedReports = body.reject_reports;
      rejectedReportCursor = body.reject_report_cursor ?? null;
    }
    configOutage = body.config_outage ?? configOutage;
    return json({ ok: true });
  }
  if (path === "/__test__/captures") {
    if (req.method === "GET") return json(captures);
    if (req.method === "DELETE") {
      for (const key of Object.keys(captures) as Array<keyof typeof captures>) captures[key] = [];
      return json({ ok: true });
    }
  }
  return new Response(null, { status: 404 });
}

const reversePattern = /^\/api\/v1\/nodes\/([^/]+)\/(config|status|report)$/;
const server = Bun.serve({
  // Event connections remain open between configuration changes.
  idleTimeout: 0,
  port: PORT,
  hostname: "0.0.0.0",
  async fetch(req) {
    const path = new URL(req.url).pathname;
    if (path.startsWith("/__test__/")) return testHook(req, path);
    if (path === "/api/v1/nodes/register") return register(req);
    const streamMatch = path.match(/^\/api\/v1\/nodes\/([^/]+)\/events$/);
    if (streamMatch) return events(req, streamMatch[1]!);
    const match = path.match(reversePattern);
    if (match) return reverseApi(req, match[1]!, match[2] as "config" | "status" | "report");
    return new Response(null, { status: 404 });
  },
  error() { return new Response("internal error", { status: 500 }); },
});

console.log(`mock-control listening on port ${server.port}`);
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => server.stop());
}
