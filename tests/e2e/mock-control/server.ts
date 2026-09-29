#!/usr/bin/env bun
// Private control-center fixture with per-node, single-use bootstrap tokens.

const PORT = Number(Bun.env.PORT ?? 9090);

type Capture = { at: number; node_id: string; body: unknown };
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
let scriptedSnapshot: Record<string, unknown> = {};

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
  const body = await req.json();
  captures[kind].push({ at: Date.now(), node_id: nodeId, body });
  return kind === "config" ? json(scriptedSnapshot) : new Response(null, { status: 204 });
}

async function testHook(req: Request, path: string): Promise<Response> {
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
      scriptedSnapshot = await req.json() as Record<string, unknown>;
      return json({ ok: true });
    }
    if (req.method === "GET") return json(scriptedSnapshot);
    if (req.method === "DELETE") {
      scriptedSnapshot = {};
      return json({ ok: true });
    }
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
  port: PORT,
  hostname: "0.0.0.0",
  async fetch(req) {
    const path = new URL(req.url).pathname;
    if (path.startsWith("/__test__/")) return testHook(req, path);
    if (path === "/api/v1/nodes/register") return register(req);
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
