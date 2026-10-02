import { afterAll, beforeAll, expect, test } from "bun:test";

const listener = Bun.serve({ port: 0, fetch: () => new Response() });
const port = listener.port!; listener.stop();
const base = `http://127.0.0.1:${port}`;
let proc: ReturnType<typeof Bun.spawn>;
let output: Promise<string>;
async function request(path: string, method = "GET", body?: unknown, bearer?: string) {
  return fetch(base + path, { method, headers: { "content-type": "application/json", ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
}
beforeAll(async () => {
  proc = Bun.spawn(["bun", import.meta.dir + "/server.ts"], { env: { ...process.env, PORT: String(port) }, stdout: "pipe", stderr: "inherit" });
  output = new Response(proc.stdout).text();
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline) {
    try { if ((await request("/__test__/health")).ok) return; } catch {}
    await Bun.sleep(20);
  }
  throw new Error("mock server did not start");
});
afterAll(async () => { proc.kill(); await proc.exited; await output; });

test("mock accepts contract envelopes and rejects removed fields", async () => {
  expect((await request("/__test__/snapshot", "PUT", { mode: "merge", users: [] })).status).toBe(500);
  expect((await request("/__test__/snapshot", "PUT", { kind: "reset", cursor: "bad" })).status).toBe(500);
  expect((await request("/__test__/snapshot", "PUT", { kind: "noop" })).status).toBe(200);
});
test("mock authenticates, validates section digests and rejects exactly one report", async () => {
  const bootstrap = await (await request("/__test__/bootstrap", "POST", { node_id: "node-unit" })).json() as { bootstrap_token: string };
  const registered = await fetch(base + "/api/v1/nodes/register", { method: "POST", headers: { "content-type": "application/json", "x-nsp-bootstrap-token": bootstrap.bootstrap_token }, body: JSON.stringify({ service: { public_host: "node.invalid", capabilities: [] } }) });
  const { bearer } = await registered.json() as { bearer: string };
  expect((await request("/api/v1/nodes/node-unit/config", "POST", { state: {} }, bearer)).status).toBe(500);
  const hash = "0".repeat(64);
  expect((await request("/api/v1/nodes/node-unit/config", "POST", { state: { users_hash: hash, settings_hash: hash, firewall_hash: hash } }, bearer)).status).toBe(200);
  await request("/__test__/transport", "PUT", { reject_reports: 1 });
  const report = { cursor: "opaque", outcomes: [{ section: "user", user_id: "example", result: "completed" }] };
  expect((await request("/api/v1/nodes/node-unit/report", "POST", report, bearer)).status).toBe(503);
  expect((await request("/api/v1/nodes/node-unit/report", "POST", report, bearer)).status).toBe(204);
});

test("report rejection selects the scripted cursor despite older pending reports", async () => {
  const bootstrap = await (await request("/__test__/bootstrap", "POST", { node_id: "node-correlated" })).json() as { bootstrap_token: string };
  const registered = await fetch(base + "/api/v1/nodes/register", { method: "POST", headers: { "content-type": "application/json", "x-nsp-bootstrap-token": bootstrap.bootstrap_token }, body: JSON.stringify({ service: { public_host: "node.invalid", capabilities: [] } }) });
  const { bearer } = await registered.json() as { bearer: string };
  await request("/__test__/transport", "PUT", { reject_reports: 1, reject_report_cursor: "selected" });
  const report = (cursor: string) => ({ cursor, outcomes: [{ section: "user", user_id: "example", result: "completed" }] });
  expect((await request("/api/v1/nodes/node-correlated/report", "POST", report("older"), bearer)).status).toBe(204);
  expect((await request("/api/v1/nodes/node-correlated/report", "POST", report("selected"), bearer)).status).toBe(503);
  expect((await request("/api/v1/nodes/node-correlated/report", "POST", report("selected"), bearer)).status).toBe(204);
});

test("authenticated stream announces, emits, stalls, drops and rejects", async () => {
  const bootstrap = await (await request("/__test__/bootstrap", "POST", { node_id: "node-stream" })).json() as { bootstrap_token: string };
  const registered = await fetch(base + "/api/v1/nodes/register", { method: "POST", headers: { "content-type": "application/json", "x-nsp-bootstrap-token": bootstrap.bootstrap_token }, body: JSON.stringify({ service: { public_host: "node.invalid", capabilities: [] } }) });
  const { bearer } = await registered.json() as { bearer: string };
  const path = "/api/v1/nodes/node-stream/events";
  expect((await request(path)).status).toBe(401);
  await request("/__test__/snapshot", "PUT", { kind: "delta", cursor: "initial", delete: [] });
  const before = await (await request("/__test__/events")).json() as { connections: number; generation: number };
  expect(before.connections).toBe(0);
  const abort = new AbortController();
  const response = await fetch(base + path, { headers: { authorization: `Bearer ${bearer}` }, signal: abort.signal });
  try {
    expect(response.status).toBe(200);
    const connected = await (await request("/__test__/events")).json() as { connections: number; generation: number };
    expect(connected.connections).toBe(1);
    expect(connected.generation).toBe(before.generation + 1);
    expect(response.headers.get("content-type")).toBe("text/event-stream");
    const reader = response.body!.getReader();
    const read = async () => new TextDecoder().decode((await reader.read()).value);
    expect(await read()).toBe('event: config_changed\ndata: {"cursor":"initial"}\n\n');
    await request("/__test__/events", "PUT", { stall: true });
    await request("/__test__/snapshot", "PUT", { kind: "delta", cursor: "stalled", delete: [] });
    await request("/__test__/events", "PUT", { stall: false, emit: "explicit" });
    expect(await read()).toBe('event: config_changed\ndata: {"cursor":"explicit"}\n\n');
    await request("/__test__/events", "PUT", { drop: true, reject: 401 });
    expect((await reader.read()).done).toBe(true);
    expect((await request(path, "GET", undefined, bearer)).status).toBe(401);
    await request("/__test__/events", "PUT", { reject: 0 });
    const reconnected = await fetch(base + path, { headers: { authorization: `Bearer ${bearer}` }, signal: abort.signal });
    const readerAgain = reconnected.body!.getReader();
    expect(new TextDecoder().decode((await readerAgain.read()).value)).toBe('event: config_changed\ndata: {"cursor":"stalled"}\n\n');
    const current = await (await request("/__test__/events")).json() as { connections: number; generation: number };
    expect(current.connections).toBe(1);
    expect(current.generation).toBe(connected.generation + 1);
    expect((await (await request("/__test__/captures")).json() as { config: unknown[] }).config.length).toBeGreaterThan(0);
    await readerAgain.cancel();
  } finally { abort.abort(); }
}, 5_000);
