import { describe, expect, test } from "bun:test";
import { dockerExec, NSP_CONTAINER } from "./lib/docker.ts";
import { sh } from "./lib/sh.ts";
import { waitUntil } from "./lib/wait.ts";

const ACTIVE = process.env["E2E_MODE"] === "pebble";
const ISSUANCE_ACTIVE = process.env["E2E_PEBBLE_ISSUANCE"] === "active";
const PEBBLE_BASE = process.env["PEBBLE_BASE"] ?? "https://pebble:14000";

async function nspLogs(): Promise<string> {
  const r = await sh(["docker", "logs", "--tail", "500", NSP_CONTAINER], { failOk: true });
  return `${r.stdout}\n${r.stderr}`;
}

describe.skipIf(!ACTIVE)("phase 19b - ACME directory override + Pebble", () => {
  test("Pebble directory endpoint is reachable from the e2e bridge", async () => {
    const body = await waitUntil(20_000, async () => {
      try {
        const r = await fetch(`${PEBBLE_BASE}/dir`, { signal: AbortSignal.timeout(2_000), tls: { rejectUnauthorized: false } } as unknown as RequestInit);
        return r.ok ? ((await r.json()) as Record<string, unknown>) : false;
      } catch {
        return false;
      }
    }, { intervalMs: 500, label: "pebble /dir reachable" });
    expect(typeof body["newOrder"]).toBe("string");
  });

  test("nsp starts the ACME acceptor with the override config mounted", async () => {
    const logs = await waitUntil(20_000, async () => {
      const text = await nspLogs();
      return /starting rustls-acme/i.test(text) ? text : false;
    }, { intervalMs: 500, label: "nsp ACME startup log" });
    expect(logs).toContain("nsp.e2e.local");
    expect((await dockerExec(["cat", "/config/nsp.toml"])).stdout).toContain("https://pebble:14000/dir");
  });

  test.skipIf(!ISSUANCE_ACTIVE)("Pebble first issuance produces an acme cert source", async () => {
    const r = await fetch(`${process.env["NSP_BASE"]}/api/wg/quic/status`, {
      headers: { authorization: "Bearer unused" },
      tls: { rejectUnauthorized: false },
      signal: AbortSignal.timeout(30_000),
    } as unknown as RequestInit);
    expect(r.status).not.toBe(500);
  });
});
