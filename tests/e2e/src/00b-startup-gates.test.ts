// PHASE: 00b-startup-gates; OWNER: ops-risk-no-mk; QUARANTINED: false; SINCE: 2026-05-22
import { runValue } from "./lib/run-scope.ts";
import { describe, expect, test } from "bun:test";
import { Client } from "./lib/client.ts";
import { NSP_CONTAINER } from "./lib/docker.ts";
import { sh } from "./lib/sh.ts";
import { env } from "./lib/setup.ts";
import { waitForApi } from "./lib/wait.ts";

const ACTIVE = process.env["E2E_MODE"] === "no-mk";
const DEV_JWT_KEY = "nsp/dev/jwt-key/no-master/v1!!!!";
const RUN_ARGS = [
  "docker", "run", "-d", "--name", NSP_CONTAINER, "--hostname", "nsp",
  "--label", runValue("E2E_LABEL"), "--network", runValue("E2E_NETWORK"), "--ip", runValue("E2E_NSP_IP"), "--network-alias", "nsp",
  "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1",
  "-e", "NSP_ALLOW_INSECURE_NO_MASTER_KEY=true", "-e", "NSP_TLS=false",
  "-e", "NSP_LISTEN=0.0.0.0:8443", "-e", "NSP_DB=/work/data/proxy.db",
  "-e", "NSP_WORK_DIR=/work", "-e", "RUST_LOG=nsp=debug,info",
];

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function devFallbackSignature(unsignedToken: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(DEV_JWT_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(unsignedToken))));
}

async function logs(): Promise<string> {
  const r = await sh(["docker", "logs", "--tail", "200", NSP_CONTAINER], { failOk: true });
  return `${r.stdout}\n${r.stderr}`;
}

async function runInsecureNoMasterContainer(): Promise<void> {
  await sh(["docker", "rm", "-f", NSP_CONTAINER], { failOk: true });
  await sh([...RUN_ARGS, "-e", `NSP_ADMIN_PASSWORD=${env.adminPassword}`, runValue("E2E_NSP_IMAGE")]);
}

describe.skipIf(!ACTIVE)("phase 00b - missing master-key startup gates", () => {
  test("default gate exits non-zero with a clear error", async () => {
    const waited = await sh(["timeout", "5", "docker", "wait", NSP_CONTAINER], { failOk: true });
    expect(waited.code).toBe(0);
    expect(Number(waited.stdout.trim())).not.toBe(0);
    // Exact observed substring from crates/nsp/src/main.rs.
    expect(await logs()).toContain("NSP_MASTER_KEY is required");
  });

  test("explicit insecure override boots and accepts dev fallback JWTs", async () => {
    await runInsecureNoMasterContainer();
    await waitForApi(env.base, 30_000);
    expect(await logs()).toContain("data-at-rest encryption and production JWT signing are disabled");
    const client = new Client(env.base);
    const token = await client.login(env.adminPassword);
    const parts = token.split(".");
    expect(parts).toHaveLength(3);
    expect(parts[2]).toBe(await devFallbackSignature(`${parts[0]}.${parts[1]}`));
    expect((await client.ok<{ sub: string }>("GET", "/api/me")).sub).toBe("admin");
    expect((await client.ok<{ cert_source: string }>("GET", "/api/wg/quic/status")).cert_source).toBe("plain");
  });
});
