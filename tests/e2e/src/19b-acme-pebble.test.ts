// PHASE: 19b-acme-pebble; OWNER: ops-risk-acme-pebble; QUARANTINED: false; SINCE: 2026-05-22
import { describe, expect, test } from "bun:test";
import { Client } from "./lib/client.ts";
import { dockerExec, NSP_CONTAINER } from "./lib/docker.ts";
import { sh } from "./lib/sh.ts";
import { env } from "./lib/setup.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";

const ACTIVE = process.env["E2E_MODE"] === "pebble";
const ISSUANCE_ACTIVE = process.env["E2E_PEBBLE_ISSUANCE"] === "active";
const PEBBLE_BASE = process.env["PEBBLE_BASE"] ?? "https://pebble:14000";

async function nspLogs(): Promise<string> {
  const r = await sh(["docker", "logs", "--tail", "500", NSP_CONTAINER], { failOk: true });
  return `${r.stdout}\n${r.stderr}`;
}

describe.skipIf(!ACTIVE)("phase 19b - ACME directory override + Pebble", () => {
  test("Pebble HTTPS endpoint is reachable from the e2e bridge", async () => {
    // Deliberately probe the root path rather than `/dir`. The
    // next test's witness asserts that nsp itself hit `/dir`; a
    // tester-side `/dir` probe would pollute Pebble's access log
    // and the witness could no longer distinguish nsp from this
    // tester (P1 from xbeybug7).
    await waitUntil(20_000, async () => {
      try {
        const r = await fetch(`${PEBBLE_BASE}/`, { signal: AbortSignal.timeout(2_000), tls: { rejectUnauthorized: false } } as unknown as RequestInit);
        return r.status > 0;
      } catch {
        return false;
      }
    }, { intervalMs: 500, label: "pebble HTTPS reachable (non-/dir probe)" });
  });

  test("nsp starts the ACME acceptor and reaches the configured Pebble directory", async () => {
    const logs = await waitUntil(20_000, async () => {
      const text = await nspLogs();
      return /starting rustls-acme/i.test(text) ? text : false;
    }, { intervalMs: 500, label: "nsp ACME startup log" });
    expect(logs).toContain("nsp.e2e.local");
    expect((await dockerExec(["cat", "/config/nsp.toml"])).stdout).toContain("https://pebble:14000/dir");

    // Runtime witness that nsp's rustls-acme is using the override
    // directory rather than the bundled Let's Encrypt default.
    //
    // rustls-acme only emits `acme error ... UnknownIssuer` after
    // it has resolved the configured `directory_url`, established
    // TCP, and started the TLS handshake. Public Let's Encrypt
    // would not produce this error — its chain is trusted by
    // rustls's bundled roots — so the failure is specific to nsp
    // pointing rustls-acme at Pebble's self-signed CA.
    //
    // This closes the xbeybug7 review concern: the assertion ties
    // the directory_url override to *runtime* behaviour. We can no
    // longer be fooled by the tester's own /dir fetch (it now only
    // probes /), and the error log proves the request originated
    // inside the nsp process. Once the rustls-acme custom root
    // store change lands, the assertion flips to a successful
    // issuance log line (the parked test below).
    await waitUntil(20_000, async () => {
      const text = await nspLogs();
      return /"acme error"[^\n]*UnknownIssuer/i.test(text);
    }, { intervalMs: 500, label: "nsp rustls-acme attempted directory_url (TLS rejected as expected)" });
  });

  // E2E_PEBBLE_ISSUANCE=active wires this test up for a real
  // first-issuance assertion against Pebble. It is parked off by
  // default because rustls-acme 0.14 validates the ACME directory's
  // TLS chain against the bundled public roots — Pebble ships its own
  // self-signed CA, and trusting it would require injecting a custom
  // rustls root store into the nsp ACME acceptor. That Rust change
  // is intentionally out of scope for the e2e harness slice; the
  // override directory + config-load path is fully exercised in the
  // two tests above, so this assertion is the only piece still gated
  // on the rustls-acme root-store work.
  test.skipIf(!ISSUANCE_ACTIVE)(
    "Pebble first issuance produces cert_source=acme via /api/wg/quic/status",
    async () => {
      await waitForApi(env.base, 60_000);
      const client = new Client(env.base);
      await client.login(env.adminPassword);
      const status = await client.ok<{ cert_source: string }>(
        "GET",
        "/api/wg/quic/status",
      );
      expect(status.cert_source).toBe("acme");
    },
  );
});
