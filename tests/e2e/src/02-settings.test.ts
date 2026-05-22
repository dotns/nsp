// PHASE: 02-settings; OWNER: initial-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 2 — settings round-trip + audit log.
//
// Self-contained. Snapshots the original settings (domain +
// wg_subnet + ss_listen_port) at the start, mutates them, and
// restores at the end so neighbouring phases see a stable shape.
// No peers are created — the wg_subnet flip needs an empty subnet,
// and we only run when no peers are present (alphabetical CMD
// ordering enforces this in practice; if a leftover peer is around
// the flip will 409 and the test fails loudly rather than silently
// corrupting settings).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { connect } from "node:net";

import type { Client } from "./lib/client.ts";
import { bootstrapClient, env } from "./lib/setup.ts";
import type {
  Settings,
  SsDetail,
  SsEnableResponse,
  SsStatus,
  User,
  WgStatus,
} from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

let client: Client;
let originalDomain: string | null = null;
let originalSubnet: string | null = null;
let originalSsPort = 0;

beforeAll(async () => {
  client = await bootstrapClient();
  const initial = await client.ok<Settings>("GET", "/api/settings");
  originalDomain = initial.domain ?? null;
  originalSubnet = initial.wg_subnet ?? null;
  originalSsPort = initial.ss_listen_port;
});

afterAll(async () => {
  if (!client) return;
  // Restore — best-effort. If the test failed mid-flight we still
  // want the next phase to run against a sane configuration.
  if (originalDomain !== null) {
    await client.status("PATCH", "/api/settings", { domain: originalDomain });
  }
  if (originalSubnet !== null) {
    await client.status("PATCH", "/api/settings", { wg_subnet: originalSubnet });
  }
  if (originalSsPort > 0) {
    await client.status("PATCH", "/api/settings", {
      ss_listen_port: originalSsPort,
    });
  }
});

/**
 * Probe a TCP listener. Returns `true` when the three-way handshake
 * completes within `timeoutMs`, `false` otherwise. Used to test that
 * the SS driver actually bound a fresh port after a settings patch —
 * the listener-swap is async and lands a few hundred ms after the
 * 200 response.
 */
async function tcpConnectOk(
  host: string,
  port: number,
  timeoutMs = 2_000,
): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect({ host, port });
    const finish = (ok: boolean): void => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

describe("phase 2 — settings", () => {
  test("GET /api/settings — initial state", async () => {
    const s = await client.ok<Settings>("GET", "/api/settings");
    expect(s.wg_subnet).toBe("10.99.99.0/24");
    expect(s.wg_listen_port).toBe(51820);
    expect(s.ss_listen_port).toBe(4433);
  });

  test("PATCH /api/settings — update domain", async () => {
    const s = await client.ok<Settings>("PATCH", "/api/settings", {
      domain: "e2e.example.com",
    });
    expect(s.domain).toBe("e2e.example.com");
  });

  test("PATCH wg_subnet flips and propagates to status view", async () => {
    const flipped = await client.ok<Settings>("PATCH", "/api/settings", {
      wg_subnet: "10.88.88.0/24",
    });
    expect(flipped.wg_subnet).toBe("10.88.88.0/24");
    const status = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
    expect(status.subnet).toBe("10.88.88.0/24");
  });

  test("PATCH wg_subnet — restore original", async () => {
    const restored = await client.ok<Settings>("PATCH", "/api/settings", {
      wg_subnet: "10.99.99.0/24",
    });
    expect(restored.wg_subnet).toBe("10.99.99.0/24");
  });

  test("POST /api/reload returns 204", async () => {
    const r = await client.status("POST", "/api/reload");
    expect(r.status).toBe(204);
  });

  test("POST /api/reload — drivers still healthy afterwards", async () => {
    // /api/reload re-applies the singleton settings row through every
    // driver. After it returns we should see SS, WG, and proxy still
    // running with their fields populated by the just-applied DB row
    // (subnet, listen ports, etc.). Catches regressions where the
    // reload path leaves a driver in a degraded or stopped state.
    const r = await client.status("POST", "/api/reload");
    expect(r.status).toBe(204);
    const wg = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
    expect(wg.running).toBe(true);
    expect(wg.subnet).toBe("10.99.99.0/24");
    const ss = await client.ok<SsStatus>("GET", "/api/protocol/ss/status");
    expect(ss.running).toBe(true);
  });

  test("PATCH wg_listen_port — change rejected (400)", async () => {
    // The settings handler explicitly refuses wg_listen_port changes
    // at runtime; the field is bound at process startup. Picking the
    // current port + 1 keeps the request well-formed (non-zero,
    // u16-range) so the only path that fires is the "requires
    // restart" 400 branch.
    const r = await client.status("PATCH", "/api/settings", {
      wg_listen_port: 51821,
    });
    expect(r.status).toBe(400);
  });

  test("PATCH ss_listen_port — listener swaps to the new port", async () => {
    const newPort = originalSsPort + 1;
    const patched = await client.ok<Settings>("PATCH", "/api/settings", {
      ss_listen_port: newPort,
    });
    expect(patched.ss_listen_port).toBe(newPort);

    // The SS driver coalesces listener updates behind a 500ms debounce.
    // The snapshot's `listen_port` flips synchronously when set_listen
    // runs, but the actual socket rebind happens after the swap
    // notification fires. Poll the real TCP listener — that's the
    // signal that proves the rebind landed, not the status snapshot.
    await waitUntil(
      5_000,
      async () => tcpConnectOk(env.serverHost, newPort, 500),
      { label: `TCP accept on ss_listen_port=${newPort}` },
    );

    // Old port must stop accepting connections. Wait too, because the
    // rebind closes the old socket asynchronously.
    await waitUntil(
      5_000,
      async () => !(await tcpConnectOk(env.serverHost, originalSsPort, 500)),
      { label: `TCP refused on previous ss_listen_port=${originalSsPort}` },
    );

    // Status snapshot reports the new port too. The check is a sanity
    // cross-check rather than the swap signal.
    const ssStatus = await client.ok<SsStatus>(
      "GET",
      "/api/protocol/ss/status",
    );
    expect(ssStatus.listen_port).toBe(newPort);
    expect(ssStatus.running).toBe(true);

    // Restore for the next test in this phase, then wait for the
    // reverse swap to land so subsequent tests see the steady state.
    await client.ok<Settings>("PATCH", "/api/settings", {
      ss_listen_port: originalSsPort,
    });
    await waitUntil(
      5_000,
      async () => tcpConnectOk(env.serverHost, originalSsPort, 500),
      { label: `TCP accept on ss_listen_port=${originalSsPort} after restore` },
    );
  });

  test("PATCH domain — propagates to SS URL + WG endpoint host", async () => {
    const want = "domain-swap.e2e.example.com";
    await client.ok<Settings>("PATCH", "/api/settings", { domain: want });

    // WG status surfaces `endpoint_host` directly from the in-memory
    // setting — no reconciler tick needed.
    await waitUntil(
      5_000,
      async () => {
        const s = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
        return s.endpoint_host === want;
      },
      { label: `wg.endpoint_host=${want}` },
    );

    // SS public_host is what the driver embeds in every freshly-rendered
    // SIP002 URL. Render one and check the host segment matches.
    const probeUser = await client.ok<User>("POST", "/api/users", {
      name: `domain-probe-${Date.now()}`,
    });
    try {
      const enable = await client.ok<SsEnableResponse>(
        "POST",
        `/api/users/${probeUser.id}/ss`,
      );
      // URL is ss://method:userinfo@host:port#name — host is between
      // the last `@` and the `:port`.
      const match = enable.url.match(/@([^:/]+):/);
      expect(match?.[1]).toBe(want);

      // The same domain shows up on the detail endpoint's URL.
      const detail = await client.ok<SsDetail>(
        "GET",
        `/api/users/${probeUser.id}/ss`,
      );
      expect(detail.url).toBeTruthy();
      const detailHost = detail.url?.match(/@([^:/]+):/)?.[1];
      expect(detailHost).toBe(want);
    } finally {
      await client.status("DELETE", `/api/users/${probeUser.id}/ss`);
      await client.status("DELETE", `/api/users/${probeUser.id}`);
    }
  });

  test("PATCH unknown field rejected (400 or 422)", async () => {
    // axum's Json extractor surfaces serde deserialization errors as
    // 422; deny_unknown_fields lands there rather than at the explicit
    // 400 path. Accept either.
    const r = await client.status("PATCH", "/api/settings", {
      bogus_field: 42,
    });
    expect([400, 422]).toContain(r.status);
  });

  test("GET /api/audit returns an array", async () => {
    // Shape-only on purpose: the admin API does not emit audit rows
    // (only the reverse-API control reconciler does — see control.rs
    // `AUDIT_ACTOR`). Under the default compose the log is empty, so
    // content assertions live in phase 14 where the writer is active.
    const audit = await client.ok<unknown[]>("GET", "/api/audit?limit=10");
    expect(Array.isArray(audit)).toBe(true);
  });
});
