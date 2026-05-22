// PHASE: 09-metrics; OWNER: initial-suite; QUARANTINED: true; SINCE: pre-2026-05-22
// Phase 9 — /metrics endpoint: bearer-token auth + Prometheus scrape.
// Plus a tiny enable/disable cycle that exercises the
// nsp_ss_active_users gauge: the value the scrape returns must
// reflect the DB-side user count, not a frozen snapshot from boot.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { quarantined } from "./lib/quarantine.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type { SsEnableResponse, User } from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

let client: Client;
let probeUserId = "";

beforeAll(async () => {
  client = await bootstrapClient();
});

afterAll(async () => {
  if (!client) return;
  if (probeUserId) {
    await client.status("DELETE", `/api/users/${probeUserId}/ss`);
    await client.status("DELETE", `/api/users/${probeUserId}`);
  }
});

/**
 * Parse `nsp_ss_active_users <value>` out of a Prometheus scrape.
 * Returns `null` when the metric is absent (e.g. the gauge has not
 * been refreshed yet on a cold boot).
 */
function readGauge(text: string, metric: string): number | null {
  const match = text.match(new RegExp(`^${metric}(?:\\{[^}]*\\})?\\s+([0-9.eE+-]+)`, "m"));
  return match?.[1] !== undefined ? Number(match[1]) : null;
}

async function scrapeMetrics(): Promise<string> {
  const resp = await fetch(`${env.base}/metrics`, {
    headers: { Authorization: `Bearer ${env.metricsToken}` },
  });
  if (!resp.ok) {
    throw new Error(`metrics scrape failed: ${resp.status}`);
  }
  return await resp.text();
}

describe("phase 9 — /metrics", () => {
  test("GET /metrics requires auth", async () => {
    const resp = await fetch(`${env.base}/metrics`);
    expect(resp.status).toBe(401);
  });

  test("GET /metrics with bearer token returns Prometheus text", async () => {
    const text = await scrapeMetrics();
    expect(text).toMatch(/^nsp_wg_peers/m);
    expect(text).toMatch(/^nsp_http_requests_total/m);
  });

  test(
    "nsp_ss_active_users tracks enable/disable transitions",
    async () => {
      // Seed: capture the current gauge value (other phases may have
      // enabled SS users in flight). We assert deltas instead of
      // absolute counts so a parallel suite run can't corrupt the
      // signal.
      const before = readGauge(await scrapeMetrics(), "nsp_ss_active_users");
      expect(before).not.toBeNull();

      const user = await client.ok<User>("POST", "/api/users", {
        name: `metrics-ss-${uniqueSuffix()}`,
      });
      probeUserId = user.id;
      await client.ok<SsEnableResponse>("POST", `/api/users/${user.id}/ss`);

      // The gauge is refreshed by a background task at
      // `metrics.refresh_ms` (default 15s). The bump after enable
      // can therefore take up to a full refresh interval to land —
      // poll for ~20s so the assertion isn't tighter than the
      // documented cadence.
      await waitUntil(
        20_000,
        async () => {
          const v = readGauge(await scrapeMetrics(), "nsp_ss_active_users");
          return v !== null && v >= (before ?? 0) + 1;
        },
        {
          intervalMs: 500,
          label: "nsp_ss_active_users +1 after enable",
        },
      );

      await client.status("DELETE", `/api/users/${user.id}/ss`);
      await waitUntil(
        20_000,
        async () => {
          const v = readGauge(await scrapeMetrics(), "nsp_ss_active_users");
          return v !== null && v <= (before ?? 0);
        },
        {
          intervalMs: 500,
          label: "nsp_ss_active_users returns to baseline after disable",
        },
      );
    },
    50_000,
  );

  // The NSP-002 `nsp_proxy_{rx,tx}_bytes_total` assertion lives in
  // phase 13 — Prometheus counters are not emitted until the first
  // observation, and bun-test runs phase 9 before phase 13 in
  // alphabetical order, so the scrape needs to happen *after* the
  // data-plane probes in 13-proxy.test.ts have actually driven bytes
  // through the proxy.

  test("admin token round-trip — /api/me still works", async () => {
    // Sanity: the bootstrap client is healthy. Lets us catch
    // /metrics regressions that also break /api auth in the same
    // run.
    const me = await client.ok<{ sub: string }>("GET", "/api/me");
    expect(me.sub).toBe("admin");
  });

  // NSP-002 closure: WG + SS + proxy all expose per-user byte counter
  // HELP descriptions. Sample emission requires data-plane bytes
  // through each protocol; phases 5 and 13 cover that.
  const Q_HELP = quarantined("09-metrics", "NSP-002 closure: WG + SS + proxy byte counter HELP lines present");
  test.skipIf(Q_HELP.skip)(Q_HELP.displayName, async () => {
    const text = await scrapeMetrics();

    expect(text).toMatch(/^# HELP nsp_wg_rx_bytes_total /m);
    expect(text).toMatch(/^# HELP nsp_wg_tx_bytes_total /m);
    expect(text).toMatch(/^# HELP nsp_ss_rx_bytes_total /m);
    expect(text).toMatch(/^# HELP nsp_ss_tx_bytes_total /m);
    expect(text).toMatch(/^# HELP nsp_proxy_rx_bytes_total /m);
    expect(text).toMatch(/^# HELP nsp_proxy_tx_bytes_total /m);
  });
});
