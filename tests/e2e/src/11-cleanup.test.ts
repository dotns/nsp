// PHASE: 11-cleanup; OWNER: initial-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 11 — cleanup + cascade delete.
//
// Self-contained: provisions its own user with WG, SS, and proxy
// state enabled, then exercises the disable + cascade-delete path
// and checks that:
//   * `total_peers` returns to the baseline once WG is disabled,
//   * deleting the user removes the row,
//   * the reconciler keeps `total_peers` stable afterwards,
//   * every per-protocol detail endpoint returns 404 after the
//     parent user row is gone.
//
// API-level black-box can only assert "user lookup fails" — proving
// the cascade actually wiped each `*_credentials` row needs offline
// DB inspection, which lands with PLAN-002 phase 2 (`17-crypto`).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { wgTotalPeersIs } from "./lib/predicates.ts";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import type {
  DisableAck,
  ProxyEnableResponse,
  SsEnableResponse,
  User,
  WgEnableResponse,
  WgStatus,
} from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

let client: Client;
let baseline = 0;
let userId = "";

beforeAll(async () => {
  client = await bootstrapClient();
  // Snapshot live peer count; re-target after the cascade test.
  const status = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
  baseline = status.total_peers;

  const suffix = uniqueSuffix();
  const user = await client.ok<User>("POST", "/api/users", {
    name: `cleanup-${suffix}`,
  });
  userId = user.id;
  // Enable all three protocols so the cascade-delete test below
  // verifies every per-protocol child table is wiped, not just the
  // wg_peers row.
  await client.ok<WgEnableResponse>("POST", `/api/users/${userId}/wg`, {});
  await client.ok<SsEnableResponse>("POST", `/api/users/${userId}/ss`);
  await client.ok<ProxyEnableResponse>("POST", `/api/users/${userId}/proxy`);
});

afterAll(async () => {
  if (!client) return;
  if (userId) {
    // Idempotent: delete returns 204 even if the row was already
    // gone from a successful test run.
    await client.status("DELETE", `/api/users/${userId}`);
  }
});

describe("phase 11 — cleanup", () => {
  test("disable WG drops the peer count back to baseline", async () => {
    const ack = await client.ok<DisableAck>(
      "DELETE",
      `/api/users/${userId}/wg`,
    );
    expect(ack.pending).toBe(false);
    await waitUntil(5_000, wgTotalPeersIs(client, baseline), {
      label: `total_peers=${baseline} after disable`,
    });
  });

  test("delete user makes per-protocol detail endpoints 404", async () => {
    const targetUser = userId;
    const del = await client.status("DELETE", `/api/users/${targetUser}`);
    expect(del.status).toBe(204);
    userId = ""; // afterAll skip

    // The parent row is gone — every per-protocol detail endpoint
    // returns 404 because the user lookup fails before reaching the
    // credential table. Proves the API does not leak a residual
    // resource handle; the offline-DB check that proves the
    // `ON DELETE CASCADE` actually wiped the child rows lands in
    // PLAN-002 phase 2.
    expect(
      (await client.status("GET", `/api/users/${targetUser}`)).status,
    ).toBe(404);
    expect(
      (await client.status("GET", `/api/users/${targetUser}/ss`)).status,
    ).toBe(404);
    expect(
      (await client.status("GET", `/api/users/${targetUser}/proxy`)).status,
    ).toBe(404);
    expect(
      (await client.status("GET", `/api/users/${targetUser}/wg`)).status,
    ).toBe(404);
  });

  test("reconciler holds total_peers at baseline", async () => {
    await waitUntil(15_000, wgTotalPeersIs(client, baseline), {
      label: `total_peers=${baseline} (reconciler steady)`,
    });
  });
});
