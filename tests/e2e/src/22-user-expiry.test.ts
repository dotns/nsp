// Phase 22 — USR-001 lightweight user expiry.
//
// What this pins:
//
//   1. The new `expires_at` field round-trips through POST /api/users
//      (create with deadline) and PATCH /api/users/:id (update + clear).
//   2. When `expires_at` has elapsed and at least one protocol flag is
//      set, the periodic expiry reconciler (`crates/nsp/src/expiry.rs`)
//      soft-disables the user by clearing every flag in a single UPDATE
//      and writes exactly one `user.expired` audit row.
//   3. The action is idempotent — once the row is fully disabled the
//      sweeper writes no additional audit rows on subsequent ticks.
//
// The docker-compose e2e bakes `NSP_EXPIRY_INTERVAL_SECS=1` into the
// nsp container, so the sweeper fires roughly once a second and the
// 10s waitUntil here has plenty of headroom even on a slow CI runner.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import type { AuditEntry, User } from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

let client: Client;
let suffix: string;
let createdIds: string[] = [];

beforeAll(async () => {
  client = await bootstrapClient();
  suffix = uniqueSuffix();
});

afterAll(async () => {
  for (const id of createdIds) {
    await client.request("DELETE", `/api/users/${encodeURIComponent(id)}`);
  }
});

async function createWithExpiry(name: string, expiresAt: number | null): Promise<User> {
  const user = await client.ok<User>("POST", "/api/users", {
    name,
    expires_at: expiresAt,
  });
  createdIds.push(user.id);
  return user;
}

async function patchExpiry(id: string, body: Record<string, unknown>): Promise<User> {
  return client.ok<User>("PATCH", `/api/users/${encodeURIComponent(id)}`, body);
}

async function getUser(id: string): Promise<User> {
  return client.ok<User>("GET", `/api/users/${encodeURIComponent(id)}`);
}

async function auditFor(target: string): Promise<AuditEntry[]> {
  const rows = await client.ok<AuditEntry[]>("GET", "/api/audit?limit=500");
  return rows.filter((r) => r.target === target && r.action === "user.expired");
}

describe("phase 22 — user expiry", () => {
  test("create with expires_at round-trips through GET", async () => {
    const future = Math.floor(Date.now() / 1000) + 3_600;
    const user = await createWithExpiry(`expiry-future-${suffix}`, future);
    expect(user.expires_at).toBe(future);

    const fetched = await getUser(user.id);
    expect(fetched.expires_at).toBe(future);
  });

  test("PATCH clears expires_at via explicit JSON null", async () => {
    const future = Math.floor(Date.now() / 1000) + 7_200;
    const user = await createWithExpiry(`expiry-clear-${suffix}`, future);
    const cleared = await patchExpiry(user.id, { expires_at: null });
    expect(cleared.expires_at == null).toBe(true);
  });

  test("expired user gets soft-disabled and one audit row", async () => {
    // Two-step setup so the assertion is deterministic regardless of
    // sweeper tick alignment:
    //   1. Create the user with no deadline + enable WG and proxy.
    //      The sweeper has no reason to touch the row at this point,
    //      so both flags + their per-protocol rows are reliably in
    //      place afterwards.
    //   2. PATCH `expires_at` into the past. From here the sweeper
    //      sees the row on its next tick and (per NSP-005) clears
    //      every flag AND drops the WG peer + proxy credential row
    //      so the drivers — which scan wg_peers / proxy_credentials
    //      directly without joining users.*_enabled — actually cut
    //      the user off.
    const user = await createWithExpiry(`expiry-soft-${suffix}`, null);
    await client.ok("POST", `/api/users/${encodeURIComponent(user.id)}/wg`, {});
    await client.ok("POST", `/api/users/${encodeURIComponent(user.id)}/proxy`);
    let row = await getUser(user.id);
    expect(row.wg_enabled).toBe(true);
    expect(row.proxy_enabled).toBe(true);

    const past = Math.floor(Date.now() / 1000) - 1;
    await patchExpiry(user.id, { expires_at: past });

    // Sweeper fires roughly every second (NSP_EXPIRY_INTERVAL_SECS=1).
    row = await waitUntil(
      10_000,
      async () => {
        const next = await getUser(user.id);
        return next.proxy_enabled === false && next.wg_enabled === false
          ? next
          : false;
      },
      { intervalMs: 250, label: "wg/proxy flags cleared by expiry sweeper" },
    );
    expect(row.ss_enabled).toBe(false);
    expect(row.wg_enabled).toBe(false);
    expect(row.proxy_enabled).toBe(false);
    expect(row.expires_at).toBe(past);

    // Beyond the flag flip, the per-protocol detail endpoints must
    // 404: the wg_peers and proxy_credentials rows are gone, which
    // is what actually severs the data plane. Pre-NSP-005 these
    // endpoints kept returning the live blob even after expiry,
    // because their drivers read those tables directly.
    const wgDetail = await client.status(
      "GET",
      `/api/users/${encodeURIComponent(user.id)}/wg`,
    );
    expect(wgDetail.status).toBe(404);
    const proxyDetail = await client.status(
      "GET",
      `/api/users/${encodeURIComponent(user.id)}/proxy`,
    );
    expect(proxyDetail.status).toBe(404);

    // Exactly one audit row written.
    const audits = await auditFor(user.id);
    expect(audits.length).toBe(1);
    expect(audits[0]!.actor).toBe("system");
    expect(audits[0]!.action).toBe("user.expired");

    // Idempotency: wait a couple more ticks; no additional audit
    // rows should appear because the sweeper skips rows whose
    // flags are already all zero.
    await Bun.sleep(2_500);
    const audits2 = await auditFor(user.id);
    expect(audits2.length).toBe(1);
  });
});
