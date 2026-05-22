// PHASE: 16-audit-log; OWNER: audit-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 16 — Audit log (PLAN-002 section J).
//
// Three guarantees are pinned here:
//
//   1. `GET /api/audit` clamps the `limit` query param into the
//      documented `1..500` window — limit=0 returns ≤1 row,
//      limit=1000 returns ≤500 rows.
//   2. Entries returned by the endpoint match the documented
//      shape `{id, ts, actor, action, target?, detail?}`.
//   3. **Contract pin**: local API operations do NOT write audit
//      entries. The only writer is the control client (covered in
//      phase 14). If a future change starts auditing local API
//      actions without a documented plan, this test fails.
//
// To exercise pagination and shape against an otherwise-empty
// audit table (default mode never produces audit rows), this phase
// injects a handful of synthetic rows directly via `sqlite3` on the
// nsp container's volume, then deletes them at the end.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { sqliteAgainstNspDb } from "./lib/docker.ts";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import type { AuditEntry, User } from "./lib/types.ts";

const ACTOR_TAG = "phase-16";

let client: Client;
let suffix: string;
let injectedRows = 0;

beforeAll(async () => {
  client = await bootstrapClient();
  suffix = uniqueSuffix();
  // Inject five synthetic audit rows with predictable actor /
  // action. ORDER BY ts DESC, id DESC is what the API uses, so
  // monotonically-increasing ts keeps assertions easy.
  const sql = [
    "BEGIN;",
    "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES (1700000001, 'phase-16', 'noop', NULL, NULL);",
    "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES (1700000002, 'phase-16', 'pin', 'tgt-a', NULL);",
    "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES (1700000003, 'phase-16', 'pin', 'tgt-b', 'with detail');",
    "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES (1700000004, 'phase-16', 'pin', NULL, 'detail only');",
    "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES (1700000005, 'phase-16', 'pin', 'tgt-c', 'final');",
    "COMMIT;",
  ].join("\n");
  await sqliteAgainstNspDb(sql);
  injectedRows = 5;
});

afterAll(async () => {
  if (injectedRows > 0) {
    await sqliteAgainstNspDb(
      `DELETE FROM audit_log WHERE actor = '${ACTOR_TAG}';`,
      { failOk: true },
    );
  }
});

async function fetchAudit(limit: number): Promise<AuditEntry[]> {
  return client.ok<AuditEntry[]>("GET", `/api/audit?limit=${limit}`);
}

async function countOurs(): Promise<number> {
  const rows = await fetchAudit(500);
  return rows.filter((r) => r.actor === ACTOR_TAG).length;
}

describe("phase 16 — audit log", () => {
  test("GET /api/audit returns an array (default mode steady state)", async () => {
    const rows = await fetchAudit(50);
    expect(Array.isArray(rows)).toBe(true);
  });

  test("entry shape: id+ts+actor+action present; target/detail optional", async () => {
    const rows = await fetchAudit(500);
    expect(rows.length).toBeGreaterThanOrEqual(injectedRows);
    const mine = rows.filter((r) => r.actor === ACTOR_TAG);
    expect(mine.length).toBe(injectedRows);
    for (const entry of mine) {
      // Required fields.
      const e = entry as unknown as Record<string, unknown>;
      expect(typeof e["id"]).toBe("number");
      expect(typeof e["ts"]).toBe("number");
      expect(typeof e["actor"]).toBe("string");
      expect(typeof e["action"]).toBe("string");
      expect(e["actor"]).toBe(ACTOR_TAG);
      // Optional fields: must be either string or absent/null.
      if ("target" in e && e["target"] !== null) {
        expect(typeof e["target"]).toBe("string");
      }
      if ("detail" in e && e["detail"] !== null) {
        expect(typeof e["detail"]).toBe("string");
      }
    }
  });

  test("limit clamped at upper bound (1000 → at most 500)", async () => {
    const rows = await fetchAudit(1000);
    expect(rows.length).toBeLessThanOrEqual(500);
  });

  test("limit clamped at lower bound (0 → at least 1 row when table non-empty)", async () => {
    // Clamp floor is 1; with 5 rows seeded we must get exactly one
    // row back when the caller passes limit=0.
    const rows = await fetchAudit(0);
    expect(rows.length).toBe(1);
  });

  test("limit honors mid-range values (limit=2 → exactly 2 rows)", async () => {
    const rows = await fetchAudit(2);
    expect(rows.length).toBe(2);
  });

  test("ordering: rows sorted by ts DESC then id DESC", async () => {
    const rows = await fetchAudit(500);
    // Pick only our injected rows so the assertion isn't perturbed
    // by anything a future phase happens to write.
    const mine = rows.filter((r) => r.actor === ACTOR_TAG) as Array<
      AuditEntry & { id: number; ts: number }
    >;
    for (let i = 1; i < mine.length; i++) {
      const prev = mine[i - 1]!;
      const curr = mine[i]!;
      expect(prev.ts).toBeGreaterThanOrEqual(curr.ts);
      if (prev.ts === curr.ts) {
        expect(prev.id).toBeGreaterThanOrEqual(curr.id);
      }
    }
  });

  test("contract: local API actions do NOT write audit entries", async () => {
    // Baseline: count rows tagged phase-16 (our injected set; no
    // local-API row should ever appear with this actor anyway).
    // We also count rows by other actors so a future regression
    // adding API auditing fails this test.
    const before = await fetchAudit(500);
    const beforeCount = before.length;

    // Exercise a representative set of local-API mutations: user
    // create, settings patch, user delete. None of these flows
    // currently calls AuditRepo::append — that is the contract.
    const user = await client.ok<User>("POST", "/api/users", {
      name: `audit-${suffix}`,
    });
    await client.ok("PATCH", "/api/settings", {
      domain: `nsp-${suffix}.example`,
    });
    // Restore the domain — phases that ran before us asserted on
    // it and may run again under retry; setting it back to a
    // benign value keeps the state stable.
    await client.ok("PATCH", "/api/settings", { domain: "nsp.e2e.local" });
    await client.status("DELETE", `/api/users/${user.id}`);

    const after = await fetchAudit(500);
    expect(after.length).toBe(beforeCount);
    // And our injected rows still exactly match the seed.
    expect(await countOurs()).toBe(injectedRows);
  });
});
