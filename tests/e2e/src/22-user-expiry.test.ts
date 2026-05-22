// PHASE: 22-user-expiry; OWNER: user-expiry-suite; QUARANTINED: true; SINCE: pre-2026-05-22
// Phase 22 — USR-001 lightweight user expiry.
//
// What this pins:
//
//   1. The new `expires_at` field round-trips through POST /api/users
//      (create with deadline) and PATCH /api/users/:id (update + clear).
//   2. When `expires_at` has elapsed and at least one protocol flag is
//      set, the periodic expiry reconciler (`crates/nsp/src/expiry.rs`)
//      soft-disables the user by clearing every flag in a single UPDATE
//      AND dropping the user's wg_peers / proxy_credentials rows in the
//      same transaction (NSP-005). After the sweep, re-enabling WG and
//      proxy issues a *fresh* peer (different `public_key`, freshly-
//      allocated `allowed_ip`) and a *fresh* proxy `username` /
//      `password`. That confirms two things the pre-NSP-005 endpoint
//      404s could not: the wg_peers / proxy_credentials rows really were
//      deleted (not soft-flagged + reused), and PLAN-007's driver-owned
//      IPAM hand-off releases the old IP only after the live WG peer is
//      removed so the allocator does not double-book it.
//   3. Orphan-reach (NSP-007): a user whose enable flags are *already*
//      zero but whose wg_peers / proxy_credentials rows are still
//      attached — exactly the leftover state USR-001 (`3cdf370`) left
//      on main before NSP-005 (`7517d5e`) — must be picked up on the
//      next sweep tick, with the per-protocol rows actually deleted.
//   4. The action is idempotent: once the row is fully clean the
//      sweeper writes no additional audit rows on subsequent ticks
//      (also the truly-clean-row guard added by NSP-007 so the broader
//      orphan-reaching SELECT does not produce spurious audit entries).
//
// The docker-compose e2e bakes `NSP_EXPIRY_INTERVAL_SECS=1` into the
// nsp container, so the sweeper fires roughly once a second and the
// 10s waitUntil here has plenty of headroom even on a slow CI runner.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { sqliteAgainstNspDb } from "./lib/docker.ts";
import { quarantined } from "./lib/quarantine.ts";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import type {
  AuditEntry,
  ProxyEnableResponse,
  Settings,
  User,
  WgEnableResponse,
} from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

let client: Client;
let suffix: string;
const createdIds: string[] = [];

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

async function enableWg(id: string): Promise<WgEnableResponse> {
  return client.ok<WgEnableResponse>(
    "POST",
    `/api/users/${encodeURIComponent(id)}/wg`,
    {},
  );
}

async function enableProxy(id: string): Promise<ProxyEnableResponse> {
  return client.ok<ProxyEnableResponse>(
    "POST",
    `/api/users/${encodeURIComponent(id)}/proxy`,
  );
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

  test("expired user is fully torn down; re-enable issues fresh credentials", async () => {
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
    //      the user off. Per PLAN-007 the freed IPv4 returns to the
    //      in-memory IPAM only after the WG driver reconciler removes
    //      the live peer, so re-enabling WG after convergence does not
    //      double-book the address.
    const user = await createWithExpiry(`expiry-soft-${suffix}`, null);
    const wgBefore = await enableWg(user.id);
    const proxyBefore = await enableProxy(user.id);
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

    // Push the deadline back into the future and re-enable both
    // protocols. The 404 above doesn't prove the underlying rows
    // were really deleted (the per-protocol GET handlers also 404
    // when `*_enabled = false`); the proof is that re-enabling
    // returns *fresh* material rather than handing back the
    // pre-expiry blob:
    //
    //   - new wg public_key (the old peer row was deleted, so a new
    //     keypair is minted);
    //   - new wg allowed_ip is allowed to differ but must be a real
    //     freshly-allocated address — at the very least the IPAM
    //     must accept the request without complaining about the IP
    //     it freed after the driver reconciler removed the expired
    //     live peer. PLAN-007 makes the WG driver the IPAM owner;
    //     expiry only deletes the row and notifies reconcile.
    //   - new proxy username + password.
    const future = Math.floor(Date.now() / 1000) + 3_600;
    await patchExpiry(user.id, { expires_at: future });
    const wgAfter = await enableWg(user.id);
    const proxyAfter = await enableProxy(user.id);

    expect(wgAfter.peer.public_key).not.toBe(wgBefore.peer.public_key);
    // allowed_ip is a plain dotted-quad; we want a real address and
    // the call to have succeeded. If IPAM had leaked the freed slot
    // the enable would have either errored or handed back a value
    // we couldn't account for. The /32-bit-block parse is defensive
    // in case the future grows CIDR-formatted allowed_ip values.
    expect(typeof wgAfter.peer.allowed_ip).toBe("string");
    expect(wgAfter.peer.allowed_ip.length).toBeGreaterThan(0);
    expect(/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(wgAfter.peer.allowed_ip)).toBe(true);

    expect(proxyAfter.username).not.toBe(proxyBefore.username);
    expect(proxyAfter.password).not.toBe(proxyBefore.password);

    // Idempotency: wait a couple more ticks; no additional audit
    // rows should appear because the sweeper skips rows whose
    // flags are already all zero. (We re-enabled above, but
    // expires_at is in the future now, so the sweeper has nothing
    // to do regardless.)
    await Bun.sleep(2_500);
    const audits2 = await auditFor(user.id);
    expect(audits2.length).toBe(1);
  });

  test("orphan wg_peer + proxy_credential left over from USR-001 are reached on the next tick", async () => {
    // Reproduces the production-state leftover NSP-007 was filed
    // against. `3cdf370` (USR-001) shipped a sweeper that flipped the
    // flags but never dropped the per-protocol rows; `7517d5e`
    // (NSP-005) added the DELETEs but kept the candidate SELECT
    // gated on `(ss|wg|proxy)_enabled = 1`. Any row already swept
    // by the USR-001 build was unreachable until NSP-007 widened the
    // SELECT to include orphan rows.
    //
    // We simulate that state by:
    //   1. Creating a user via the API + enabling WG and proxy
    //      through the supported endpoints, so the wg_peers /
    //      proxy_credentials rows exist with all the right FK linkage.
    //   2. Reaching into the SQLite database to flip
    //      `(ss|wg|proxy)_enabled = 0` and set `expires_at` into
    //      the past — exactly the state the USR-001 sweeper left
    //      behind.
    //   3. Waiting one sweeper tick. The wg_peers /
    //      proxy_credentials rows must be gone (proves NSP-007 #1)
    //      and exactly one `user.expired` audit row must be
    //      appended (proves NSP-007 #2's audit-on-change guard).
    const user = await createWithExpiry(`expiry-orphan-${suffix}`, null);
    await enableWg(user.id);
    await enableProxy(user.id);

    const past = Math.floor(Date.now() / 1000) - 1;
    // Single SQL hop so we cannot race the sweeper between the flag
    // flip and the expires_at update.
    const escaped = user.id.replace(/'/g, "''");
    await sqliteAgainstNspDb(
      `UPDATE users SET ss_enabled = 0, wg_enabled = 0, proxy_enabled = 0,
                        expires_at = ${past} WHERE id = '${escaped}';`,
    );

    // The API treats the row as already disabled now; the per-
    // protocol blobs are still in the DB but the per-protocol GET
    // handlers gate on `*_enabled` and 404. That is the exact
    // production state the orphan-reach branch was filed for.
    const stale = await getUser(user.id);
    expect(stale.wg_enabled).toBe(false);
    expect(stale.proxy_enabled).toBe(false);

    // Wait for the next sweep tick. We can't watch the
    // `*_enabled` flags here (they were already zero pre-sweep) so
    // we watch for the audit row instead.
    const audits = await waitUntil(
      10_000,
      async () => {
        const rows = await auditFor(user.id);
        return rows.length > 0 ? rows : false;
      },
      { intervalMs: 250, label: "orphan sweep emits one audit row" },
    );
    expect(audits.length).toBe(1);
    expect(audits[0]!.actor).toBe("system");

    // The per-protocol rows must really be gone now — re-enabling
    // works (no UNIQUE-key conflict on the leftover blob) and
    // returns fresh material.
    const future = Math.floor(Date.now() / 1000) + 3_600;
    await patchExpiry(user.id, { expires_at: future });
    const wgAfter = await enableWg(user.id);
    const proxyAfter = await enableProxy(user.id);
    expect(typeof wgAfter.peer.public_key).toBe("string");
    expect(wgAfter.peer.public_key.length).toBeGreaterThan(0);
    expect(typeof proxyAfter.username).toBe("string");
    expect(proxyAfter.username.length).toBeGreaterThan(0);

    // No further audit rows now that the user is truly clean and
    // protected by a future deadline.
    await Bun.sleep(2_500);
    const afterIdle = await auditFor(user.id);
    expect(afterIdle.length).toBe(1);
  });

  const Q_RECONCILE = quarantined("22-user-expiry", "expiry notifies WG reconcile before the freed IP can be reused");
  test.skipIf(Q_RECONCILE.skip)(Q_RECONCILE.displayName, async () => {
    // PLAN-007 regression guard. Expiry now only deletes the wg_peers
    // row and notifies reconcile; the WG driver removes the orphan
    // live peer and releases IPAM in one critical section. We shrink
    // the wg_subnet to a `/30` so the freed IP is the ONLY option for
    // the next enable. A premature IPAM release would surface as a
    // duplicate-`allowed_ip` backend failure; a missing release would
    // leave the enable exhausted until the test times out.
    const settings = await client.ok<Settings>("GET", "/api/settings");
    const originalSubnet = settings.wg_subnet;

    // Any wg-enabled user from earlier phases would block the
    // subnet shrink with a 409 (peers fall outside the new range).
    // Disable their WG, then restore it after the test so the suite
    // stays clean for any tail phases.
    const everyone = await client.ok<User[]>("GET", "/api/users");
    const previouslyEnabled = everyone
      .filter((u) => u.wg_enabled && !createdIds.includes(u.id))
      .map((u) => u.id);
    for (const id of previouslyEnabled) {
      await client.status("DELETE", `/api/users/${encodeURIComponent(id)}/wg`);
    }

    try {
      await client.ok<Settings>("PATCH", "/api/settings", {
        wg_subnet: "10.222.0.0/30",
      });

      const userA = await createWithExpiry(`expiry-race-a-${suffix}`, null);
      const userB = await createWithExpiry(`expiry-race-b-${suffix}`, null);

      // userA takes the only usable /30 slot. /30 → .0 net, .1
      // server, .2 single peer, .3 broadcast.
      const wgA = await enableWg(userA.id);
      const aIp = wgA.peer.allowed_ip;
      expect(/^10\.222\.0\.2(\/32)?$/.test(aIp)).toBe(true);

      // userB must hit Ipam(Exhausted) until userA's slot frees up.
      const blocked = await client.status(
        "POST",
        `/api/users/${encodeURIComponent(userB.id)}/wg`,
        {},
      );
      expect(blocked.status).toBeGreaterThanOrEqual(400);

      // Expire userA. The sweeper (NSP_EXPIRY_INTERVAL_SECS=1) runs
      // every second, deletes A's wg_peers row, and wakes the driver
      // reconciler. Reconcile then removes A's live peer and releases
      // the IPAM slot.
      const past = Math.floor(Date.now() / 1000) - 1;
      await patchExpiry(userA.id, { expires_at: past });
      await waitUntil(
        10_000,
        async () => {
          const next = await getUser(userA.id);
          return next.wg_enabled === false ? next : false;
        },
        { intervalMs: 250, label: "userA wg_enabled cleared by expiry sweeper" },
      );

      // The post-sweep enable for userB must eventually (i) succeed
      // and (ii) hand back exactly the IP userA just lost. Retrying
      // here is intentional: there is a valid short interval after
      // expiry commits but before the notified reconcile tick has
      // released IPAM, and that interval must fail closed with IPAM
      // exhaustion rather than handing out a live backend IP.
      const wgB = await waitUntil(
        10_000,
        async () => {
          const res = await client.status<WgEnableResponse>(
            "POST",
            `/api/users/${encodeURIComponent(userB.id)}/wg`,
            {},
          );
          return res.status >= 200 && res.status < 300 ? res.body : false;
        },
        { intervalMs: 250, label: "userB WG enable after reconcile releases IPAM" },
      );
      expect(wgB.peer.allowed_ip).toBe(aIp);
      expect(wgB.peer.public_key).not.toBe(wgA.peer.public_key);
    } finally {
      // Best-effort restore: drop our test users' WG so the next
      // subnet flip-back doesn't 409. Then put the operator's
      // configured subnet back.
      for (const id of createdIds) {
        await client.status(
          "DELETE",
          `/api/users/${encodeURIComponent(id)}/wg`,
        );
      }
      if (originalSubnet) {
        await client.status("PATCH", "/api/settings", {
          wg_subnet: originalSubnet,
        });
      }
      for (const id of previouslyEnabled) {
        await client.status(
          "POST",
          `/api/users/${encodeURIComponent(id)}/wg`,
          {},
        );
      }
    }
  });
});
