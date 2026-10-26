// PHASE: 26-wg-multi-peer; OWNER: docker-multi-peer-smoke; QUARANTINED: false; SINCE: 2026-05-22
// Phase 26 — PLAN-014 multi-peer-per-user WireGuard.
//
// Default compose, no overlay. Each sub-case has both an API witness
// (the HTTP response shape) and a container witness (`wg show wg0
// peers` inside nsp-e2e) so an API/driver divergence cannot slip
// through.
//
// Self-contained: creates `alice-mp-<suffix>` so concurrent retries
// can't collide on the unique users.name index. Captures the live
// `wg0` peer set at phase start so assertions are baseline-relative
// (an earlier phase that leaked a peer cannot flip a strict
// equality from passing to failing). Cleans up in `afterAll`.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { dockerExec } from "./lib/docker.ts";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import type { User, WgEnableResponse, WgPeerDto } from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

const WG_IF = "wg0";
const PEER_CAP = 5;

let client: Client;
let userId = "";
let suffix = "";
let baselineKeys: Set<string> = new Set();

interface WgPeerLabelled extends WgPeerDto {
  label?: string | null;
  created_at?: number;
}

async function listPeers(): Promise<WgPeerLabelled[]> {
  return client.ok<WgPeerLabelled[]>("GET", `/api/users/${userId}/wg/peers`);
}

async function addPeer(label: string): Promise<WgEnableResponse> {
  return client.ok<WgEnableResponse>(
    "POST",
    `/api/users/${userId}/wg/peers`,
    { label },
  );
}

async function wgShowPeers(): Promise<string[]> {
  const r = await dockerExec(["wg", "show", WG_IF, "peers"]);
  return r.stdout
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/** Peers on wg0 that did NOT exist before phase 26 started. */
async function wgShowMine(): Promise<string[]> {
  const live = await wgShowPeers();
  return live.filter((k) => !baselineKeys.has(k));
}

async function waitForMyPeers(
  predicate: (mine: string[]) => boolean,
  label: string,
): Promise<string[]> {
  return await waitUntil(
    15_000,
    async () => {
      const mine = await wgShowMine();
      if (predicate(mine)) return mine;
      throw new Error(`wg show wg0 (mine)=[${mine.join(",")}]`);
    },
    { intervalMs: 250, label },
  );
}

// Phase 26 witnesses the WireGuard control plane via `wg show`. The
// userspace backend installs a peer lazily, on its client's handshake, so
// `wg show` there lists only peers that have handshaked and the peers
// created here never appear. Skip the whole phase under the userspace
// backend, mirroring phase 08.
const USERSPACE_MODE = process.env["E2E_WG_BACKEND"] === "userspace";

beforeAll(async () => {
  if (USERSPACE_MODE) return;
  client = await bootstrapClient();
  suffix = uniqueSuffix();
  // wireguard-tools is installed in the production Dockerfile so `wg show`
  // is available without a runtime `apk add`.
  baselineKeys = new Set(await wgShowPeers());
  const user = await client.ok<User>("POST", "/api/users", {
    name: `alice-mp-${suffix}`,
  });
  userId = user.id;
});

afterAll(async () => {
  if (USERSPACE_MODE) return;
  if (client && userId) {
    await client.status("DELETE", `/api/users/${userId}`);
  }
});

describe.skipIf(USERSPACE_MODE)("phase 26 — WG multi-peer per user", () => {
  let phonePeerId = "";
  let laptopPeerId = "";
  let tabletPeerId = "";

  test("add three peers, list in creation order, distinct /32 + pubkeys", async () => {
    const phone = await addPeer("phone");
    const laptop = await addPeer("laptop");
    const tablet = await addPeer("tablet");

    phonePeerId = phone.peer.id;
    laptopPeerId = laptop.peer.id;
    tabletPeerId = tablet.peer.id;

    const peers = await listPeers();
    expect(peers.length).toBe(3);
    expect(peers.map((p) => p.label)).toEqual(["phone", "laptop", "tablet"]);
    expect(peers.map((p) => p.id)).toEqual([
      phonePeerId,
      laptopPeerId,
      tabletPeerId,
    ]);

    // Distinct /32 AllowedIPs.
    const ips = peers.map((p) => p.allowed_ip);
    for (const ip of ips) {
      expect(ip).toMatch(/^10\.99\.99\.\d{1,3}\/32$/);
    }
    expect(new Set(ips).size).toBe(3);

    // Distinct public_keys.
    const keys = peers.map((p) => p.public_key);
    expect(new Set(keys).size).toBe(3);

    // Wait for the wg-driver reconciler to install all three on wg0.
    const mine = await waitForMyPeers(
      (m) => keys.every((k) => m.includes(k)) && m.length === 3,
      "wg0 has all three new peer public keys",
    );
    expect(mine.length).toBe(3);
    for (const k of keys) {
      expect(mine).toContain(k);
    }
  }, 30_000);

  test("PATCH peer label round-trips and leaves other fields untouched", async () => {
    const before = await listPeers();
    const target = before.find((p) => p.id === laptopPeerId);
    expect(target).toBeDefined();
    const originalLabel = target!.label;
    expect(originalLabel).toBe("laptop");

    const newLabel = "laptop-renamed";
    const patch = await client.status(
      "PATCH",
      `/api/users/${userId}/wg/peers/${laptopPeerId}`,
      { label: newLabel },
    );
    expect(patch.status).toBe(204);

    const after = await listPeers();
    const updated = after.find((p) => p.id === laptopPeerId);
    expect(updated).toBeDefined();
    expect(updated!.label).toBe(newLabel);

    // Other fields are unchanged.
    expect(updated!.public_key).toBe(target!.public_key);
    expect(updated!.allowed_ip).toBe(target!.allowed_ip);
    expect(updated!.created_at).toBe(target!.created_at);

    // Other peers' labels are untouched.
    const others = after.filter((p) => p.id !== laptopPeerId);
    expect(others.map((p) => p.label).sort()).toEqual(["phone", "tablet"]);
  });

  test("rotate one peer — new pubkey, same /32, wg show swaps the key", async () => {
    const before = await listPeers();
    const phoneBefore = before.find((p) => p.id === phonePeerId);
    expect(phoneBefore).toBeDefined();
    const oldPubkey = phoneBefore!.public_key;
    const oldIp = phoneBefore!.allowed_ip;

    const rotated = await client.ok<WgEnableResponse>(
      "POST",
      `/api/users/${userId}/wg/peers/${phonePeerId}/rotate`,
    );
    expect(rotated.peer.id).toBe(phonePeerId);
    expect(rotated.peer.public_key).not.toBe(oldPubkey);
    expect(rotated.peer.allowed_ip).toBe(oldIp);
    const newPubkey = rotated.peer.public_key;

    // List still has three peers; rotated row carries the new key,
    // same /32, same id.
    const after = await listPeers();
    expect(after.length).toBe(3);
    const phoneAfter = after.find((p) => p.id === phonePeerId);
    expect(phoneAfter).toBeDefined();
    expect(phoneAfter!.public_key).toBe(newPubkey);
    expect(phoneAfter!.allowed_ip).toBe(oldIp);

    // Container witness: old key disappears, new key present, still
    // three peers belonging to this phase on wg0.
    const mine = await waitForMyPeers(
      (m) => m.includes(newPubkey) && !m.includes(oldPubkey) && m.length === 3,
      "wg0 rotated key swap settled",
    );
    expect(mine).toContain(newPubkey);
    expect(mine).not.toContain(oldPubkey);
    expect(mine.length).toBe(3);
  }, 30_000);

  test("delete middle peer — two remain, wg show settles to two", async () => {
    const before = await listPeers();
    const middle = before.find((p) => p.id === laptopPeerId);
    expect(middle).toBeDefined();
    const middlePubkey = middle!.public_key;

    const del = await client.status(
      "DELETE",
      `/api/users/${userId}/wg/peers/${laptopPeerId}`,
    );
    expect(del.status).toBe(204);

    const after = await listPeers();
    expect(after.length).toBe(2);
    expect(after.find((p) => p.id === laptopPeerId)).toBeUndefined();
    expect(after.map((p) => p.id).sort()).toEqual(
      [phonePeerId, tabletPeerId].sort(),
    );

    const mine = await waitForMyPeers(
      (m) => m.length === 2 && !m.includes(middlePubkey),
      "wg0 settles to two peers after middle delete",
    );
    expect(mine.length).toBe(2);
    expect(mine).not.toContain(middlePubkey);
  }, 30_000);

  test("max_peers_per_user — 6th add returns 409 wg-max-peers-exceeded cap:5", async () => {
    // After delete: 2 live peers. Add 3 more (counts 3, 4, 5) — these
    // must succeed. The 4th add in this section (would-be 6th overall)
    // hits the cap and returns 409 with the dedicated body shape.
    for (let i = 0; i < 3; i += 1) {
      await addPeer(`cap-${i}`);
    }
    const atCap = await listPeers();
    expect(atCap.length).toBe(PEER_CAP);

    // Container witness: every cap-fill peer reconciles onto wg0 before
    // the overflow attempt, so the post-409 kernel snapshot is a valid
    // "unchanged" baseline.
    const capKeys = atCap.map((p) => p.public_key);
    const sortedCapKeys = capKeys.slice().sort();
    await waitForMyPeers(
      (m) =>
        m.length === capKeys.length && capKeys.every((k) => m.includes(k)),
      "wg0 has every cap-fill peer key",
    );

    const exceeded = await client.status<{ code?: string; cap?: number }>(
      "POST",
      `/api/users/${userId}/wg/peers`,
      { label: "cap-overflow" },
    );
    expect(exceeded.status).toBe(409);
    expect(exceeded.body.code).toBe("wg-max-peers-exceeded");
    expect(exceeded.body.cap).toBe(PEER_CAP);

    // Still exactly cap peers — the failed add must not have written
    // a row.
    const stillAtCap = await listPeers();
    expect(stillAtCap.length).toBe(PEER_CAP);

    // Container witness: kernel set unchanged — no leaked slot from the
    // rejected overflow, no churn on the existing five.
    const afterMine = await wgShowMine();
    expect(afterMine.length).toBe(capKeys.length);
    expect(afterMine.slice().sort()).toEqual(sortedCapKeys);
  }, 60_000);

  test("expiry sweep removes every peer; wg show settles to zero", async () => {
    const beforePeers = await listPeers();
    const beforeKeys = beforePeers.map((p) => p.public_key);
    expect(beforeKeys.length).toBe(PEER_CAP);

    const past = Math.floor(Date.now() / 1000) - 1;
    await client.ok<User>("PATCH", `/api/users/${userId}`, {
      expires_at: past,
    });

    // API witness: the user's whole peer list empties in one sweep.
    // NSP_EXPIRY_INTERVAL_SECS=1 in docker-compose.yml, so 15s is
    // plenty of headroom.
    const sweepStart = Date.now();
    await waitUntil(
      15_000,
      async () => {
        const peers = await listPeers();
        return peers.length === 0 ? true : false;
      },
      {
        intervalMs: 250,
        label: "expiry sweep clears API peer list",
      },
    );
    const apiSettledMs = Date.now() - sweepStart;

    // User row also reports wg disabled (NSP-005: expiry clears
    // wg_enabled in the same transaction that drops wg_peers).
    const u = await client.ok<User>("GET", `/api/users/${userId}`);
    expect(u.wg_enabled).toBe(false);

    // Container witness: every previously-live key belonging to this
    // phase is gone from wg0. The driver reconciler is notified after
    // the expiry commit, so this typically catches up within one extra
    // tick. We assert mine.length === 0 (zero phase-26 peers) rather
    // than a global "wg0 has no peers" — earlier phases run their
    // afterAll cleanups before phase 26 starts, but a baseline-relative
    // check is the right contract for a multi-phase suite.
    const mine = await waitForMyPeers(
      (m) => m.length === 0,
      "wg0 settles to zero phase-26 peers after expiry sweep",
    );
    expect(mine.length).toBe(0);
    for (const k of beforeKeys) {
      expect(mine).not.toContain(k);
    }

    const totalSettledMs = Date.now() - sweepStart;
    console.log(
      `expiry sweep: API list cleared in ${apiSettledMs}ms; wg0 zeroed in ${totalSettledMs}ms`,
    );
  }, 30_000);
});
