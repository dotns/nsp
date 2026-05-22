// PHASE: 15-restart; OWNER: crash-recovery-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 15 — Crash-recovery / restart contract (PLAN-002 section Q).
//
// Restart the nsp container with `docker restart` and verify the
// user-visible contract is intact: users, peers, iptables rules,
// audit log all survive; the reconciler reattaches the SS / WG
// drivers within a short budget; an in-flight TCP connection to the
// Shadowsocks port gets a clean close rather than hanging.
//
// Self-contained: creates one user with WG + SS enabled and one
// user-rule on iptables before restart, deletes them in afterAll.
// Restart cycles use `waitUntil(healthz)` — no fixed sleeps.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { connect } from "node:net";

import type { Client } from "./lib/client.ts";
import { dockerRestart } from "./lib/docker.ts";
import { ssRunningIs, wgRunningIs } from "./lib/predicates.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type {
  AuditEntry,
  IptablesRule,
  SsEnableResponse,
  User,
  WgEnableResponse,
  WgPeerDto,
} from "./lib/types.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";

// Budget for the reconciler to reattach SS + WG drivers after the
// container comes back. PLAN-002 section Q specifies 5s; doubled to
// 10s here to cover slow CI runners (kernel WG bring-up dominates).
const RECONCILE_BUDGET_MS = 10_000;

let client: Client;
let suffix: string;
let userId = "";
let peerId = "";
let peerPubkey = "";
let allowedIp = "";
let ruleId = "";
let ruleDport = 0;

beforeAll(async () => {
  client = await bootstrapClient();
  suffix = uniqueSuffix();
  // Seed: one user with WG + SS enabled.
  const user = await client.ok<User>("POST", "/api/users", {
    name: `restart-${suffix}`,
  });
  userId = user.id;
  const wg = await client.ok<WgEnableResponse>(
    "POST",
    `/api/users/${userId}/wg`,
    {},
  );
  peerId = wg.peer.id;
  peerPubkey = wg.peer.public_key;
  allowedIp = wg.peer.allowed_ip;
  await client.ok<SsEnableResponse>("POST", `/api/users/${userId}/ss`);
  // Seed: one user iptables rule on an ephemeral port keyed to the
  // run suffix so concurrent retries cannot collide.
  ruleDport = 30000 + (parseInt(suffix.slice(0, 4), 16) % 1000);
  const rule = await client.ok<IptablesRule>("POST", "/api/iptables", {
    table: "filter",
    chain: "INPUT",
    spec: `-p tcp --dport ${ruleDport} -j ACCEPT`,
    comment: "phase-15",
  });
  ruleId = rule.id;
});

afterAll(async () => {
  if (!client) return;
  if (ruleId) {
    await client.status("DELETE", `/api/iptables/${ruleId}`);
  }
  if (userId) {
    await client.status("DELETE", `/api/users/${userId}/ss`);
    await client.status("DELETE", `/api/users/${userId}`);
  }
});

describe("phase 15 — restart / crash-recovery", () => {
  test("docker restart nsp; API healthz returns within budget", async () => {
    await dockerRestart();
    // Healthz waiter polls until the new process binds the port.
    await waitForApi(env.base, 30_000);
    // Re-auth: the JWT secret survives restart (sealed in
    // server_config), but the client's token may have been issued
    // against a stale `token_generation` only if rotation ran. None
    // ran in this phase, so the old token MUST still be accepted.
    const me = await client.status("GET", "/api/me");
    expect(me.status).toBe(200);
  });

  test("users table preserved across restart", async () => {
    const users = await client.ok<User[]>("GET", "/api/users");
    const found = users.find((u) => u.id === userId);
    expect(found?.name).toBe(`restart-${suffix}`);
  });

  test("wg peer row preserved with same public_key + allowed_ip", async () => {
    const peer = await client.ok<WgPeerDto>(
      "GET",
      `/api/users/${userId}/wg`,
    );
    expect(peer.id).toBe(peerId);
    expect(peer.public_key).toBe(peerPubkey);
    expect(peer.allowed_ip).toBe(allowedIp);
  });

  test("iptables user rule preserved across restart", async () => {
    const rules = await client.ok<IptablesRule[]>(
      "GET",
      "/api/iptables?source=user",
    );
    const found = rules.find((r) => r.id === ruleId);
    expect(found).toBeDefined();
    expect(found?.spec).toContain(`--dport ${ruleDport}`);
  });

  test("audit log table preserved across restart", async () => {
    // PLAN-002 section J pins "local API actions do NOT write
    // audit". In default mode the audit table starts empty and
    // nothing in this run has populated it, so the assertion here
    // is simply that the endpoint still serves an array post-restart
    // — i.e. the table itself was not torn down or corrupted.
    const log = await client.ok<AuditEntry[]>(
      "GET",
      "/api/audit?limit=10",
    );
    expect(Array.isArray(log)).toBe(true);
  });

  test("reconciler reattaches SS + WG drivers within budget", async () => {
    // After restart the boot sequence re-spawns each driver; the
    // status endpoints flip back to `running: true` once the
    // reconciler has had one tick to apply persisted users into the
    // freshly started drivers. The wgRunningIs / ssRunningIs
    // predicates poll the per-driver status routes.
    await waitUntil(RECONCILE_BUDGET_MS, ssRunningIs(client, true), {
      label: "ss.running=true post-restart",
    });
    await waitUntil(RECONCILE_BUDGET_MS, wgRunningIs(client, true), {
      label: "wg.running=true post-restart",
    });
    // Peer count reflects the persisted seed user — the reconciler
    // re-installed the peer into the kernel module after WG started.
    await waitUntil(
      RECONCILE_BUDGET_MS,
      async () => {
        const peer = await client.ok<WgPeerDto>(
          "GET",
          `/api/users/${userId}/wg`,
        );
        return peer.allowed_ip === allowedIp;
      },
      { label: "wg peer reattached" },
    );
  });

  test("in-flight TCP to SS port is closed cleanly on restart", async () => {
    // Open a raw TCP connection to the SS listener. We deliberately
    // do NOT send any SS handshake bytes — the driver parks the
    // socket waiting for the client to identify itself. When the
    // container is restarted the listener shuts down, the kernel
    // emits FIN/RST, and node's `net.Socket` resolves the
    // `close`/`end` event with no payload. The contract pinned
    // here is just "the connection is not leaked into a zombie
    // task" — the socket sees a close inside the restart budget.
    const ssHost = process.env["NSP_SERVER_HOST"] ?? "nsp";
    const ssPort = 4433;
    const sock = connect({ host: ssHost, port: ssPort });
    const connected = new Promise<void>((resolve, reject) => {
      sock.once("connect", () => resolve());
      sock.once("error", reject);
    });
    await connected;
    const closed = new Promise<"close" | "end">((resolve) => {
      sock.once("end", () => resolve("end"));
      sock.once("close", () => resolve("close"));
    });

    await dockerRestart();
    // Race close detection against an explicit timer so the test
    // fails with a clear message if the socket somehow stays alive.
    const verdict = await Promise.race([
      closed,
      new Promise<"timeout">((resolve) =>
        setTimeout(() => resolve("timeout"), RECONCILE_BUDGET_MS),
      ),
    ]);
    sock.destroy();
    expect(verdict).not.toBe("timeout");

    // Bring the API back so afterAll can run its cleanup.
    await waitForApi(env.base, 30_000);
    await waitUntil(RECONCILE_BUDGET_MS, ssRunningIs(client, true), {
      label: "ss.running=true after second restart",
    });
  });
});
