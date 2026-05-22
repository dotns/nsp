// PHASE: 05-shadowsocks; OWNER: initial-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 5 — Shadowsocks lifecycle: status, enable, rotate, QR PNG,
// stop/start, disable.
//
// Self-contained: creates one user, enables SS, exercises rotate +
// QR + stop/start, disables SS, deletes the user. The stop/start
// pair restores SS to "running" before exit so neighbouring phases
// hitting `/api/protocol/ss/status` see the steady state.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { ssRunningIs } from "./lib/predicates.ts";
import { sh } from "./lib/sh.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type {
  DisableAck,
  SsDetail,
  SsEnableResponse,
  SsStatus,
  User,
} from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

/**
 * Rewrite an `ss://method:userinfo@host:port#name` URL's host so the
 * tester container can resolve it. The driver advertises whatever
 * `--ss-public-host` was configured with (e.g. `nsp.e2e.local`); inside
 * the docker-compose bridge the alias is just `nsp`.
 */
function rewriteSsUrlHost(url: string, host: string): string {
  return url.replace(/@[^:@/]+:/, `@${host}:`);
}

function ssUrlPort(url: string): number {
  const parsed = new URL(url);
  if (parsed.protocol !== "ss:" || !parsed.port) {
    throw new Error(`malformed ss URL: ${url}`);
  }
  return Number(parsed.port);
}

interface SsStatusSlot {
  port: number;
  users: string[];
}

type SsStatusWithSlots = SsStatus & {
  slots?: SsStatusSlot[];
};

function normalizedSlots(status: SsStatusWithSlots): SsStatusSlot[] {
  return (status.slots ?? [])
    .map((slot) => ({
      port: slot.port,
      users: [...slot.users].sort(),
    }))
    .sort((a, b) => a.port - b.port);
}

function pickUnusedSsPorts(status: SsStatusWithSlots): [number, number] {
  const used = new Set(normalizedSlots(status).map((slot) => slot.port));
  const ports: number[] = [];
  for (let port = 4444; port <= 4633; port += 1) {
    if (!used.has(port)) {
      ports.push(port);
    }
    if (ports.length === 2) {
      return [ports[0]!, ports[1]!];
    }
  }
  throw new Error("not enough unused SS ports in 4433-4633");
}

async function expectSsRoundTrip(ssUrl: string, localPort: number): Promise<void> {
  const rewrittenUrl = rewriteSsUrlHost(ssUrl, env.serverHost);
  let lastErr = "";
  const deadline = Date.now() + 3_000;
  let ok = false;
  while (Date.now() < deadline && !ok) {
    const proc = Bun.spawn(
      ["sslocal", "-b", `127.0.0.1:${localPort}`, "--server-url", rewrittenUrl],
      { stdout: "pipe", stderr: "pipe" },
    );
    try {
      await Bun.sleep(500);
      const r = await sh(
        [
          "curl",
          "-s",
          "--max-time",
          "5",
          "--socks5-hostname",
          `127.0.0.1:${localPort}`,
          `http://${env.serverHost}:8443/api/healthz`,
        ],
        { failOk: true },
      );
      if (r.code === 0 && r.stdout.includes('"ok":true')) {
        ok = true;
      } else {
        lastErr = `code=${r.code} stdout=${r.stdout.slice(0, 120)} stderr=${r.stderr.slice(0, 120)}`;
      }
    } finally {
      proc.kill();
      await proc.exited;
    }
    if (!ok) {
      await Bun.sleep(250);
    }
  }
  expect(ok, `sslocal round trip never succeeded; last error: ${lastErr}`).toBe(true);
}

let client: Client;
let userId = "";

beforeAll(async () => {
  client = await bootstrapClient();
  const suffix = uniqueSuffix();
  const u = await client.ok<User>("POST", "/api/users", {
    name: `ss-${suffix}`,
  });
  userId = u.id;
});

afterAll(async () => {
  if (!client) return;
  if (userId) {
    // Disable SS first, then drop the user. Disable is idempotent.
    await client.status("DELETE", `/api/users/${userId}/ss`);
    await client.status("DELETE", `/api/users/${userId}`);
  }
  // Make sure SS is running again, in case a stop test left it down.
  await client.status("POST", "/api/protocol/ss/start");
});

/**
 * Parse the userinfo half of an `ss://method:userinfo@host:port#name` URL
 * and return the two `:`-separated PSK segments as raw bytes.
 *
 * Per shadowsocks-rust's `password_to_keys`, the *trailing* segment is the
 * session/data key — for nsp's AEAD-2022 multi-user EIH that's the user's
 * iPSK — and the *leading* segment is the identity-PSK chain (the shared
 * server uPSK in our single-tier setup). Inverting that order is exactly
 * the bug commit e0e8868 fixed; this helper lets the assertion below pin
 * the wire order so a regression fails fast.
 */
function parseSsUserinfo(url: string): { leading: Buffer; trailing: Buffer } {
  const match = url.match(/^ss:\/\/([^@]+)@/);
  if (!match || match[1] === undefined) {
    throw new Error(`malformed ss URL: ${url}`);
  }
  const userinfoEnc = match[1];
  const colon = userinfoEnc.indexOf(":");
  if (colon < 0) {
    throw new Error(`no method/password separator in ss userinfo: ${userinfoEnc}`);
  }
  const pwd = decodeURIComponent(userinfoEnc.slice(colon + 1));
  const sep = pwd.indexOf(":");
  if (sep < 0) {
    throw new Error(`no uPSK:iPSK separator in ss password: ${pwd}`);
  }
  return {
    leading: Buffer.from(pwd.slice(0, sep), "base64"),
    trailing: Buffer.from(pwd.slice(sep + 1), "base64"),
  };
}

describe("phase 5 — Shadowsocks", () => {
  let enable: SsEnableResponse;
  let rotated: SsEnableResponse;

  test("GET /api/protocol/ss/status — driver running", async () => {
    const s = await client.ok<SsStatus>("GET", "/api/protocol/ss/status");
    expect(s.running).toBe(true);
  });

  test("POST /api/users/:id/ss — enable SS", async () => {
    enable = await client.ok<SsEnableResponse>(
      "POST",
      `/api/users/${userId}/ss`,
    );
    expect(enable.psk).toBeTruthy();
    expect(enable.server_psk).toBeTruthy();
    expect(enable.url.startsWith("ss://")).toBe(true);
  });

  // Regression for commit e0e8868: SIP002 userinfo must be `uPSK:iPSK`
  // (server_psk leading, per-user psk trailing) so shadowsocks-rust clients
  // pick the user's iPSK as the session/data key after EIH selects the user.
  // The previous order let EIH derive the wrong sub-key and broke every
  // shadowsocks-rust-based client; the existing tests only checked that the
  // URL starts with `ss://` and would not have caught the swap.
  test("enable URL embeds server_psk:psk in that order", () => {
    const { leading, trailing } = parseSsUserinfo(enable.url);
    expect(leading.toString("hex")).toBe(enable.server_psk);
    expect(trailing.toString("hex")).toBe(enable.psk);
  });

  test("GET /api/users/:id/ss — public detail (no PSK)", async () => {
    const detail = await client.ok<SsDetail>("GET", `/api/users/${userId}/ss`);
    expect(detail.user_id).toBe(userId);
    expect(detail.psk).toBeFalsy();
  });

  test("POST /api/users/:id/ss/rotate — fresh PSK", async () => {
    rotated = await client.ok<SsEnableResponse>(
      "POST",
      `/api/users/${userId}/ss/rotate`,
    );
    expect(rotated.psk).not.toBe(enable.psk);
    // Server uPSK is shared across users for the lifetime of the SS service
    // and must not rotate when a single user's iPSK rotates.
    expect(rotated.server_psk).toBe(enable.server_psk);
  });

  test("rotate URL still embeds server_psk:psk in that order", () => {
    const { leading, trailing } = parseSsUserinfo(rotated.url);
    expect(leading.toString("hex")).toBe(rotated.server_psk);
    expect(trailing.toString("hex")).toBe(rotated.psk);
  });

  test("GET /api/users/:id/ss/qr — image/png with non-trivial size", async () => {
    const r = await fetch(`${env.base}/api/users/${userId}/ss/qr`, {
      headers: { Authorization: `Bearer ${client.getToken()}` },
    });
    expect(r.headers.get("content-type")).toBe("image/png");
    const buf = await r.arrayBuffer();
    expect(buf.byteLength).toBeGreaterThan(200);
  });

  test(
    "data plane — sslocal -> nsp SS -> http target round-trip",
    async () => {
      // `sslocal` (shadowsocks-rust) listens on a local SOCKS5 port,
      // talks to the nsp SS server, and decrypts/encrypts the
      // bidirectional bytes. We then curl through that SOCKS5 to nsp's
      // own admin /api/healthz — the response payload traverses the SS
      // data plane and is counted by the in-process flusher.
      //
      // The SS driver rebuilds its server on every user mutation. With
      // NSP-003's bind-retry in place the rebind reliably completes
      // within a few hundred milliseconds, so we keep a ≤ 3 s window
      // here purely for kernel-level rebind jitter under heavy CI load
      // — a regression that resurrects the old TIME_WAIT-style race
      // will exhaust this window and fail loudly.
      expect(rotated.url).toBeTruthy();
      const ssUrl = rewriteSsUrlHost(rotated.url, env.serverHost);
      const localPort = 1190;
      let lastErr = "";
      const deadline = Date.now() + 3_000;
      let ok = false;
      while (Date.now() < deadline && !ok) {
        const proc = Bun.spawn(
          ["sslocal", "-b", `127.0.0.1:${localPort}`, "--server-url", ssUrl],
          { stdout: "pipe", stderr: "pipe" },
        );
        try {
          // sslocal needs a beat to bind its SOCKS5 listener before
          // curl can hand it traffic.
          await Bun.sleep(500);
          const r = await sh(
            [
              "curl",
              "-s",
              "--max-time",
              "5",
              "--socks5-hostname",
              `127.0.0.1:${localPort}`,
              `http://${env.serverHost}:8443/api/healthz`,
            ],
            { failOk: true },
          );
          if (r.code === 0 && r.stdout.includes('"ok":true')) {
            ok = true;
          } else {
            lastErr = `code=${r.code} stdout=${r.stdout.slice(0, 120)} stderr=${r.stderr.slice(0, 120)}`;
          }
        } finally {
          proc.kill();
          await proc.exited;
        }
        if (!ok) {
          await Bun.sleep(250);
        }
      }
      expect(ok, `sslocal round trip never succeeded; last error: ${lastErr}`).toBe(true);
    },
    15_000,
  );

  // Forced-swap stress test — regression guard for NSP-003 (Gitea #6).
  // The SS driver previously hit `EADDRINUSE` ~30-50% of the time on
  // rapid rebinds because the upstream `Server::run` accept task was
  // only `abort()`ed (fire-and-forget) when the parent task ended. We
  // now retry the rebind for ~1.2 s in the driver, so a tight sequence
  // of `rotate`s should leave the data plane reachable on the very
  // first attempt every time.
  test(
    "forced swaps — 3× rotate then 10× round trips all succeed",
    async () => {
      for (let i = 0; i < 3; i += 1) {
        await client.ok<SsEnableResponse>(
          "POST",
          `/api/users/${userId}/ss/rotate`,
        );
      }
      const fresh = await client.ok<SsEnableResponse>(
        "POST",
        `/api/users/${userId}/ss/rotate`,
      );
      const ssUrl = rewriteSsUrlHost(fresh.url, env.serverHost);
      const localPort = 1191;
      const failures: string[] = [];
      for (let i = 0; i < 10; i += 1) {
        const proc = Bun.spawn(
          ["sslocal", "-b", `127.0.0.1:${localPort}`, "--server-url", ssUrl],
          { stdout: "pipe", stderr: "pipe" },
        );
        try {
          await Bun.sleep(500);
          const r = await sh(
            [
              "curl",
              "-s",
              "--max-time",
              "5",
              "--socks5-hostname",
              `127.0.0.1:${localPort}`,
              `http://${env.serverHost}:8443/api/healthz`,
            ],
            { failOk: true },
          );
          if (r.code !== 0 || !r.stdout.includes('"ok":true')) {
            failures.push(
              `iter=${i} code=${r.code} stdout=${r.stdout.slice(0, 80)} stderr=${r.stderr.slice(0, 80)}`,
            );
          }
        } finally {
          proc.kill();
          await proc.exited;
        }
      }
      expect(
        failures.length,
        `forced-swap round trips failed: ${failures.join(" | ")}`,
      ).toBe(0);
    },
    30_000,
  );

  test(
    "two users on distinct ports — both ss URLs connect",
    async () => {
      const initialStatus = await client.ok<SsStatusWithSlots>(
        "GET",
        "/api/protocol/ss/status",
      );
      const [portA, portB] = pickUnusedSsPorts(initialStatus);
      expect(portA).not.toBe(portB);
      expect(portA).not.toBe(4433);
      expect(portB).not.toBe(4433);

      const suffix = uniqueSuffix();
      const nameA = `ss-port-a-${suffix}`;
      const nameB = `ss-port-b-${suffix}`;
      const createdUsers: string[] = [];
      const ssUsers: string[] = [];

      try {
        const userA = await client.ok<User>("POST", "/api/users", {
          name: nameA,
        });
        createdUsers.push(userA.id);
        const userB = await client.ok<User>("POST", "/api/users", {
          name: nameB,
        });
        createdUsers.push(userB.id);

        await client.ok<SsEnableResponse>("POST", `/api/users/${userA.id}/ss`);
        ssUsers.push(userA.id);
        await client.ok<SsEnableResponse>("POST", `/api/users/${userB.id}/ss`);
        ssUsers.push(userB.id);

        const setA = await client.status("PUT", `/api/users/${userA.id}/ss/port`, {
          port: portA,
        });
        expect(setA.status).toBe(204);
        const setB = await client.status("PUT", `/api/users/${userB.id}/ss/port`, {
          port: portB,
        });
        expect(setB.status).toBe(204);

        const detailA = await client.ok<SsDetail>(
          "GET",
          `/api/users/${userA.id}/ss`,
        );
        const detailB = await client.ok<SsDetail>(
          "GET",
          `/api/users/${userB.id}/ss`,
        );
        expect(detailA.url?.startsWith("ss://")).toBe(true);
        expect(detailB.url?.startsWith("ss://")).toBe(true);
        expect(ssUrlPort(detailA.url ?? "")).toBe(portA);
        expect(ssUrlPort(detailB.url ?? "")).toBe(portB);

        await expectSsRoundTrip(detailA.url ?? "", 1192);
        await expectSsRoundTrip(detailB.url ?? "", 1193);

        const status = await client.ok<SsStatusWithSlots>(
          "GET",
          "/api/protocol/ss/status",
        );
        const slots = normalizedSlots(status);
        expect(slots.find((slot) => slot.port === portA)).toEqual({
          port: portA,
          users: [nameA],
        });
        expect(slots.find((slot) => slot.port === portB)).toEqual({
          port: portB,
          users: [nameB],
        });
      } finally {
        for (const id of ssUsers) {
          await client.status("PUT", `/api/users/${id}/ss/port`, {
            port: null,
          });
        }
        for (const id of ssUsers) {
          await client.status("DELETE", `/api/users/${id}/ss`);
        }
        for (const id of createdUsers.reverse()) {
          await client.status("DELETE", `/api/users/${id}`);
        }
      }
    },
    20_000,
  );

  test(
    "GET /metrics — SS per-user byte counters present after data plane",
    async () => {
      // The SS driver's flusher polls the embedded
      // `shadowsocks-service` global FlowStat every 5s and attributes
      // the delta to the single active SS user. After the data-plane
      // round trip above, the next flush emits the per-user prom
      // counter and the regex below matches.
      await waitUntil(
        20_000,
        async () => {
          const resp = await fetch(`${env.base}/metrics`, {
            headers: { Authorization: `Bearer ${env.metricsToken}` },
          });
          if (!resp.ok) return false;
          const text = await resp.text();
          return (
            /^nsp_ss_rx_bytes_total\{user=/m.test(text) &&
            /^nsp_ss_tx_bytes_total\{user=/m.test(text)
          );
        },
        {
          intervalMs: 1_000,
          label: "nsp_ss_{rx,tx}_bytes_total{user=...} present after data plane",
        },
      );
    },
    25_000,
  );

  test("POST /api/protocol/ss/stop → ss.running == false", async () => {
    const r = await client.status("POST", "/api/protocol/ss/stop");
    expect(r.status).toBe(204);
    await waitUntil(5_000, ssRunningIs(client, false), {
      label: "ss.running=false",
    });
  });

  test("POST /api/protocol/ss/start → ss.running == true", async () => {
    const r = await client.status("POST", "/api/protocol/ss/start");
    expect(r.status).toBe(204);
    await waitUntil(5_000, ssRunningIs(client, true), {
      label: "ss.running=true",
    });
  });

  test("DELETE /api/users/:id/ss — disable SS", async () => {
    const ack = await client.ok<DisableAck>(
      "DELETE",
      `/api/users/${userId}/ss`,
    );
    expect(ack.pending).toBe(false);
  });
});
