// PHASE: 25-wg-quic-obfuscation; OWNER: docker-quic-smoke; QUARANTINED: false; SINCE: 2026-05-22
// Phase 25 - WireGuard QUIC obfuscation.
//
// Opt-in via E2E_MODE=quic. The compose overlay enables the real nsp
// obfuscation gateway, mounts the shipped companion binary into the
// tester, and pins a static TLS cert so the profile exposes a cert
// SHA-256 pin consumed by `nsp-quic-tun --pin`.

import { runValue } from "./lib/run-scope.ts";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { unlink } from "node:fs/promises";

import type { Client } from "./lib/client.ts";
import { generateWgKeypair, sh } from "./lib/sh.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type {
  User,
  WgEnableResponse,
  WgStatus,
  WgTrafficResponse,
} from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

const QUIC_MODE = process.env["E2E_MODE"] === "quic";
const WG_IF = "wgquic25";
const SERVER_WG_IP = "10.99.99.1";
const COMPANION_BIN = "/usr/local/bin/nsp-quic-tun";
const COMPANION_REMOTE = `${runValue("E2E_NSP_CONTAINER")}:443`;
const COMPANION_SNI = runValue("E2E_NSP_CONTAINER");
const COMPANION_LOCAL = "127.0.0.1:51820";

interface WgPeerCreateResponse extends WgEnableResponse {
  peer: WgEnableResponse["peer"] & { tunnel_enabled?: boolean };
}

interface TunnelProfile {
  endpoint: string;
  sni: string;
  alpn: string;
  pin?: string | null;
  psk?: string;
  mode: string;
  local: string;
  wg_quick: string;
}

interface TunnelResponse {
  psk: string;
  profile: TunnelProfile;
}

interface QuicStatus {
  enabled: boolean;
  listen: string;
  mode: string;
  active_slots: number;
  cert_source: string;
}

interface CompanionProcess {
  proc: ReturnType<typeof Bun.spawn>;
  stdout: Promise<string>;
  stderr: Promise<string>;
}

let client: Client;
let userId = "";
let peerId = "";
let privateKey = "";
let publicKey = "";
let wgPsk = "";
let peerIp = "";
let serverPubkey = "";
const companions: CompanionProcess[] = [];

async function writeTmp(content: string): Promise<string> {
  const path = `/tmp/${crypto.randomUUID()}`;
  await Bun.write(path, content);
  return path;
}

async function setupWireGuardClient(): Promise<void> {
  const peerAddress = peerIp.includes("/") ? peerIp : `${peerIp}/32`;
  await sh(["ip", "link", "del", WG_IF], { failOk: true });
  await sh(["ip", "link", "add", WG_IF, "type", "wireguard"]);
  await sh(["ip", "address", "add", peerAddress, "dev", WG_IF]);

  const privPath = await writeTmp(privateKey);
  const pskPath = await writeTmp(wgPsk);
  try {
    await sh([
      "wg",
      "set",
      WG_IF,
      "private-key",
      privPath,
      "peer",
      serverPubkey,
      "preshared-key",
      pskPath,
      "endpoint",
      COMPANION_LOCAL,
      "allowed-ips",
      `${SERVER_WG_IP}/32`,
      "persistent-keepalive",
      "5",
    ]);
  } finally {
    await unlink(privPath).catch(() => undefined);
    await unlink(pskPath).catch(() => undefined);
  }

  await sh(["ip", "link", "set", "dev", WG_IF, "mtu", "1280"]);
  await sh(["ip", "link", "set", WG_IF, "up"]);
  await sh(["ip", "route", "add", `${SERVER_WG_IP}/32`, "dev", WG_IF]);
}

function startCompanion(
  quicPsk: string,
  pin: string,
  local = COMPANION_LOCAL,
): CompanionProcess {
  const proc = Bun.spawn(
    [
      COMPANION_BIN,
      "client",
      "--remote",
      COMPANION_REMOTE,
      "--sni",
      COMPANION_SNI,
      "--pin",
      pin,
      "--psk",
      quicPsk,
      "--local",
      local,
      "--mode",
      "auto",
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  const companion = {
    proc,
    stdout: new Response(proc.stdout).text(),
    stderr: new Response(proc.stderr).text(),
  };
  companions.push(companion);
  return companion;
}

async function stopCompanion(companion: CompanionProcess): Promise<void> {
  if (companion.proc.exitCode === null) {
    companion.proc.kill();
    await companion.proc.exited.catch(() => undefined);
  }
}

async function waitForCompanionReap(
  companion: CompanionProcess,
  event: "rotate" | "disable",
): Promise<void> {
  const reapStart = Date.now();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    const exitCode = await Promise.race([
      companion.proc.exited,
      new Promise<never>((_, reject) => {
        timeout = setTimeout(
          () =>
            reject(
              new Error(
                `companion did not exit within 15s after ${event}; server-side reap may be broken`,
              ),
            ),
          15_000,
        );
      }),
    ]);
    const reapElapsed = Date.now() - reapStart;
    console.log(
      `${event}-reap witnessed in ${reapElapsed}ms; exit code: ${exitCode}`,
    );
  } finally {
    if (timeout) clearTimeout(timeout);
  }

  const gaugePollStart = Date.now();
  let gauge = await readActiveConnectionsGauge();
  while (gauge !== 0 && Date.now() - gaugePollStart < 5_000) {
    await Bun.sleep(250);
    gauge = await readActiveConnectionsGauge();
  }
  console.log(
    `${event}-reap active connections gauge: ${gauge} (settled in ${
      Date.now() - gaugePollStart
    }ms)`,
  );

  // FIXME(coordinator-followup): if the gauge has a documented refresh-tick
  // lag, the assert below is the strict witness. The coordinator follow-up is
  // to make nsp_wg_quic_active_connections decrement synchronously when the
  // bridge slot closes rather than on the next refresh tick.
  expect(gauge).toBe(0);
}

async function runCompanionAttempt(
  quicPsk: string,
  pin: string,
  local: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return await sh(
    [
      "timeout",
      "5",
      COMPANION_BIN,
      "client",
      "--remote",
      COMPANION_REMOTE,
      "--sni",
      COMPANION_SNI,
      "--pin",
      pin,
      "--psk",
      quicPsk,
      "--local",
      local,
      "--mode",
      "auto",
    ],
    { failOk: true },
  );
}

function flipPin(pin: string): string {
  const first = pin[0] === "0" ? "1" : "0";
  return first + pin.slice(1);
}

async function scrapeMetrics(): Promise<string> {
  const init = {
    headers: { Authorization: `Bearer ${env.metricsToken}` },
    signal: AbortSignal.timeout(5_000),
  } as RequestInit & { tls?: { rejectUnauthorized: boolean } };
  if (env.tlsSkipVerify) {
    init.tls = { rejectUnauthorized: false };
  }
  const resp = await fetch(`${env.base}/metrics`, init);
  if (!resp.ok) {
    throw new Error(`metrics scrape failed: ${resp.status}`);
  }
  return await resp.text();
}

async function readActiveConnectionsGauge(): Promise<number> {
  return metricValue(
    await scrapeMetrics(),
    "nsp_wg_quic_active_connections",
  );
}

function metricValue(
  text: string,
  metric: string,
  labels: Record<string, string> = {},
): number {
  let match = 0;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || !line.startsWith(metric)) continue;
    const [head, valueRaw] = line.split(/\s+/, 2);
    if (!head || !valueRaw) continue;
    const labelsOk = Object.entries(labels).every(([k, v]) =>
      head.includes(`${k}="${v}"`),
    );
    if (labelsOk) match = Number(valueRaw);
  }
  return match;
}

async function waitForMetric(
  metric: string,
  labels: Record<string, string>,
  predicate: (value: number) => boolean,
  label: string,
  timeoutMs = 10_000,
): Promise<number> {
  return await waitUntil(
    timeoutMs,
    async () => {
      const value = metricValue(await scrapeMetrics(), metric, labels);
      if (predicate(value)) return value;
      throw new Error(`${metric}=${value}`);
    },
    { intervalMs: 500, label },
  );
}

async function pingThroughTunnel(): Promise<void> {
  const r = await sh(
    ["ping", "-c", "3", "-W", "3", "-i", "0.3", SERVER_WG_IP],
    { failOk: true },
  );
  if (r.code !== 0) {
    throw new Error(
      `ping failed (code=${r.code})\nstdout: ${r.stdout}\nstderr: ${r.stderr}`,
    );
  }
  expect(r.stdout).toMatch(/time=[0-9.]+ ms/);
}

async function waitForPeerTraffic(): Promise<WgTrafficResponse> {
  return await waitUntil(
    80_000,
    async () => {
      const traffic = await client.ok<WgTrafficResponse>(
        "GET",
        `/api/users/${userId}/wg/peers/${peerId}/traffic`,
      );
      if (traffic.total_rx_bytes > 0 && traffic.total_tx_bytes > 0) {
        return traffic;
      }
      throw new Error(
        `rx=${traffic.total_rx_bytes} tx=${traffic.total_tx_bytes}`,
      );
    },
    { intervalMs: 1_000, label: "WG peer traffic persisted" },
  );
}

beforeAll(async () => {
  if (!QUIC_MODE) return;
  client = await bootstrapClient();
  const suffix = uniqueSuffix();

  const quic = await client.ok<QuicStatus>("GET", "/api/wg/quic/status");
  expect(quic.enabled).toBe(true);
  expect(quic.listen).toBe("0.0.0.0:443");
  expect(quic.cert_source).toBe("static");

  const status = await client.ok<WgStatus>("GET", "/api/wg/status");
  serverPubkey = status.server_public_key;

  ({ privateKey, publicKey } = await generateWgKeypair());
  const user = await client.ok<User>("POST", "/api/users", {
    name: `wg-quic-${suffix}`,
  });
  userId = user.id;
  const peer = await client.ok<WgPeerCreateResponse>(
    "POST",
    `/api/users/${userId}/wg/peers`,
    { public_key: publicKey, label: "quic-smoke" },
  );
  peerId = peer.peer.id;
  peerIp = peer.peer.allowed_ip;
  wgPsk = peer.secrets?.preshared_key ?? "";
});

afterAll(async () => {
  if (!QUIC_MODE) return;
  await sh(["ip", "link", "del", WG_IF], { failOk: true });
  for (const companion of companions) {
    await stopCompanion(companion);
  }
  if (client && userId && peerId) {
    await client.status("DELETE", `/api/users/${userId}/wg/peers/${peerId}/tunnel`);
  }
  if (client && userId) {
    await client.status("DELETE", `/api/users/${userId}`);
  }
});

describe.skipIf(!QUIC_MODE)("phase 25 - WG QUIC obfuscation", () => {
  test(
    "profile, companion bridge, metrics, rotate, disable, and pin failure",
    async () => {
      const enabled = await client.ok<TunnelResponse>(
        "POST",
        `/api/users/${userId}/wg/peers/${peerId}/tunnel`,
      );
      const pin = enabled.profile.pin ?? "";
      const profilePsk = enabled.profile.psk ?? "";
      expect(pin).toMatch(/^[0-9a-f]{64}$/);
      expect(enabled.profile.alpn).toBe("nspwg/1");
      expect(enabled.psk).toBe(profilePsk);
      expect(profilePsk).toMatch(/^[A-Za-z0-9+/]{43}=$/);
      expect(enabled.profile.wg_quick).toContain("MTU = 1280");
      expect(enabled.profile.wg_quick).toContain("<client-private-key>");

      await waitForMetric(
        "nsp_wg_quic_active_slots",
        {},
        (v) => v >= 1,
        "active QUIC bridge slot",
      );

      let companion = startCompanion(enabled.psk, pin);
      await waitForMetric(
        "nsp_wg_quic_connections_total",
        { result: "accepted" },
        (v) => v >= 1,
        "accepted QUIC companion connection",
      );
      await waitForMetric(
        "nsp_wg_quic_active_connections",
        {},
        (v) => v >= 1,
        "active QUIC companion connection",
      );

      await setupWireGuardClient();
      await pingThroughTunnel();
      const traffic = await waitForPeerTraffic();
      expect(traffic.samples.length).toBeGreaterThan(0);

      await waitForMetric(
        "nsp_wg_quic_bytes_total",
        { direction: "upstream" },
        (v) => v > 0,
        "QUIC upstream bytes",
      );
      await waitForMetric(
        "nsp_wg_quic_bytes_total",
        { direction: "downstream" },
        (v) => v > 0,
        "QUIC downstream bytes",
      );

      const beforeDenied = metricValue(
        await scrapeMetrics(),
        "nsp_wg_quic_connections_total",
        { result: "denied_auth" },
      );
      const rotated = await client.ok<TunnelResponse>(
        "POST",
        `/api/users/${userId}/wg/peers/${peerId}/tunnel/rotate`,
      );
      await waitForCompanionReap(companion, "rotate");

      const staleExit = await runCompanionAttempt(
        enabled.psk,
        pin,
        "127.0.0.1:51821",
      );
      expect(staleExit.code).not.toBe(0);
      await waitForMetric(
        "nsp_wg_quic_connections_total",
        { result: "denied_auth" },
        (v) => v >= beforeDenied + 1,
        "denied_auth after stale PSK",
      );

      companion = startCompanion(rotated.psk, pin, "127.0.0.1:51823");
      await waitForMetric(
        "nsp_wg_quic_connections_total",
        { result: "accepted" },
        (v) => v >= 2,
        "new PSK companion connection",
      );
      await waitForMetric(
        "nsp_wg_quic_active_connections",
        {},
        (v) => v >= 1,
        "new PSK active QUIC connection",
      );

      const disabled = await client.status(
        "DELETE",
        `/api/users/${userId}/wg/peers/${peerId}/tunnel`,
      );
      expect(disabled.status).toBe(204);
      await waitUntil(
        30_000,
        async () => {
          const quic = await client.ok<QuicStatus>("GET", "/api/wg/quic/status");
          if (quic.active_slots === 0) return true;
          throw new Error(`status.active_slots=${quic.active_slots}`);
        },
        { intervalMs: 500, label: "QUIC status active slots return to zero" },
      );
      await waitForCompanionReap(companion, "disable");

      const beforeDisabledDenied = metricValue(
        await scrapeMetrics(),
        "nsp_wg_quic_connections_total",
        { result: "denied_auth" },
      );
      const disabledPskExit = await runCompanionAttempt(
        rotated.psk,
        pin,
        "127.0.0.1:51824",
      );
      expect(disabledPskExit.code).not.toBe(0);
      await waitForMetric(
        "nsp_wg_quic_connections_total",
        { result: "denied_auth" },
        (v) => v >= beforeDisabledDenied + 1,
        "denied_auth after tunnel disable",
      );

      const beforeTlsFailures = metricValue(
        await scrapeMetrics(),
        "nsp_wg_quic_handshake_failures_total",
        { kind: "tls" },
      );
      const badPin = await sh(
        [
          "timeout",
          "3",
          COMPANION_BIN,
          "client",
          "--remote",
          COMPANION_REMOTE,
          "--sni",
          COMPANION_SNI,
          "--pin",
          flipPin(pin),
          "--psk",
          rotated.psk,
          "--local",
          "127.0.0.1:51822",
          "--mode",
          "auto",
        ],
        { failOk: true },
      );
      expect(badPin.code).not.toBe(0);
      await waitForMetric(
        "nsp_wg_quic_handshake_failures_total",
        { kind: "tls" },
        (v) => v >= beforeTlsFailures + 1,
        "TLS handshake failure after bad pin",
      );
    },
    120_000,
  );
});
