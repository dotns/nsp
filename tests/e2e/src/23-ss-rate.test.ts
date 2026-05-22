// PHASE: 23-ss-rate; OWNER: rate-limit-suite; QUARANTINED: true; SINCE: pre-2026-05-22
// Phase 23 - Shadowsocks per-port rate cap.
//
// Self-contained: creates one user, enables SS on an explicit port,
// applies a 1000 kbps cap, downloads a fixed-size blob through sslocal,
// and asserts the measured throughput stays within +/-15%.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import { quarantined } from "./lib/quarantine.ts";
import { sh, shTrim } from "./lib/sh.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type { SsDetail, SsEnableResponse, User } from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

const RATE_KBPS = 1_000;
const LOWER_KBPS = 850;
const UPPER_KBPS = 1_150;
const BYTES_TO_DOWNLOAD = 1_000_000;
const LOCAL_SOCKS_PORT = 1194;
const EXPECTED_SHAPER_BACKEND = "in-process";

interface SsStatusSlot {
  port: number;
  users: string[];
  rate_kbps: number;
  shaper_backend: string;
}

interface SsAdminStatus {
  running: boolean;
  slots?: SsStatusSlot[];
}

interface ThroughputSample {
  bytes: number;
  elapsedSeconds: number;
  kbps: number;
}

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

function pickUnusedSsPort(status: SsAdminStatus): number {
  const used = new Set((status.slots ?? []).map((slot) => slot.port));
  for (let port = 4444; port <= 4633; port += 1) {
    if (!used.has(port)) {
      return port;
    }
  }
  throw new Error("not enough unused SS ports in 4444-4633");
}

function firstAddress(output: string): string {
  const [first] = output.trim().split(/\s+/);
  if (!first) {
    throw new Error("hostname -i returned no address");
  }
  return first;
}

function startBlobServer(bytes: number): ReturnType<typeof Bun.serve> {
  return Bun.serve({
    hostname: "0.0.0.0",
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      if (url.pathname !== "/blob") {
        return new Response("not found", { status: 404 });
      }

      let remaining = bytes;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (remaining <= 0) {
            controller.close();
            return;
          }
          const chunkSize = Math.min(64 * 1024, remaining);
          remaining -= chunkSize;
          controller.enqueue(new Uint8Array(chunkSize));
        },
      });

      return new Response(body, {
        headers: {
          "cache-control": "no-store",
          "content-length": String(bytes),
          "content-type": "application/octet-stream",
        },
      });
    },
  });
}

async function waitForRatedSlot(
  client: Client,
  port: number,
  userName: string,
): Promise<SsStatusSlot> {
  return await waitUntil(
    10_000,
    async () => {
      const status = await client.ok<SsAdminStatus>("GET", "/api/ss/status");
      const slot = (status.slots ?? []).find((candidate) => candidate.port === port);
      if (!slot) {
        return false;
      }
      if (
        slot.users.length === 1 &&
        slot.users[0] === userName &&
        slot.rate_kbps === RATE_KBPS &&
        slot.shaper_backend === EXPECTED_SHAPER_BACKEND
      ) {
        return slot;
      }
      throw new Error(`slot not ready: ${JSON.stringify(slot)}`);
    },
    { intervalMs: 250, label: `SS slot ${port} reports rate/backend` },
  );
}

async function waitForSsLocal(localPort: number): Promise<void> {
  await waitUntil(
    5_000,
    async () => {
      const r = await sh(
        [
          "curl",
          "-sS",
          "--max-time",
          "3",
          "--socks5-hostname",
          `127.0.0.1:${localPort}`,
          `http://${env.serverHost}:8443/api/healthz`,
        ],
        { failOk: true },
      );
      if (r.code === 0 && r.stdout.includes('"ok":true')) {
        return true;
      }
      throw new Error(
        `code=${r.code} stdout=${r.stdout.slice(0, 120)} stderr=${r.stderr.slice(0, 120)}`,
      );
    },
    { intervalMs: 250, label: "sslocal SOCKS5 readiness" },
  );
}

function parseCurlMetrics(stdout: string): Pick<ThroughputSample, "bytes" | "elapsedSeconds"> {
  const [bytesRaw, elapsedRaw] = stdout.trim().split(/\s+/);
  if (!bytesRaw || !elapsedRaw) {
    throw new Error(`curl metrics missing: ${stdout}`);
  }
  const bytes = Number(bytesRaw);
  const elapsedSeconds = Number(elapsedRaw);
  if (!Number.isFinite(bytes) || !Number.isFinite(elapsedSeconds)) {
    throw new Error(`curl metrics invalid: ${stdout}`);
  }
  return { bytes, elapsedSeconds };
}

function assertThroughputWithinCap(sample: ThroughputSample): void {
  const summary =
    `bytes=${sample.bytes} elapsed=${sample.elapsedSeconds.toFixed(3)}s ` +
    `kbps=${sample.kbps.toFixed(1)} expected=${LOWER_KBPS}-${UPPER_KBPS}`;
  if (sample.bytes !== BYTES_TO_DOWNLOAD) {
    throw new Error(`blob download size mismatch: ${summary}`);
  }
  if (sample.elapsedSeconds <= 5) {
    throw new Error(`blob download finished too quickly for rate-cap assertion: ${summary}`);
  }
  if (sample.kbps < LOWER_KBPS || sample.kbps > UPPER_KBPS) {
    throw new Error(`rate cap throughput out of bounds: ${summary}`);
  }
}

async function measureBlobThroughput(
  localPort: number,
  targetUrl: string,
): Promise<ThroughputSample> {
  const r = await sh(
    [
      "curl",
      "-sS",
      "--fail",
      "--max-time",
      "30",
      "--socks5-hostname",
      `127.0.0.1:${localPort}`,
      "--output",
      "/dev/null",
      "--write-out",
      "%{size_download} %{time_total}",
      targetUrl,
    ],
    { failOk: true },
  );
  if (r.code !== 0) {
    throw new Error(`curl blob download failed: code=${r.code} stderr=${r.stderr}`);
  }

  const { bytes, elapsedSeconds } = parseCurlMetrics(r.stdout);
  return {
    bytes,
    elapsedSeconds,
    kbps: (bytes * 8) / elapsedSeconds / 1_000,
  };
}

async function withSsLocal<T>(
  ssUrl: string,
  localPort: number,
  fn: () => Promise<T>,
): Promise<T> {
  const proc = Bun.spawn(
    ["sslocal", "-b", `127.0.0.1:${localPort}`, "--server-url", ssUrl],
    { stdout: "pipe", stderr: "pipe" },
  );
  const stdout = new Response(proc.stdout).text();
  const stderr = new Response(proc.stderr).text();
  let result: T | undefined;
  let failure: unknown;
  let out = "";
  let err = "";

  try {
    await waitForSsLocal(localPort);
    result = await fn();
  } catch (caught) {
    failure = caught;
  } finally {
    proc.kill();
    await proc.exited;
    [out, err] = await Promise.all([stdout, stderr]);
  }

  if (failure) {
    const message = failure instanceof Error ? failure.message : String(failure);
    throw new Error(
      `${message}\nsslocal stdout: ${out.slice(-400)}\nsslocal stderr: ${err.slice(-400)}`,
    );
  }

  return result as T;
}

let client: Client;
let userId = "";
let userName = "";
let blobServer: ReturnType<typeof Bun.serve> | undefined;

beforeAll(async () => {
  client = await bootstrapClient();
  userName = `ss-rate-${uniqueSuffix()}`;
  const user = await client.ok<User>("POST", "/api/users", { name: userName });
  userId = user.id;
});

afterAll(async () => {
  blobServer?.stop(true);
  if (!client || !userId) return;
  await client.status("PUT", `/api/users/${userId}/ss/rate`, { kbps: 0 });
  await client.status("PUT", `/api/users/${userId}/ss/port`, { port: null });
  await client.status("DELETE", `/api/users/${userId}/ss`);
  await client.status("DELETE", `/api/users/${userId}`);
});

const Q_RATE = quarantined("23-ss-rate", "per-port rate cap holds throughput within 15 percent");

describe("phase 23 - Shadowsocks rate cap", () => {
  test.skipIf(Q_RATE.skip)(
    Q_RATE.displayName,
    async () => {
      const initialStatus = await client.ok<SsAdminStatus>("GET", "/api/ss/status");
      const ssPort = pickUnusedSsPort(initialStatus);

      await client.ok<SsEnableResponse>("POST", `/api/users/${userId}/ss`);

      const portResp = await client.status("PUT", `/api/users/${userId}/ss/port`, {
        port: ssPort,
      });
      expect(portResp.status).toBe(204);

      const rateResp = await client.status("PUT", `/api/users/${userId}/ss/rate`, {
        kbps: RATE_KBPS,
      });
      expect(rateResp.status).toBe(204);

      const slot = await waitForRatedSlot(client, ssPort, userName);
      expect(slot).toEqual({
        port: ssPort,
        users: [userName],
        rate_kbps: RATE_KBPS,
        shaper_backend: EXPECTED_SHAPER_BACKEND,
      });

      const detail = await client.ok<SsDetail>("GET", `/api/users/${userId}/ss`);
      expect(detail.url?.startsWith("ss://")).toBe(true);
      expect(ssUrlPort(detail.url ?? "")).toBe(ssPort);

      blobServer = startBlobServer(BYTES_TO_DOWNLOAD);
      const testerHost = firstAddress(await shTrim(["hostname", "-i"]));
      const targetUrl = `http://${testerHost}:${blobServer.port}/blob`;
      const ssUrl = rewriteSsUrlHost(detail.url ?? "", env.serverHost);

      const sample = await withSsLocal(ssUrl, LOCAL_SOCKS_PORT, async () =>
        measureBlobThroughput(LOCAL_SOCKS_PORT, targetUrl),
      );
      assertThroughputWithinCap(sample);
    },
    45_000,
  );
});
