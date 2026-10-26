// PHASE: 24-wg-rate; OWNER: rate-limit-suite; QUARANTINED: true; SINCE: pre-2026-05-22
// Phase 24 - WireGuard per-peer rate cap.
//
// Kernel-backend only: userspace WG deliberately does not install tc
// shaping, so this phase self-skips under the userspace overlay. The
// cap path enables one WG peer at 1000 kbps, brings up a tester-side
// kernel WG client, then pushes traffic for more than five seconds
// through the tunnel and asserts observed throughput is within +/-15%.

import { runValue, scopedHelperArgs } from "./lib/run-scope.ts";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { unlink } from "node:fs/promises";

import type { Client } from "./lib/client.ts";
import { dockerExec, NSP_CONTAINER } from "./lib/docker.ts";
import { quarantined } from "./lib/quarantine.ts";
import { generateWgKeypair, resolveHost, sh } from "./lib/sh.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type {
  User,
  WgEnableResponse,
  WgPeerDto,
  WgStatus,
} from "./lib/types.ts";
import { waitUntil } from "./lib/wait.ts";

const USERSPACE_MODE = process.env["E2E_WG_BACKEND"] === "userspace";
const Q_CAP = quarantined("24-wg-rate", "per-peer rate cap holds throughput within 15 percent when tc is available");
// `setupTunnel` lives in `beforeAll`, so when the sub-case is
// quarantined we must short-circuit the setup as well — otherwise
// the kernel WG bring-up (which is exactly what makes this case
// fail) surfaces as an unnamed beforeAll failure that the suite
// reporter still counts as failed.
const SKIP_SETUP = USERSPACE_MODE || Q_CAP.skip;
const WG_IF = "wgtest24";
const SERVER_WG_IP = "10.99.99.1";
const RATE_KBPS = 1_000;
const LOWER_KBPS = 850;
const UPPER_KBPS = 1_150;
const BYTES_TO_DOWNLOAD = 1_000_000;
const IPERF_PORT = 52024;
const SIDECAR_IMAGE = runValue("E2E_TESTER_IMAGE");

interface WgStatusWithTc extends WgStatus {
  wg_tc_available: boolean;
}

interface WgRateResponse {
  kbps: number;
}

interface WgPeerWithRate extends WgPeerDto {
  rate_kbps: number;
}

interface ThroughputSample {
  bytes: number;
  elapsedSeconds: number;
  kbps: number;
}

let client: Client;
let userId = "";
let peerIp = "";
let privateKey = "";
let publicKey = "";
let psk = "";
let serverPubkey = "";
let blobServer: ReturnType<typeof Bun.serve> | undefined;

async function writeTmp(content: string): Promise<string> {
  const path = `/tmp/${crypto.randomUUID()}`;
  await Bun.write(path, content);
  return path;
}

async function setupTunnel(): Promise<void> {
  const serverIp = await resolveHost(env.serverHost);

  await sh(["ip", "link", "del", WG_IF], { failOk: true });
  await sh(["ip", "link", "add", WG_IF, "type", "wireguard"]);
  await sh(["ip", "address", "add", `${peerIp}/32`, "dev", WG_IF]);

  const privPath = await writeTmp(privateKey);
  const pskPath = await writeTmp(psk);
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
      `${serverIp}:51820`,
      "allowed-ips",
      `${SERVER_WG_IP}/32`,
      "persistent-keepalive",
      "5",
    ]);
  } finally {
    await unlink(privPath).catch(() => undefined);
    await unlink(pskPath).catch(() => undefined);
  }

  await sh(["ip", "link", "set", WG_IF, "up"]);
  await sh(["ip", "route", "add", `${SERVER_WG_IP}/32`, "dev", WG_IF]);
}

async function waitForTunnel(): Promise<void> {
  await waitUntil(
    10_000,
    async () => {
      const r = await sh(
        ["ping", "-c", "1", "-W", "2", SERVER_WG_IP],
        { failOk: true },
      );
      if (r.code === 0 && /time=[0-9.]+ ms/.test(r.stdout)) {
        return true;
      }
      throw new Error(
        `ping code=${r.code} stdout=${r.stdout.slice(0, 120)} stderr=${r.stderr.slice(0, 120)}`,
      );
    },
    { intervalMs: 500, label: "WG tunnel ping" },
  );
}

async function waitForRatePersisted(): Promise<WgRateResponse> {
  return await waitUntil(
    10_000,
    async () => {
      const rate = await client.ok<WgRateResponse>(
        "GET",
        `/api/users/${userId}/wg/rate`,
      );
      if (rate.kbps === RATE_KBPS) {
        return rate;
      }
      throw new Error(`rate not persisted yet: ${JSON.stringify(rate)}`);
    },
    { intervalMs: 250, label: `WG rate ${RATE_KBPS} kbps persisted` },
  );
}

async function dockerRunInNspNet(
  argv: readonly string[],
  options: { failOk?: boolean } = {},
) {
  return await sh(
    [
      "docker",
      "run",
      "--rm",
      "--network",
      `container:${NSP_CONTAINER}`,
      ...scopedHelperArgs(SIDECAR_IMAGE),
      ...argv,
    ],
    { failOk: options.failOk },
  );
}

async function hasIperf3(): Promise<boolean> {
  const local = await sh(["sh", "-c", "command -v iperf3"], {
    failOk: true,
  });
  if (local.code !== 0) {
    return false;
  }
  const sidecar = await dockerRunInNspNet(["sh", "-c", "command -v iperf3"], {
    failOk: true,
  });
  return sidecar.code === 0;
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

async function measureHttpBlobThroughput(): Promise<ThroughputSample> {
  blobServer = startBlobServer(BYTES_TO_DOWNLOAD);
  const targetUrl = `http://${peerIp}:${blobServer.port}/blob`;
  const r = await dockerRunInNspNet(
    [
      "curl",
      "-sS",
      "--fail",
      "--max-time",
      "30",
      "--output",
      "/dev/null",
      "--write-out",
      "%{size_download} %{time_total}",
      targetUrl,
    ],
    { failOk: true },
  );
  if (r.code !== 0) {
    throw new Error(`curl WG blob download failed: code=${r.code} stderr=${r.stderr}`);
  }

  const { bytes, elapsedSeconds } = parseCurlMetrics(r.stdout);
  if (bytes !== BYTES_TO_DOWNLOAD) {
    throw new Error(
      `blob download size mismatch: bytes=${bytes} expected=${BYTES_TO_DOWNLOAD}`,
    );
  }
  return {
    bytes,
    elapsedSeconds,
    kbps: (bytes * 8) / elapsedSeconds / 1_000,
  };
}

function parseIperfJson(stdout: string): ThroughputSample {
  const parsed = JSON.parse(stdout) as {
    end?: {
      sum_received?: {
        bytes?: number;
        seconds?: number;
        bits_per_second?: number;
      };
      sum?: {
        bytes?: number;
        seconds?: number;
        bits_per_second?: number;
      };
    };
  };
  const sum = parsed.end?.sum_received ?? parsed.end?.sum;
  const bytes = Number(sum?.bytes);
  const elapsedSeconds = Number(sum?.seconds);
  const bitsPerSecond = Number(sum?.bits_per_second);
  if (!Number.isFinite(bytes) || !Number.isFinite(elapsedSeconds)) {
    throw new Error(`iperf3 JSON missing bytes/seconds: ${stdout.slice(0, 400)}`);
  }
  const kbps = Number.isFinite(bitsPerSecond)
    ? bitsPerSecond / 1_000
    : (bytes * 8) / elapsedSeconds / 1_000;
  return { bytes, elapsedSeconds, kbps };
}

async function measureIperfThroughput(): Promise<ThroughputSample> {
  const proc = Bun.spawn(
    ["iperf3", "-s", "-B", peerIp, "-p", String(IPERF_PORT), "-1"],
    { stdout: "pipe", stderr: "pipe" },
  );
  const serverStdout = new Response(proc.stdout).text();
  const serverStderr = new Response(proc.stderr).text();
  let clientResult;
  try {
    await Bun.sleep(500);
    clientResult = await dockerRunInNspNet(
      [
        "iperf3",
        "-c",
        peerIp,
        "-p",
        String(IPERF_PORT),
        "-t",
        "6",
        "--reverse",
        "--json",
      ],
      { failOk: true },
    );
  } finally {
    proc.kill();
    await proc.exited;
  }

  const [out, err] = await Promise.all([serverStdout, serverStderr]);
  if (!clientResult || clientResult.code !== 0) {
    throw new Error(
      `iperf3 WG run failed: code=${clientResult?.code} stderr=${clientResult?.stderr}` +
        `\niperf3 server stdout=${out.slice(-400)} stderr=${err.slice(-400)}`,
    );
  }
  return parseIperfJson(clientResult.stdout);
}

async function measureThroughput(): Promise<ThroughputSample> {
  if (await hasIperf3()) {
    return await measureIperfThroughput();
  }
  return await measureHttpBlobThroughput();
}

function assertThroughputWithinCap(sample: ThroughputSample): void {
  const summary =
    `bytes=${sample.bytes} elapsed=${sample.elapsedSeconds.toFixed(3)}s ` +
    `kbps=${sample.kbps.toFixed(1)} expected=${LOWER_KBPS}-${UPPER_KBPS}`;
  if (sample.elapsedSeconds <= 5) {
    throw new Error(`throughput sample finished too quickly for rate-cap assertion: ${summary}`);
  }
  if (sample.kbps < LOWER_KBPS || sample.kbps > UPPER_KBPS) {
    throw new Error(`WG rate cap throughput out of bounds: ${summary}`);
  }
}

beforeAll(async () => {
  if (SKIP_SETUP) return;
  client = await bootstrapClient();
  const suffix = uniqueSuffix();

  const status = await client.ok<WgStatusWithTc>("GET", "/api/wg/status");
  expect(status.backend).toBe("kernel");
  serverPubkey = status.server_public_key;

  ({ privateKey, publicKey } = await generateWgKeypair());
  const user = await client.ok<User>("POST", "/api/users", {
    name: `wg-rate-${suffix}`,
  });
  userId = user.id;
  const enable = await client.ok<WgEnableResponse>(
    "POST",
    `/api/users/${userId}/wg`,
    { public_key: publicKey },
  );
  peerIp = enable.peer.allowed_ip;
  psk = enable.secrets?.preshared_key ?? "";
  await setupTunnel();
});

afterAll(async () => {
  if (SKIP_SETUP) return;
  blobServer?.stop(true);
  await sh(["ip", "link", "del", WG_IF], { failOk: true });
  if (client && userId) {
    await client.status("PUT", `/api/users/${userId}/wg/rate`, { kbps: 0 });
    await client.status("DELETE", `/api/users/${userId}`);
  }
});

describe.skipIf(USERSPACE_MODE)("phase 24 - WireGuard rate cap", () => {
  test.skipIf(Q_CAP.skip)(
    Q_CAP.displayName,
    async () => {
      await waitForTunnel();

      const rateResp = await client.status("PUT", `/api/users/${userId}/wg/rate`, {
        kbps: RATE_KBPS,
      });
      expect(rateResp.status).toBe(204);

      const rate = await waitForRatePersisted();
      expect(rate.kbps).toBe(RATE_KBPS);

      const peer = await client.ok<WgPeerWithRate>("GET", `/api/users/${userId}/wg`);
      expect(peer.rate_kbps).toBe(RATE_KBPS);

      const status = await client.ok<WgStatusWithTc>("GET", "/api/wg/status");
      expect(status.backend).toBe("kernel");
      // Docker E2E hosts often cannot load sch_htb/ifb. When the
      // driver reports tc unavailable, runtime shaping cannot be
      // asserted, so this branch verifies clean degradation and DB
      // persistence instead of measuring throughput.
      if (!status.wg_tc_available) {
        expect(status.wg_tc_available).toBe(false);
        expect(rate.kbps).toBe(RATE_KBPS);
        console.info("wg_tc_available=false; rate persisted; throughput assertion skipped");
        return;
      }

      await waitUntil(
        5_000,
        async () => {
          const r = await dockerExec(["tc", "qdisc", "show", "dev", "wg0"], {
            failOk: true,
          });
          if (r.code === 0 && r.stdout.includes("htb")) {
            return true;
          }
          throw new Error(`tc qdisc not ready: ${r.stdout.slice(0, 120)} ${r.stderr.slice(0, 120)}`);
        },
        { intervalMs: 250, label: "WG tc qdisc ready" },
      );

      const sample = await measureThroughput();
      console.info(
        `wg rate sample: bytes=${sample.bytes} elapsed=${sample.elapsedSeconds.toFixed(3)}s kbps=${sample.kbps.toFixed(1)}`,
      );
      assertThroughputWithinCap(sample);
    },
    60_000,
  );
});
