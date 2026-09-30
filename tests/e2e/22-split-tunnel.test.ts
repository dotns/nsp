// Phase 22 - split-tunnel destination policy routing.
//
// The existing e2e compose has one bridge only. This test is intentionally
// root-level so the wrapper can supply run-scoped resources while it creates a
// temporary compose overlay without changing the default suite. The overlay
// pins nsp's default egress bridge to eth0, adds a CN-only bridge as eth1,
// and adds exactly two target services: one reachable only through each
// bridge.

import { runValue } from "./src/lib/run-scope.ts";
import { afterAll, beforeAll, describe, expect, it, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const E2E_DIR = resolve(import.meta.dir);
const REPO_ROOT = resolve(E2E_DIR, "../..");
const BASE_COMPOSE = join(E2E_DIR, "docker-compose.yml");
const PROJECT = runValue("E2E_PROJECT");
const IMAGE_RECIPE = "split-e2e-v4";
const NSP_CONTAINER = runValue("E2E_NSP_CONTAINER");
const TESTER_CONTAINER = runValue("E2E_TESTER_CONTAINER");
const CN_TARGET_CONTAINER = runValue("E2E_CN_TARGET_CONTAINER");
const DEFAULT_TARGET_CONTAINER = runValue("E2E_DEFAULT_TARGET_CONTAINER");
const E2E_LABEL = runValue("E2E_LABEL");

const WG_SUBNET = "10.99.99.0/24";
const NSP_E2E_IP = runValue("E2E_NSP_IP");
const TESTER_IP = runValue("E2E_TESTER_IP");
const DEFAULT_TARGET_IP = runValue("E2E_DEFAULT_TARGET_IP");
const NSP_CN_IP = runValue("E2E_NSP_CN_IP");
const CN_TARGET_IP = runValue("E2E_CN_TARGET_IP");
const CN_LIST_PATH = "/work/data/cn-test.list";
const WG_IF = "wg0";

interface RunResult {
  stdout: string;
  stderr: string;
  code: number;
}

interface RunOptions {
  cwd?: string;
  env?: Record<string, string>;
  failOk?: boolean;
  input?: string;
}

interface ApiResponse<T> {
  status: number;
  body: T;
  raw: string;
}

interface WgStatus {
  running: boolean;
  backend: string;
  server_public_key: string;
  total_peers: number;
}

interface User {
  id: string;
}

interface WgEnableResponse {
  peer: {
    allowed_ip: string;
  };
  secrets?: {
    preshared_key?: string;
  };
}

interface SplitTunnelStatus {
  enabled: boolean;
  interface_cn: string;
  interface_default: string;
  mark_cn: number;
  mark_default: number;
  ipset: {
    name: string;
    entries: number;
    content_hash: string | null;
    age_secs: number | null;
    last_refresh_at: number | null;
  } | null;
  degraded: boolean;
  degraded_reason: string | null;
}

class ApiClient {
  private token = "";

  async request<T>(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<ApiResponse<T>> {
    const args = [
      "docker",
      "exec",
      TESTER_CONTAINER,
      "curl",
      "-sS",
      "-w",
      "\n%{http_code}",
      "-X",
      method,
    ];
    if (this.token) {
      args.push("-H", `Authorization: Bearer ${this.token}`);
    }
    if (body !== undefined) {
      args.push("-H", "Content-Type: application/json", "-d", JSON.stringify(body));
    }
    args.push(`http://nsp:8443${path}`);

    const result = await run(args);
    const lines = result.stdout.split("\n");
    const statusLine = lines.pop();
    const status = Number(statusLine);
    if (!Number.isInteger(status)) {
      throw new Error(`curl did not return an HTTP status for ${method} ${path}`);
    }
    const raw = lines.join("\n");
    const parsed = raw.length > 0 ? (JSON.parse(raw) as T) : (undefined as T);
    return { status, body: parsed, raw };
  }

  async ok<T>(method: string, path: string, body?: unknown): Promise<T> {
    const response = await this.request<T>(method, path, body);
    if (response.status < 200 || response.status >= 300) {
      throw new Error(
        `${method} ${path} returned HTTP ${response.status}: ${response.raw.slice(0, 400)}`,
      );
    }
    return response.body;
  }

  async login(password: string): Promise<void> {
    const body = await this.ok<{ token: string }>("POST", "/api/auth/login", {
      password,
    });
    this.token = body.token;
  }
}

let tmpDir = "";
let overlayPath = "";
let baseEnv: Record<string, string> = {};
let client: ApiClient;
let userId = "";
let peerIp = "";
let cnInterface = "";
let defaultInterface = "";

function generateMasterKey(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return Buffer.from(buf).toString("base64");
}

function composeArgs(): string[] {
  if (!overlayPath) {
    throw new Error("compose overlay path not initialized");
  }
  return ["-f", BASE_COMPOSE, "-f", overlayPath, "-p", PROJECT];
}

async function run(argv: readonly string[], options: RunOptions = {}): Promise<RunResult> {
  const proc = Bun.spawn([...argv], {
    cwd: options.cwd ?? E2E_DIR,
    env: { ...(process.env as Record<string, string>), ...(options.env ?? {}) },
    stdin: options.input !== undefined ? "pipe" : "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  if (options.input !== undefined && proc.stdin) {
    proc.stdin.write(options.input);
    proc.stdin.end();
  }
  const [stdout, stderr] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  await proc.exited;
  const code = proc.exitCode ?? -1;
  if (code !== 0 && !options.failOk) {
    throw new Error(
      `${argv.join(" ")} exited ${code}\nstdout: ${stdout.trim()}\nstderr: ${stderr.trim()}`,
    );
  }
  return { stdout, stderr, code };
}

async function runTrim(
  argv: readonly string[],
  options: RunOptions = {},
): Promise<string> {
  const result = await run(argv, options);
  return result.stdout.trim();
}

async function dockerExec(
  container: string,
  argv: readonly string[],
  options: RunOptions = {},
): Promise<RunResult> {
  const execArgs = ["docker", "exec"];
  if (options.input !== undefined) {
    execArgs.push("-i");
  }
  execArgs.push(container, ...argv);
  return run(execArgs, options);
}

async function dockerExecTrim(
  container: string,
  argv: readonly string[],
  options: RunOptions = {},
): Promise<string> {
  const result = await dockerExec(container, argv, options);
  return result.stdout.trim();
}

async function waitUntil(
  timeoutMs: number,
  predicate: () => Promise<boolean>,
  label: string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      if (await predicate()) return;
    } catch (err) {
      lastError = err;
    }
    await Bun.sleep(250);
  }
  const suffix = lastError instanceof Error ? `: ${lastError.message}` : "";
  throw new Error(`timed out waiting for ${label}${suffix}`);
}

async function writeComposeOverlay(): Promise<void> {
  tmpDir = await mkdtemp(join(tmpdir(), "nsp-split-e2e-"));
  overlayPath = join(tmpDir, "docker-compose.split-tunnel.yml");
  await Bun.write(
    overlayPath,
    `services:
  nsp:
    entrypoint: ["/bin/sh", "-c"]
    command:
      - |
        ip route replace default via ${runValue("E2E_GATEWAY")} dev eth0
        exec /sbin/tini -- /usr/local/bin/nsp serve
    networks:
      e2e:
        aliases: [nsp]
        ipv4_address: ${NSP_E2E_IP}
        interface_name: eth0
        gw_priority: 100
      split_cn:
        ipv4_address: ${NSP_CN_IP}
        interface_name: eth1
        gw_priority: 10

  tester:
    command: ["sh", "-c", "sleep infinity"]
    networks:
      e2e:
        ipv4_address: ${TESTER_IP}
        interface_name: eth0

  split-cn-target:
    image: nginx:1.27-alpine
    container_name: ${CN_TARGET_CONTAINER}
    labels:
      nsp.e2e: "${runValue("E2E_RUN_ID")}"
    cap_add:
      - NET_ADMIN
    command:
      - sh
      - -c
      - |
        set -eu
        (ip route add ${WG_SUBNET} via ${NSP_CN_IP} 2>/dev/null || route add -net 10.99.99.0 netmask 255.255.255.0 gw ${NSP_CN_IP})
        printf 'split-cn\\n' > /usr/share/nginx/html/index.html
        exec nginx -g 'daemon off;'
    networks:
      split_cn:
        ipv4_address: ${CN_TARGET_IP}
        interface_name: eth0
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1/ | grep -q split-cn"]
      interval: 1s
      timeout: 2s
      retries: 30
      start_period: 1s

  split-default-target:
    image: nginx:1.27-alpine
    container_name: ${DEFAULT_TARGET_CONTAINER}
    labels:
      nsp.e2e: "${runValue("E2E_RUN_ID")}"
    cap_add:
      - NET_ADMIN
    command:
      - sh
      - -c
      - |
        set -eu
        (ip route add ${WG_SUBNET} via ${NSP_E2E_IP} 2>/dev/null || route add -net 10.99.99.0 netmask 255.255.255.0 gw ${NSP_E2E_IP})
        printf 'split-default\\n' > /usr/share/nginx/html/index.html
        exec nginx -g 'daemon off;'
    networks:
      e2e:
        ipv4_address: ${DEFAULT_TARGET_IP}
        interface_name: eth0
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1/ | grep -q split-default"]
      interval: 1s
      timeout: 2s
      retries: 30
      start_period: 1s

networks:
  e2e:
    name: ${runValue("E2E_NETWORK")}
    external: true
  split_cn:
    name: ${runValue("E2E_CN_NETWORK")}
    external: true
`,
  );
}

async function teardown(): Promise<void> {
  if (overlayPath) {
    await run(
      ["docker", "compose", ...composeArgs(), "down", "--remove-orphans", "--volumes"],
      { env: baseEnv, failOk: true },
    );
  }

  const containers = (
    await run(["docker", "ps", "-aq", "--filter", `label=${E2E_LABEL}`], {
      failOk: true,
    })
  ).stdout
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  if (containers.length > 0) {
    await run(["docker", "rm", "-fv", ...containers], { failOk: true });
  }

  // External bridges belong to the wrapper and survive the pre-start sweep.
}

async function buildNspImage(): Promise<void> {
  if (process.env["NO_BUILD"] === "1") return;
  const source = await runTrim(["git", "rev-parse", "HEAD"], { cwd: REPO_ROOT });
  const existing = await run([
    "docker",
    "image",
    "inspect",
    runValue("E2E_NSP_IMAGE"),
    "--format",
    "{{ index .Config.Labels \"nsp.e2e.source\" }} {{ index .Config.Labels \"nsp.e2e.recipe\" }}",
  ], {
    failOk: true,
  });
  if (
    existing.code === 0 &&
    existing.stdout.trim() === `${source} ${IMAGE_RECIPE}` &&
    process.env["SPLIT_E2E_REBUILD"] !== "1"
  ) {
    return;
  }

  const dockerfile = join(tmpDir, "Dockerfile.nsp-e2e");
  await Bun.write(
    dockerfile,
    `# syntax=docker/dockerfile:1.7
FROM rust:1.96.0-alpine AS build
RUN apk add --no-cache musl-dev pkgconfig perl make bash sqlite-static
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY rust-toolchain.toml ./
COPY .cargo ./.cargo
COPY crates ./crates
COPY migrations ./migrations
RUN mkdir -p ui/dist && printf '<!doctype html><html><body><div id="root"></div></body></html>\\n' > ui/dist/index.html
ENV RUSTFLAGS="-C target-feature=+crt-static"
RUN rustup target add x86_64-unknown-linux-musl \\
 && cargo build --release --target x86_64-unknown-linux-musl -p nsp \\
 && strip target/x86_64-unknown-linux-musl/release/nsp

FROM alpine:3.20
RUN apk add --no-cache iproute2 iptables ipset wireguard-tools ca-certificates tini \\
 && addgroup -S nsp && adduser -S -G nsp -H -D nsp \\
 && mkdir -p /work/data /etc/nsp \\
 && chown -R nsp:nsp /work
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/nsp /usr/local/bin/nsp
ENV NSP_DB=/work/data/proxy.db \\
    NSP_WORK_DIR=/work \\
    NSP_JSON_LOGS=true \\
    RUST_LOG=info
EXPOSE 80 443 4433 4433/udp 51820/udp
VOLUME ["/work"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/nsp"]
CMD ["serve"]
`,
  );

  await run(
    [
      "docker",
      "build",
      "--progress=plain",
      "--label",
      `nsp.e2e.source=${source}`,
      "--label",
      `nsp.e2e.recipe=${IMAGE_RECIPE}`,
      "-f",
      dockerfile,
      "-t",
      runValue("E2E_NSP_IMAGE"),
      REPO_ROOT,
    ],
    {
      cwd: REPO_ROOT,
      env: { DOCKER_BUILDKIT: "1" },
    },
  );
}

async function startStack(): Promise<void> {
  await writeComposeOverlay();
  baseEnv = {
    NSP_MASTER_KEY: process.env["NSP_MASTER_KEY"] ?? generateMasterKey(),
    NSP_ADMIN_PASSWORD: process.env["NSP_ADMIN_PASSWORD"] ?? "changeme-e2e",
    NSP_METRICS_TOKEN: process.env["NSP_METRICS_TOKEN"] ?? "e2e-metrics-secret",
  };
  await teardown();
  await buildNspImage();
  await run(
    ["docker", "compose", ...composeArgs(), "up", "--build", "-d"],
    { env: baseEnv },
  );
  await waitUntil(
    30_000,
    async () => {
      const result = await dockerExec(
        TESTER_CONTAINER,
        ["curl", "-fsS", "http://nsp:8443/api/healthz"],
        { failOk: true },
      );
      return result.code === 0;
    },
    "nsp healthz from tester",
  );
  await waitUntil(
    30_000,
    async () => {
      const cn = await containerHealth(CN_TARGET_CONTAINER);
      const def = await containerHealth(DEFAULT_TARGET_CONTAINER);
      return cn === "healthy" && def === "healthy";
    },
    "target container healthchecks",
  );
  await dockerExec(NSP_CONTAINER, [
    "ip",
    "route",
    "replace",
    "default",
    "via",
    runValue("E2E_GATEWAY"),
    "dev",
    "eth0",
  ]);
}

async function containerHealth(container: string): Promise<string> {
  return runTrim(
    [
      "docker",
      "inspect",
      "-f",
      "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
      container,
    ],
    { failOk: true },
  );
}

async function interfaceForIp(container: string, ip: string): Promise<string> {
  const output = await dockerExecTrim(container, ["ip", "-o", "-4", "addr", "show"]);
  for (const line of output.split("\n")) {
    if (!line.includes(`inet ${ip}/`)) continue;
    const match = /^\d+:\s+([^\s:]+)/.exec(line);
    if (match?.[1]) return match[1].split("@", 1)[0] ?? match[1];
  }
  throw new Error(`could not find interface for ${ip} in ${container}:\n${output}`);
}

async function defaultRouteInterface(container: string): Promise<string> {
  const output = await dockerExecTrim(container, ["ip", "route", "show", "default"]);
  const match = /\bdev\s+(\S+)/.exec(output);
  if (!match?.[1]) {
    throw new Error(`could not parse default route interface from: ${output}`);
  }
  return match[1];
}

async function generatePeerKeypair(): Promise<{
  privateKey: string;
  publicKey: string;
}> {
  const output = await dockerExecTrim(TESTER_CONTAINER, [
    "sh",
    "-c",
    "priv=$(wg genkey); pub=$(printf '%s' \"$priv\" | wg pubkey); printf '%s\\n%s\\n' \"$priv\" \"$pub\"",
  ]);
  const [privateKey, publicKey] = output.split("\n");
  if (!privateKey || !publicKey) {
    throw new Error(`wg key generation returned malformed output: ${output}`);
  }
  return { privateKey, publicKey };
}

async function setupWireguardPeer(): Promise<void> {
  const status = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
  const { privateKey, publicKey } = await generatePeerKeypair();
  const user = await client.ok<User>("POST", "/api/users", {
    name: `split-${crypto.randomUUID().slice(0, 8)}`,
  });
  userId = user.id;
  const enable = await client.ok<WgEnableResponse>(
    "POST",
    `/api/users/${userId}/wg`,
    { public_key: publicKey },
  );
  peerIp = enable.peer.allowed_ip;
  const psk = enable.secrets?.preshared_key ?? "";
  await waitUntil(
    10_000,
    async () => {
      const current = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
      return current.running && current.backend === "kernel" && current.total_peers >= 1;
    },
    "server WG peer installation",
  );

  await dockerExec(TESTER_CONTAINER, ["ip", "link", "del", WG_IF], { failOk: true });
  await dockerExec(TESTER_CONTAINER, ["ip", "link", "add", WG_IF, "type", "wireguard"]);
  await dockerExec(TESTER_CONTAINER, ["ip", "address", "add", `${peerIp}/32`, "dev", WG_IF]);
  await dockerExec(TESTER_CONTAINER, ["sh", "-c", "cat > /tmp/split-wg-private"], {
    input: privateKey,
  });
  await dockerExec(TESTER_CONTAINER, ["sh", "-c", "cat > /tmp/split-wg-psk"], {
    input: psk,
  });

  const wgSet = [
    "wg",
    "set",
    WG_IF,
    "private-key",
    "/tmp/split-wg-private",
    "peer",
    status.server_public_key,
  ];
  if (psk) {
    wgSet.push("preshared-key", "/tmp/split-wg-psk");
  }
  wgSet.push(
    "endpoint",
    `${NSP_E2E_IP}:51820`,
    "allowed-ips",
    `${CN_TARGET_IP}/32,${DEFAULT_TARGET_IP}/32,10.99.99.1/32`,
    "persistent-keepalive",
    "5",
  );
  await dockerExec(TESTER_CONTAINER, wgSet);
  await dockerExec(TESTER_CONTAINER, ["ip", "link", "set", WG_IF, "up"]);
  await dockerExec(TESTER_CONTAINER, [
    "ip",
    "route",
    "replace",
    `${CN_TARGET_IP}/32`,
    "dev",
    WG_IF,
  ]);
  await dockerExec(TESTER_CONTAINER, [
    "ip",
    "route",
    "replace",
    `${DEFAULT_TARGET_IP}/32`,
    "dev",
    WG_IF,
  ]);
  await dockerExec(TESTER_CONTAINER, [
    "ip",
    "route",
    "replace",
    "10.99.99.1/32",
    "dev",
    WG_IF,
  ]);
  try {
    await waitUntil(
      10_000,
      async () => {
        const result = await dockerExec(
          TESTER_CONTAINER,
          ["ping", "-c", "1", "-W", "3", "10.99.99.1"],
          { failOk: true },
        );
        return result.code === 0;
      },
      "WG peer handshake with server",
    );
  } catch (err) {
    throw new Error(
      `${err instanceof Error ? err.message : String(err)}\n${await routingDiagnostics()}`,
    );
  }
}

async function configureSplitTunnel(): Promise<void> {
  cnInterface = await interfaceForIp(NSP_CONTAINER, NSP_CN_IP);
  defaultInterface = await defaultRouteInterface(NSP_CONTAINER);
  expect(cnInterface).toBe("eth1");
  expect(defaultInterface).toBe("eth0");

  await dockerExec(NSP_CONTAINER, [
    "sh",
    "-c",
    [
      "mkdir -p /etc/iproute2/rt_tables.d",
      "printf '200 nsp_cn\\n201 nsp_default\\n' > /etc/iproute2/rt_tables.d/nsp.conf",
      "ip route replace blackhole 192.0.2.1/32 table nsp_cn",
      "ip route replace blackhole 192.0.2.2/32 table nsp_default",
      `printf '${CN_TARGET_IP}/32\\n' > ${CN_LIST_PATH}`,
    ].join(" && "),
  ]);

  await client.ok("PUT", "/api/split-tunnel", {
    enabled: true,
    interface_cn: cnInterface,
    interface_default: "",
    source: `file://${CN_LIST_PATH}`,
    refresh_interval_secs: 86_400,
    mark_outbound_proxies: true,
    mark_cn: 0x100,
    mark_default: 0x101,
  });
  const refresh = await client.ok<{
    content_hash: string;
    fetched_at: number;
    entries_count: number;
  }>("POST", "/api/split-tunnel/refresh");
  expect(refresh.entries_count).toBe(1);
}

async function curlFromPeer(ip: string, query: string, failOk = false): Promise<RunResult> {
  return dockerExec(
    TESTER_CONTAINER,
    [
      "curl",
      "--interface",
      WG_IF,
      "--connect-timeout",
      "5",
      "--max-time",
      "10",
      "-sS",
      `http://${ip}/?${query}`,
    ],
    { failOk },
  );
}

async function logsContain(container: string, needle: string): Promise<boolean> {
  const logs = await runTrim(["docker", "logs", container], { failOk: true });
  return logs.includes(needle);
}

async function routingDiagnostics(): Promise<string> {
  const nsp = await dockerExecTrim(NSP_CONTAINER, [
    "sh",
    "-c",
    [
      "echo '--- ip rule ---'",
      "ip rule",
      "echo '--- nsp_cn ---'",
      "ip route show table nsp_cn || true",
      "echo '--- nsp_default ---'",
      "ip route show table nsp_default || true",
      "echo '--- mangle ---'",
      "iptables-save -t mangle || true",
      "echo '--- filter ---'",
      "iptables-save -t filter || true",
      "echo '--- nat ---'",
      "iptables-save -t nat || true",
      "echo '--- wg show nsp ---'",
      "wg show wg0 || true",
    ].join("; "),
  ]);
  const peer = await dockerExecTrim(TESTER_CONTAINER, [
    "sh",
    "-c",
    "echo '--- peer routes ---'; ip route; echo '--- wg show ---'; wg show wg0 || true",
  ]);
  const cnLogs = await runTrim(["docker", "logs", CN_TARGET_CONTAINER], {
    failOk: true,
  });
  const defaultLogs = await runTrim(["docker", "logs", DEFAULT_TARGET_CONTAINER], {
    failOk: true,
  });
  return [
    "=== nsp ===",
    nsp,
    "=== peer ===",
    peer,
    "=== cn-target logs ===",
    cnLogs.slice(-2000),
    "=== default-target logs ===",
    defaultLogs.slice(-2000),
  ].join("\n");
}

beforeAll(async () => {
  await startStack();
  client = new ApiClient();
  await client.login(baseEnv["NSP_ADMIN_PASSWORD"] ?? "changeme-e2e");
  await setupWireguardPeer();
  await configureSplitTunnel();
}, 600_000);

afterAll(async () => {
  await dockerExec(TESTER_CONTAINER, ["ip", "link", "del", WG_IF], { failOk: true });
  if (client && userId) {
    await client.request("DELETE", `/api/users/${userId}`).catch(() => undefined);
  }
  await teardown();
  if (tmpDir) {
    await rm(tmpDir, { recursive: true, force: true });
  }
}, 60_000);

describe("phase 22 - split-tunnel routing", () => {
  test("status reflects refreshed CN ipset", async () => {
    const status = await client.ok<SplitTunnelStatus>(
      "GET",
      "/api/split-tunnel/status",
    );
    expect(status.enabled).toBe(true);
    expect(status.interface_cn).toBe(cnInterface);
    expect(status.interface_default).toBe("");
    expect(status.mark_cn).toBe(0x100);
    expect(status.mark_default).toBe(0x101);
    expect(status.degraded).toBe(false);
    expect(status.degraded_reason).toBeNull();
    expect(status.ipset?.entries).toBeGreaterThanOrEqual(1);
    expect(status.ipset?.content_hash).toMatch(/^blake3:[0-9a-f]{64}$/);
    expect(status.ipset?.last_refresh_at).not.toBeNull();
  });

  test("WG peer reaches CN target through eth1 and default target through eth0", async () => {
    const cn = await curlFromPeer(CN_TARGET_IP, "via=wg-cn", true);
    if (cn.code !== 0 || cn.stdout.trim() !== "split-cn") {
      throw new Error(
        `CN curl returned code=${cn.code} stdout=${JSON.stringify(cn.stdout)} stderr=${JSON.stringify(cn.stderr)}\n${await routingDiagnostics()}`,
      );
    }
    await waitUntil(
      5_000,
      () => logsContain(CN_TARGET_CONTAINER, "GET /?via=wg-cn"),
      "cn-target access log entry",
    );
    await waitUntil(
      5_000,
      () => logsContain(CN_TARGET_CONTAINER, peerIp),
      "cn-target sees WG peer source IP",
    );

    const def = await curlFromPeer(DEFAULT_TARGET_IP, "via=wg-default");
    expect(def.stdout.trim()).toBe("split-default");
    await waitUntil(
      5_000,
      () => logsContain(DEFAULT_TARGET_CONTAINER, "GET /?via=wg-default"),
      "default-target access log entry",
    );
  }, 30_000);

  test("default route survives eth1 teardown while CN route stops", async () => {
    await dockerExec(NSP_CONTAINER, ["ip", "link", "set", "dev", "eth1", "down"]);

    const def = await curlFromPeer(DEFAULT_TARGET_IP, "via=wg-default-eth1-down", true);
    if (def.code !== 0 || def.stdout.trim() !== "split-default") {
      throw new Error(
        `default curl returned code=${def.code} stdout=${JSON.stringify(def.stdout)} stderr=${JSON.stringify(def.stderr)}\n${await routingDiagnostics()}`,
      );
    }
    await waitUntil(
      5_000,
      () => logsContain(DEFAULT_TARGET_CONTAINER, "GET /?via=wg-default-eth1-down"),
      "default-target access log after eth1 down",
    );

    const cn = await curlFromPeer(CN_TARGET_IP, "via=wg-cn-eth1-down", true);
    expect(cn.code).not.toBe(0);
  }, 20_000);

  // PLAN-009 Risks tracks userspace WG parity separately.
  it.todo("userspace WG variant");
});
