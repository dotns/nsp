import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runValue } from "./run-scope.ts";
import { sh, type ShResult } from "./sh.ts";
import { waitUntil } from "./wait.ts";

export async function proxyTraffic(service: Record<string, any>, username: string, password: string, http = false): Promise<ShResult & { authenticationRejected: boolean }> {
  const host = runValue("E2E_NSP_IP");
  const target = runValue("NSP_BASE") + "/api/healthz";
  const credentials = `${username}:${password}`;
  const args = http
    ? ["-p", "-x", `http://${host}:${service.http_connect_port}`, "--proxy-user", credentials]
    : ["--socks5-hostname", `${host}:${service.socks5_port}`, "--proxy-user", credentials];
  const result = await sh(["curl", "-sSk", "--max-time", "5", "--write-out", "\nCONNECT_STATUS=%{http_connect}\n", ...args, target], { failOk: true });
  return { ...result, authenticationRejected: http
    ? result.code === 56 && result.stdout.endsWith("\nCONNECT_STATUS=407\n")
    : result.code === 97 && /user was rejected by the SOCKS5 server/i.test(result.stderr) };

}

async function ssLocal(service: Record<string, any>, psk: string) {
  const dir = await mkdtemp(join(tmpdir(), "managed-ss-"));
  const port = await unusedTcpPort();
  const file = join(dir, "client.json");
  await Bun.write(file, JSON.stringify({ server: runValue("E2E_NSP_IP"), server_port: service.ss_shared_port,
    method: "2022-blake3-aes-128-gcm", password: `${service.ss_identity_key}:${psk}`, local_address: "127.0.0.1", local_port: port }));
  const proc = Bun.spawn(["sslocal", "-c", file], { stdout: "ignore", stderr: "pipe" });
  const diagnostic = new Response(proc.stderr).text();
  const close = async () => { proc.kill(); await proc.exited; await diagnostic; await rm(dir, { recursive: true, force: true }); };
  try {
    await waitUntil(5_000, async () => {
      if (proc.exitCode !== null) throw new Error(`sslocal exited: ${await diagnostic}`);
      try { const socket = await Bun.connect({ hostname: "127.0.0.1", port, socket: { data() {}, open(socket) { socket.end(); }, error() {} } }); socket.end(); return true; } catch { return false; }
    }, { label: "sslocal listener" });
    return { port, close };
  } catch (error) { await close(); throw error; }
}

export async function ssTraffic(service: Record<string, any>, psk: string): Promise<ShResult> {
  const local = await ssLocal(service, psk);
  try { return await sh(["curl", "-sk", "--max-time", "5", "--socks5-hostname", `127.0.0.1:${local.port}`, runValue("NSP_BASE") + "/api/healthz"], { failOk: true }); }
  finally { await local.close(); }
}

export function requireTraffic(result: ShResult): void {
  if (result.code !== 0 || !result.stdout.includes('"ok":true')) throw new Error("positive traffic control failed");
}

export async function proxyDenied(service: Record<string, any>, username: string, password: string,
  control: { username: string; password: string }, http = false): Promise<boolean> {
  requireTraffic(await proxyTraffic(service, control.username, control.password, http));
  const result = await proxyTraffic(service, username, password, http);
  requireTraffic(await proxyTraffic(service, control.username, control.password, http));
  if (result.code === 0) return false;
  if (!result.authenticationRejected) throw new Error("proxy failure has no authentication rejection witness");
  return true;
}

export async function ssDenied(service: Record<string, any>, psk: string, controlPsk: string): Promise<void> {
  requireTraffic(await ssTraffic(service, controlPsk));
  const since = new Date().toISOString();
  const result = await ssTraffic(service, psk);
  const logs = await sh(["docker", "logs", "--since", since, runValue("E2E_NSP_CONTAINER")]);
  requireTraffic(await ssTraffic(service, controlPsk));
  // AEAD2022 does not send an authentication response. Observe its server-side
  // identity rejection, rather than inferring denial from a disconnected client.
  if (![28, 52, 56, 97].includes(result.code)
    || !(logs.stdout + logs.stderr).split("\n").some((line) => line.includes("ss tcp handshake failed") && line.includes("invalid client user identity"))) {
    throw new Error("SS failure has no server authentication rejection witness");
  }
}

async function liveCurl(args: string[], closeTransport: () => Promise<void>) {
  const proc = Bun.spawn(["curl", "-sNk", "--max-time", "90", ...args, runValue("MOCK_CONTROL_BASE") + "/__test__/stream"], { stdout: "pipe", stderr: "pipe" });
  const reader = proc.stdout.getReader();
  const diagnostic = new Response(proc.stderr).text();
  const close = async () => { proc.kill(); await proc.exited; await reader.cancel(); await diagnostic; await closeTransport(); };
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const first = await Promise.race([reader.read(), new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("live traffic never arrived")), 10_000); })]);
    if (!first.value || !new TextDecoder().decode(first.value).includes("live")) throw new Error("live stream has no traffic");
    let chunks = 1;
    const drain = (async () => { while (!(await reader.read()).done) chunks++; })();
    const assertActive = async () => {
      const before = chunks;
      await waitUntil(5_000, async () => {
        if (proc.exitCode !== null) throw new Error("positive live stream control exited");
        return chunks > before;
      }, { label: "positive live traffic continues" });
    };
    const assertRevoked = async () => {
      await waitUntil(10_000, async () => proc.exitCode !== null, { label: "live managed session revoked" });
      if (![0, 18, 52, 56].includes(proc.exitCode!)) throw new Error("live stream ended for an unrelated process failure");
    };
    return { proc, assertActive, assertRevoked, close: async () => { await close(); await drain.catch(() => undefined); } };
  } catch (error) { await close(); throw error; }
  finally { if (timer) clearTimeout(timer); }
}

export async function liveProxy(service: Record<string, any>, username: string, password: string, http = false) {
  const host = runValue("E2E_NSP_IP");
  const args = http ? ["-p", "-x", `http://${host}:${service.http_connect_port}`] : ["--socks5-hostname", `${host}:${service.socks5_port}`];
  return liveCurl([...args, "--proxy-user", `${username}:${password}`], async () => {});
}
export async function liveSs(service: Record<string, any>, psk: string) {
  const local = await ssLocal(service, psk);
  return liveCurl(["--socks5-hostname", `127.0.0.1:${local.port}`], local.close);
}

async function unusedTcpPort(): Promise<number> {
  const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
  const port = server.port!; server.stop(); return port;
}

export async function wgClient(service: Record<string, any>, privateKey: string, psk: string, address: string, endpoint?: string) {
  const dir = await mkdtemp(join(tmpdir(), "managed-wg-"));
  const name = `mw${crypto.randomUUID().replaceAll("-", "").slice(0, 10)}`;
  const serverAddress = service.wg_reserved_addresses[0];
  if (!serverAddress) throw new Error("descriptor has no WG service address");
  try {
    // This is a client only. The enrolled server must use the userspace backend.
    // An unavailable client netlink implementation is a failure, never a skip.
    await sh(["ip", "link", "add", name, "type", "wireguard"]);
    await sh(["ip", "address", "add", `${address}/32`, "dev", name]);
    const keyPath = join(dir, "private.key"); const pskPath = join(dir, "psk.key");
    await Bun.write(keyPath, privateKey); await Bun.write(pskPath, psk);
    await sh(["wg", "set", name, "private-key", keyPath, "peer", service.wg_public_key, "preshared-key", pskPath,
      "endpoint", endpoint ?? `${runValue("E2E_NSP_IP")}:${service.wg_port}`, "allowed-ips", `${serverAddress}/32`, "persistent-keepalive", "1"]);
    await sh(["ip", "link", "set", name, "mtu", "1280", "up"]);
    await sh(["ip", "route", "replace", `${serverAddress}/32`, "dev", name]);
    return {
      name,
      ping: async () => {
        await sh(["ip", "route", "replace", `${serverAddress}/32`, "dev", name]);
        return sh(["ping", "-c", "1", "-W", "2", "-I", name, serverAddress], { failOk: true });
      },
      close: async () => { await sh(["ip", "link", "del", name]); await rm(dir, { recursive: true, force: true }); },
    };
  } catch (error) {
    await sh(["ip", "link", "del", name], { failOk: true });
    await rm(dir, { recursive: true, force: true });
    throw error;
  }
}

export function companion(service: Record<string, any>, psk: string, localPort: number) {
  if (!service.quic_cert_pin || !service.quic_profile) throw new Error("managed QUIC descriptor is missing");
  const proc = Bun.spawn(["/usr/local/bin/nsp-quic-tun", "client", "--remote", `${runValue("E2E_NSP_IP")}:${service.quic_port}`,
    "--sni", service.quic_profile.server_name, "--pin", service.quic_cert_pin, "--psk", psk, "--local", `127.0.0.1:${localPort}`, "--mode", "auto"],
    { stdout: "ignore", stderr: "pipe" });
  const diagnostic = new Response(proc.stderr).text();
  return { proc, diagnostic, close: async () => { proc.kill(); await proc.exited; await diagnostic; } };
}

export function requireCompanionDenial(code: number | null, diagnostic: string): void {
  if (code !== 1 || !/(?:HelloDenied\(AuthFailed\)|server denied Hello: AuthFailed)/.test(diagnostic)) {
    throw new Error("companion exited without an authenticated Hello rejection");
  }
}
