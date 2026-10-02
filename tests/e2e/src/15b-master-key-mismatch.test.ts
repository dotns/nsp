// PHASE: 15b-master-key-mismatch; OWNER: ops-risk-mk-rotate; QUARANTINED: false; SINCE: 2026-05-22
import { runValue } from "./lib/run-scope.ts";
import { beforeAll, describe, expect, test } from "bun:test";
import { Client } from "./lib/client.ts";
import { dockerStop, NSP_CONTAINER, sqliteAgainstNspDb } from "./lib/docker.ts";
import { sh } from "./lib/sh.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type { ProxyEnableResponse, User, WgEnableResponse } from "./lib/types.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";

const ACTIVE = process.env["E2E_MODE"] === "mk-rotate";
let client: Client;
let userId = "";
let peerId = "";

async function logs(): Promise<string> {
  const r = await sh(["docker", "logs", "--tail", "300", NSP_CONTAINER], { failOk: true });
  return `${r.stdout}\n${r.stderr}`;
}

async function workVolume(): Promise<string> {
  const r = await sh(["docker", "inspect", "-f", "{{range .Mounts}}{{if eq .Destination \"/work\"}}{{.Name}}{{end}}{{end}}", NSP_CONTAINER]);
  const name = r.stdout.trim();
  if (!name) throw new Error("could not resolve /work volume name");
  return name;
}

async function bootWithSecondKey(volume: string): Promise<void> {
  await sh(["docker", "rm", NSP_CONTAINER]);
  await sh([
    "docker", "run", "-d", "--name", NSP_CONTAINER, "--hostname", "nsp",
    "--label", runValue("E2E_LABEL"), "--network", runValue("E2E_NETWORK"), "--ip", runValue("E2E_NSP_IP"), "--network-alias", "nsp",
    "--cap-add", "NET_ADMIN", "--device-cgroup-rule", "c 10:200 rwm",
    "--sysctl", "net.ipv4.ip_forward=1", "--mount", `source=${volume},target=/work`,
    "-e", `NSP_MASTER_KEY=${process.env["NSP_MASTER_KEY_B"]}`,
    "-e", `NSP_ADMIN_PASSWORD=${env.adminPassword}`,
    "-e", "NSP_TLS=true", "-e", "NSP_LISTEN=0.0.0.0:8443",
    "-e", "NSP_WG=true", "-e", "NSP_WG_BACKEND=userspace",
    "-e", "NSP_WG_INTERFACE=wg0", "-e", "NSP_WG_SUBNET=10.99.99.0/24",
    "-e", "NSP_PROXY=true", "-e", "NSP_PROXY_BIND=0.0.0.0",
    "-e", "NSP_OBFUSCATION=true", "-e", "NSP_OBFUSCATION_ENABLED=true",
    "-e", "NSP_OBFUSCATION_LISTEN=0.0.0.0:443",
    "-e", "NSP_OBFUSCATION_UPSTREAM=127.0.0.1:51820",
    "-e", "RUST_LOG=nsp=debug,nsp_wg_driver=debug,nsp_proxy_driver=debug,info",
    "--entrypoint", "/bin/sh", runValue("E2E_NSP_IMAGE"), "-c",
    "mkdir -p /dev/net && { [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200; } && exec /sbin/tini -- /usr/local/bin/nsp serve",
  ]);
}

beforeAll(async () => {
  if (!ACTIVE) return;
  client = await bootstrapClient();
  const user = await client.ok<User>("POST", "/api/users", { name: `mk-mismatch-${uniqueSuffix()}` });
  userId = user.id;
  const peer = await client.ok<WgEnableResponse>("POST", `/api/users/${userId}/wg/peers`, { label: "sealed" });
  peerId = peer.peer.id;
  await client.ok<ProxyEnableResponse>("POST", `/api/users/${userId}/proxy`);
  await client.ok("POST", `/api/users/${userId}/wg/peers/${peerId}/tunnel`);
  const volume = await workVolume();
  await dockerStop();
  await sqliteAgainstNspDb("DELETE FROM server_config WHERE key IN ('wg_server_private_key','wg_server_public_key')");
  await bootWithSecondKey(volume);
  await waitForApi(env.base, 30_000);
  client = new Client(env.base);
  await client.login(env.adminPassword);
});

describe.skipIf(!ACTIVE)("phase 15b - master-key mismatch on restart", () => {
  test("process stays up and healthz is green under the second key", async () => {
    expect(await waitForApi(env.base, 5_000)).toBe(true);
    const ps = await sh(["docker", "inspect", "-f", "{{.State.Running}}", NSP_CONTAINER]);
    expect(ps.stdout.trim()).toBe("true");
  });

  test("sealed-row apply failures are logged without panicking", async () => {
    const got = await waitUntil(10_000, async () => {
      const text = await logs();
      return /aead decrypt|proxy spawn failed|reconcile/i.test(text) ? text : false;
    }, { label: "mismatch warning in nsp logs" });
    expect(got).not.toMatch(/panicked at|thread '.*' panicked/i);
  });

  test("wg, proxy, and tunnel rows remain visible through the API", async () => {
    const peers = await client.ok<Array<{ id: string; has_psk: boolean }>>("GET", `/api/users/${userId}/wg/peers`);
    expect(peers.find((p) => p.id === peerId)?.has_psk).toBe(true);
    expect((await client.status("GET", `/api/users/${userId}/proxy`)).status).toBe(200);
    expect((await client.status("GET", `/api/users/${userId}/wg/peers/${peerId}/profile?mode=quic`)).status).toBe(200);
  });
});
