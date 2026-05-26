// PHASE: 21-wg-userspace; OWNER: wg-userspace-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 21 — WireGuard userspace (gotatun + TUN) data plane.
//
// Conditional: self-skips when the runner has not selected the
// `wg-userspace` overlay. The overlay layers
// `docker-compose.gotatun.yml` over the base stack which sets
// `NSP_WG_BACKEND=userspace`, mounts /dev/net/tun, and surfaces
// `E2E_WG_BACKEND=userspace` to the tester so we can gate this
// file alongside `01-wg-control` (backend-aware) and
// `08-data-plane` (skips in userspace mode).
//
// Scenarios:
//   1. `/api/protocol/wg/status` reports the userspace backend up
//      with the seeded subnet — proves the runtime selected the
//      gotatun path and the TUN bring-up + initial peers succeeded.
//   2. Real ICMP packet over wg0: enable a WG user, attach a
//      kernel-WG client peer inside the tester container, then
//      `ping 10.99.99.1` through the tunnel. gotatun decrypts the
//      ICMP echo on the nsp side, the host kernel replies, and
//      gotatun re-encrypts the reply back to the tester.
//
// Implementation note — TUN address assignment:
//   gotatun creates the TUN device without binding an IPv4 to it
//   (kernel backend assigns the host-side address via
//   `InterfaceConfiguration.addresses`; userspace deliberately does
//   not — see comment on `BackendBringUp.subnet` in wg-driver).
//   For ICMP echo replies to actually originate from the nsp side
//   the host kernel needs to recognise 10.99.99.1 as local, so the
//   test assigns it via `ip addr add` from inside the nsp container
//   before driving traffic. This is a deliberate test-side
//   workaround for an nsp gap (the userspace backend should plumb
//   the address itself); per PLAN-002 constraints we cannot edit
//   nsp source, so the assignment lives here.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { unlink } from "node:fs/promises";

import type { Client } from "./lib/client.ts";
import { dockerExec } from "./lib/docker.ts";
import { quarantined } from "./lib/quarantine.ts";
import { generateWgKeypair, resolveHost, sh, shTrim } from "./lib/sh.ts";
import { bootstrapClient, env, uniqueSuffix } from "./lib/setup.ts";
import type {
  User,
  WgEnableResponse,
  WgStatus,
} from "./lib/types.ts";

const USERSPACE_MODE = process.env["E2E_WG_BACKEND"] === "userspace";

// The kernel WG client these two sub-cases stand up inside the tester
// hits the same containerised-netlink wall as phase 08 (`ip link add
// wg0 type wireguard` is unavailable), so they are quarantined rather
// than failed. The gotatun userspace data plane is still exercised by
// the surrounding control-plane assertions; the packet-level proof is
// deferred to a host with kernel WG netlink. See quarantine.json.
const Q_CLIENT = quarantined(
  "21-wg-userspace",
  "kernel WG client comes up inside tester",
);
const Q_PING = quarantined(
  "21-wg-userspace",
  "ping over wg0 — gotatun carries real ICMP",
);
const WG_IF = "wgtest21";
const NSP_WG_IF = "wg0";
const SERVER_WG_IP = "10.99.99.1";
const SERVER_WG_CIDR = `${SERVER_WG_IP}/24`;

let client: Client;
let userId = "";
let peerIp = "";
let privateKey = "";
let publicKey = "";
let psk = "";
let serverPubkey = "";

async function writeTmp(content: string): Promise<string> {
  const path = `/tmp/${crypto.randomUUID()}`;
  await Bun.write(path, content);
  return path;
}

/**
 * Assign the server-side WG IP to the gotatun-managed TUN inside
 * the nsp container. Idempotent: a second `ip addr add` for the
 * same address returns "File exists" and exits non-zero — we
 * tolerate that with `failOk` so re-runs are safe.
 */
async function ensureServerWgAddress(): Promise<void> {
  await dockerExec(["ip", "link", "set", NSP_WG_IF, "up"], { failOk: true });
  await dockerExec(
    ["ip", "addr", "add", SERVER_WG_CIDR, "dev", NSP_WG_IF],
    { failOk: true },
  );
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

beforeAll(async () => {
  if (!USERSPACE_MODE) return;
  client = await bootstrapClient();
  const suffix = uniqueSuffix();

  const status = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
  serverPubkey = status.server_public_key;

  await ensureServerWgAddress();

  ({ privateKey, publicKey } = await generateWgKeypair());

  const user = await client.ok<User>("POST", "/api/users", {
    name: `usp-${suffix}`,
  });
  userId = user.id;
  const enable = await client.ok<WgEnableResponse>(
    "POST",
    `/api/users/${userId}/wg`,
    { public_key: publicKey },
  );
  peerIp = enable.peer.allowed_ip;
  psk = enable.secrets?.preshared_key ?? "";
});

afterAll(async () => {
  if (!USERSPACE_MODE) return;
  await sh(["ip", "link", "del", WG_IF], { failOk: true });
  if (client && userId) {
    await client.status("DELETE", `/api/users/${userId}`);
  }
});

describe.skipIf(!USERSPACE_MODE)(
  "phase 21 — WG userspace data plane (gotatun + TUN)",
  () => {
    test("availability reports userspace backend running", async () => {
      const wg = await client.ok<WgStatus>("GET", "/api/protocol/wg/status");
      expect(wg.backend).toBe("userspace");
      expect(wg.available).toBe(true);
      expect(wg.running).toBe(true);
      expect(wg.interface).toBe(NSP_WG_IF);
      expect(wg.subnet).toBe("10.99.99.0/24");
      expect(wg.listen_port).toBe(51820);
      expect(wg.server_public_key).toBeTruthy();
    });

    test.skipIf(Q_CLIENT.skip)(Q_CLIENT.displayName, async () => {
      await setupTunnel();
      // `wg show` lists the configured peer — proves the keypair
      // and endpoint made it onto the kernel interface. No
      // handshake assertion yet; that takes a packet to drive.
      const peers = await shTrim(["wg", "show", WG_IF, "peers"]);
      expect(peers).toContain(serverPubkey);
    });

    test.skipIf(Q_PING.skip)(Q_PING.displayName, async () => {
      const r = await sh(
        ["ping", "-c", "3", "-W", "5", "-i", "0.3", SERVER_WG_IP],
        { failOk: true },
      );
      if (r.code !== 0) {
        throw new Error(
          `ping ${SERVER_WG_IP} failed (code=${r.code})\nstdout: ${r.stdout}\nstderr: ${r.stderr}`,
        );
      }
      expect(r.stdout).toMatch(/time=[0-9.]+ ms/);
    });
  },
);
