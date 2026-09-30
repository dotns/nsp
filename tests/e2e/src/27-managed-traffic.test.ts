// PHASE: 27-managed-traffic; OWNER: managed-traffic-suite; QUARANTINED: false; SINCE: 2026-09-30
import { describe, expect, test } from "bun:test";
import { captures, center, descriptor, managedSettings, publish, richUser } from "./lib/managed-center.ts";
import { companion, liveProxy, liveSs, proxyTraffic, ssTraffic, wgClient } from "./lib/managed-traffic.ts";
import { bootstrapClient } from "./lib/setup.ts";
import { dockerExec, dockerRestart } from "./lib/docker.ts";
import { generateWgKeypair, sh } from "./lib/sh.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";
import { runValue } from "./lib/run-scope.ts";
import { captureWgPacket } from "./lib/managed-wg-diagnostics.ts";

const managed = process.env["E2E_CONTROL_MODE"] === "managed";
function secret(bytes: number): string { return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64"); }

if (managed) describe("center-supplied managed traffic", () => {
  test("SS, SOCKS5 and HTTP CONNECT credentials rotate and revoke live access", async () => {
    const service = await descriptor();
    for (const capability of ["ss", "socks5", "http_connect"]) expect(service.capabilities).toContain(capability);
    await sh(["sslocal", "--version"]);
    const user = richUser("managed-traffic");
    const first = secret(16); const second = secret(16);
    const password = secret(24); const rotatedPassword = secret(24);
    user.ss = { psk: first }; user.proxy = { username: "managed-traffic", password };
    await publish({ kind: "full", cursor: "traffic-installed", users: [user], settings: managedSettings(service), firewall: [] });
    for (const result of [await ssTraffic(service, first), await proxyTraffic(service, user.proxy.username, password), await proxyTraffic(service, user.proxy.username, password, true)]) {
      expect(result.code).toBe(0); expect(result.stdout).toContain('"ok":true');
    }
    user.ss.psk = second; user.proxy.password = rotatedPassword;
    await publish({ kind: "delta", cursor: "traffic-rotated", upsert: [user] });
    expect((await ssTraffic(service, first)).code).not.toBe(0);
    expect((await proxyTraffic(service, user.proxy.username, password)).code).not.toBe(0);
    expect((await proxyTraffic(service, user.proxy.username, password, true)).code).not.toBe(0);
    for (const result of [await ssTraffic(service, second), await proxyTraffic(service, user.proxy.username, rotatedPassword), await proxyTraffic(service, user.proxy.username, rotatedPassword, true)]) expect(result.code).toBe(0);
    const live = [await liveSs(service, second), await liveProxy(service, user.proxy.username, rotatedPassword), await liveProxy(service, user.proxy.username, rotatedPassword, true)];
    try {
      await publish({ kind: "delta", cursor: "traffic-revoked", delete: [user.id] });
      for (const connection of live) await waitUntil(10_000, async () => connection.proc.exitCode !== null, { label: "live managed session revoked" });
    } finally { for (const connection of live) await connection.close(); }
    expect((await ssTraffic(service, second)).code).not.toBe(0);
    expect((await proxyTraffic(service, user.proxy.username, rotatedPassword)).code).not.toBe(0);
    expect((await proxyTraffic(service, user.proxy.username, rotatedPassword, true)).code).not.toBe(0);
  }, 120_000);

  test("WG packets and tunneled WG over QUIC use the enrolled userspace backend", async () => {
    const diagnosticStart = new Date().toISOString();
    let service = await descriptor();
    expect(service.capabilities).toContain("wg"); expect(service.capabilities).toContain("quic");
    const client = await bootstrapClient();
    const status = await client.ok<{ backend: string; interface: string }>("GET", "/api/protocol/wg/status");
    expect(status.backend).toBe("userspace");
    await sh(["/usr/local/bin/nsp-quic-tun", "--help"]);
    const keys = await generateWgKeypair();
    const user = richUser("managed-wg");
    const psk = secret(32); const tunnelPsk = secret(32); const rotatedTunnel = secret(32);
    user.wg_peers = [{ id: "managed-peer", label: "packet client", public_key: keys.publicKey, psk, allowed_ip: runValue("E2E_WG_PEER_IP"), rate_kbps: 0, tunnel: { psk: tunnelPsk } }];
    await publish({ kind: "full", cursor: "wg-installed", users: [user], settings: managedSettings(service), firewall: [] });
    service = await descriptor();
    const applied = await client.ok<{ subnet: string; total_peers: number }>("GET", "/api/protocol/wg/status");
    expect(applied.subnet).toBe(runValue("E2E_WG_SUBNET"));
    expect(applied.total_peers).toBe(1);
    const peers = await client.ok<Array<{ public_key: string; allowed_ip: string }>>("GET", `/api/users/${user.id}/wg/peers`);
    expect(peers).toHaveLength(1);
    expect(peers[0].public_key).toBe(keys.publicKey);
    expect(peers[0].allowed_ip).toBe(`${runValue("E2E_WG_PEER_IP")}/32`);
    expect(service.wg_reserved_addresses[0]).toBe(runValue("E2E_WG_SERVER_IP"));
    // The userspace fixture explicitly assigns and raises the host TUN link.
    await dockerExec(["ip", "address", "replace", `${service.wg_reserved_addresses[0]}/24`, "dev", status.interface]);
    await dockerExec(["ip", "link", "set", status.interface, "up"]);
    const direct = await wgClient(service, keys.privateKey, psk, user.wg_peers[0].allowed_ip);
    try {
      const ping = await direct.ping();
      if (ping.code !== 0) {
        console.error("direct WG ping", JSON.stringify(ping));
        try {
          const diagnostic = await captureWgPacket({ client, clientInterface: direct.name, nodeInterface: status.interface,
            userId: user.id, peerId: user.wg_peers[0].id, cursor: "wg-installed", since: diagnosticStart, ping,
            desired: { subnet: runValue("E2E_WG_SUBNET"), peer_address: user.wg_peers[0].allowed_ip, peer_public_key: keys.publicKey } });
          console.error("managed WG packet diagnostics", JSON.stringify(diagnostic));
          await Bun.write("/results/managed-wg-packet.json", JSON.stringify(diagnostic, null, 2));
        } catch (error) { console.error("WG diagnostic collection failed", String(error)); }
      }
      expect(ping.code).toBe(0);
    } finally { await direct.close(); }
    let bridge = companion(service, tunnelPsk, 51821);
    const tunneled = await wgClient(service, keys.privateKey, psk, user.wg_peers[0].allowed_ip, "127.0.0.1:51821");
    try {
      await waitUntil(10_000, async () => (await tunneled.ping()).code === 0, { label: "WG packets through QUIC" });
      user.wg_peers[0].tunnel.psk = rotatedTunnel;
      await publish({ kind: "delta", cursor: "tunnel-rotated", upsert: [user] });
      await waitUntil(15_000, async () => bridge.proc.exitCode !== null, { label: "live QUIC connection reaped by rotation" });
      const stale = companion(service, tunnelPsk, 51822);
      try { await waitUntil(10_000, async () => stale.proc.exitCode !== null, { label: "superseded tunnel credential rejected" }); expect(stale.proc.exitCode).not.toBe(0); } finally { await stale.close(); }
      await bridge.close(); bridge = companion(service, rotatedTunnel, 51821);
      await waitUntil(10_000, async () => (await tunneled.ping()).code === 0, { label: "new tunnel credential works" });
      await publish({ kind: "delta", cursor: "wg-revoked", delete: [user.id] });
      await waitUntil(15_000, async () => bridge.proc.exitCode !== null, { label: "live tunnel revoked" });
      expect((await tunneled.ping()).code).not.toBe(0);
    } finally { await tunneled.close(); await bridge.close(); }
  }, 120_000);

  test("expiry during center outage remains revoked through restart until extension", async () => {
    const service = await descriptor();
    const user = richUser("managed-expiry"); const password = secret(24);
    user.proxy = { username: "managed-expiry", password };
    await publish({ kind: "full", cursor: "expiry-initial", users: [user], settings: managedSettings(service), firewall: [] });
    expect((await proxyTraffic(service, user.proxy.username, password)).code).toBe(0);
    user.expires_at = Math.floor(Date.now() / 1000) + 15;
    await publish({ kind: "delta", cursor: "expiry-scheduled", upsert: [user] });
    await center("transport", "PUT", { config_outage: true });
    try {
      await waitUntil(30_000, async () => (await proxyTraffic(service, user.proxy.username, password)).code !== 0, { label: "expiry without center connectivity" });
      await dockerRestart(); await waitForApi(runValue("NSP_BASE"), 30_000);
      expect((await proxyTraffic(service, user.proxy.username, password)).code).not.toBe(0);
    } finally { await center("transport", "PUT", { config_outage: false }); }
    user.expires_at = Math.floor(Date.now() / 1000) + 3600;
    await publish({ kind: "delta", cursor: "expiry-extended", upsert: [user] });
    expect((await proxyTraffic(service, user.proxy.username, password)).code).toBe(0);
    expect((await captures()).register).toHaveLength(1);
  }, 120_000);
});
