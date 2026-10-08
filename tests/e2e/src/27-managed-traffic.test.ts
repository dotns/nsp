// PHASE: 27-managed-traffic; OWNER: managed-traffic-suite; QUARANTINED: false; SINCE: 2026-09-30
import { describe, expect, test } from "bun:test";
import { captures, center, descriptor, managedSettings, publish, richUser } from "./lib/managed-center.ts";
import { companion, liveProxy, liveSs, proxyTraffic, ssTraffic, wgClient, proxyDenied, ssDenied, requireCompanionDenial } from "./lib/managed-traffic.ts";
import { bootstrapClient } from "./lib/setup.ts";
import { dockerExec, dockerRestart, sqliteAgainstNspDb } from "./lib/docker.ts";
import { generateWgKeypair, sh } from "./lib/sh.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";
import { runValue } from "./lib/run-scope.ts";
import { captureWgPacket, captureShapingPacketState } from "./lib/managed-wg-diagnostics.ts";

const managed = process.env["E2E_CONTROL_MODE"] === "managed";
function secret(bytes: number): string { return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64"); }

if (managed) describe("center-supplied managed traffic", () => {
  test("rated dedicated SS keeps traffic and accounting after a domain change", async () => {
    await Bun.write("/results/packet-before-ss.json", JSON.stringify(await captureShapingPacketState(), null, 2));
    const service = await descriptor();
    const client = await bootstrapClient();
    const user = richUser("managed-rated-ss");
    const psk = secret(16);
    const port = service.ss_dedicated_port_start + 2;
    user.ss = { psk, port, rate_kbps: 256 };
    const dedicated = { ...service, ss_shared_port: port };
    const frames: Record<string, unknown> = {};
    const snapshot = async () => {
      const commands = [];
      const process = await dockerExec(["pidof", "nsp"]);
      const pid = process.stdout.trim();
      if (!/^\d+$/.test(pid)) throw new Error("running node process is ambiguous");
      for (const argv of [["sha256sum", `/proc/${pid}/exe`], ["readlink", `/proc/${pid}/exe`], ["ip", "-j", "link", "show"], ["tc", "-j", "qdisc", "show"], ["tc", "-j", "filter", "show", "dev", "eth0", "parent", "ffff:"],
        ...["eth0", "nsp-ifb-eth0"].flatMap((dev) => [["tc", "-j", "class", "show", "dev", dev], ["tc", "-j", "filter", "show", "dev", dev]])]) {
        commands.push({ argv, ...await dockerExec(argv, { failOk: true }) });
      }
      const persisted = await sqliteAgainstNspDb("SELECT json_group_array(json_object('owner',owner,'class_dev',class_dev,'parent',parent,'class_id',class_id,'rate_kbps',rate_kbps,'filter_prio',filter_prio,'filter_handle',filter_handle,'filter_kind',filter_kind,'filter_spec',filter_spec)) FROM tc_rules;", { failOk: true });
      return { commands, persisted };
    };
    const traffic = () => client.ok<{ total_rx_bytes: number; total_tx_bytes: number }>("GET", `/api/users/${user.id}/ss/traffic`);
    try {
      await publish({ kind: "full", cursor: "rated-ss-installed", users: [user], settings: managedSettings(service), firewall: [] });
      frames.before = await snapshot();
      const before = frames.before as Awaited<ReturnType<typeof snapshot>>;
      expect(before.persisted.code).toBe(0);
      const initialRules = JSON.parse(before.persisted.stdout).filter((rule: Record<string, any>) => rule.owner === "ss-driver");
      expect(initialRules.length).toBeGreaterThan(0);
      expect(initialRules.every((rule: Record<string, any>) => rule.rate_kbps === 256)).toBe(true);
      for (const result of before.commands.filter((result) => result.argv.includes("class"))) {
        expect(result.code).toBe(0);
        const classes = JSON.parse(result.stdout);
        expect(classes).toHaveLength(1);
        expect(classes[0].rate).toBe(32000); expect(classes[0].ceil).toBe(32000);
      }
      const first = await ssTraffic(dedicated, psk);
      expect(first.code).toBe(0); expect(first.stdout).toContain('"ok":true');
      const initial = await waitUntil(15_000, async () => { const value = await traffic(); return value.total_rx_bytes > 0 && value.total_tx_bytes > 0 ? value : undefined; }, { label: "dedicated SS accounting control" });
      frames.initialAccounting = initial;
      const settings = { ...managedSettings(service), domain: "rated-ss.e2e.local" };
      await publish({ kind: "delta", cursor: "rated-ss-domain", settings });
      frames.after = await snapshot();
      const outcomes = await waitUntil(15_000, async () => {
        const reports = (await captures()).report.filter((capture) => capture.body.cursor === "rated-ss-domain");
        const outcomes = reports.flatMap((capture) => capture.body.outcomes ?? []).filter((outcome: Record<string, any>) => outcome.section === "settings");
        return outcomes.length ? outcomes : undefined;
      }, { label: "settings application outcome" });
      frames.outcomes = outcomes;
      expect(outcomes.length).toBeGreaterThan(0);
      expect(outcomes.every((outcome: Record<string, any>) => outcome.result === "completed")).toBe(true);
      const after = frames.after as Awaited<ReturnType<typeof snapshot>>;
      for (const result of before.commands.filter((result) => result.argv.includes("filter"))) {
        const reapplied = after.commands.find((candidate) => JSON.stringify(candidate.argv) === JSON.stringify(result.argv))!;
        const identities = (stdout: string) => JSON.parse(stdout).filter((filter: Record<string, any>) => filter.options?.fh)
          .map((filter: Record<string, any>) => `${filter.pref}:${filter.options.fh}:${filter.options.flowid ?? ""}`).sort();
        expect(reapplied.code).toBe(0);
        expect(identities(reapplied.stdout)).toEqual(identities(result.stdout));
      }
      for (const phase of ["before", "after"]) {
        const frame = frames[phase] as Awaited<ReturnType<typeof snapshot>>;
        for (const result of frame.commands) expect(result.code).toBe(0);
        expect(frame.persisted.code).toBe(0);
        const rules = JSON.parse(frame.persisted.stdout).filter((rule: Record<string, any>) => rule.owner === "ss-driver");
        expect(rules.length).toBeGreaterThan(0);
        expect(rules.every((rule: Record<string, any>) => rule.rate_kbps === 256)).toBe(true);
        for (const result of frame.commands.filter((result) => result.argv.includes("class"))) {
          const classes = JSON.parse(result.stdout);
          expect(classes).toHaveLength(1);
          expect(classes[0].rate).toBe(32000); expect(classes[0].ceil).toBe(32000);
        }
      }
      let baseline = initial;
      for (let sample = 0; sample < 2; sample++) {
        const result = await ssTraffic(dedicated, psk);
        expect(result.code).toBe(0); expect(result.stdout).toContain('"ok":true');
        const accounted = await waitUntil(15_000, async () => { const value = await traffic(); return value.total_rx_bytes > baseline.total_rx_bytes && value.total_tx_bytes > baseline.total_tx_bytes ? value : undefined; }, { label: "rated SS accounting after domain change" });
        frames[`accounting${sample}`] = accounted;
        baseline = accounted;
      }
      user.ss.port = port + 1;
      await publish({ kind: "delta", cursor: "rated-ss-port", upsert: [user] });
      frames.changed = await snapshot();
      const changed = frames.changed as Awaited<ReturnType<typeof snapshot>>;
      const classId = (0x1000 + ((port + 1) & 0xfff)).toString(16);
      for (const result of changed.commands.filter((result) => result.argv.includes("class"))) {
        expect(result.code).toBe(0);
        const classes = JSON.parse(result.stdout);
        expect(classes).toHaveLength(1);
        expect(classes[0].handle).toBe(`1:${classId}`);
        expect(classes[0].rate).toBe(32000); expect(classes[0].ceil).toBe(32000);
      }
      for (const result of changed.commands.filter((result) => result.argv.includes("filter") && !result.argv.includes("ffff:"))) {
        expect(result.code).toBe(0);
        const filters = JSON.parse(result.stdout).filter((filter: Record<string, any>) => filter.options?.flowid);
        expect(filters).toHaveLength(2);
        expect(filters.every((filter: Record<string, any>) => filter.options.flowid === `1:${classId}`)).toBe(true);
      }
      const moved = await ssTraffic({ ...dedicated, ss_shared_port: port + 1 }, psk);
      expect(moved.code).toBe(0); expect(moved.stdout).toContain('"ok":true');
    } finally {
      await Bun.write("/results/packet-after-ss.json", JSON.stringify(await captureShapingPacketState(), null, 2));
      frames.final = await snapshot();
      frames.sourceSha256 = new Bun.CryptoHasher("sha256").update(await Bun.file(import.meta.path).arrayBuffer()).digest("hex");
      frames.settingsOutcomes = (await captures()).report.filter((capture) => capture.body.cursor === "rated-ss-domain")
        .flatMap((capture) => capture.body.outcomes ?? []).map((outcome: Record<string, any>) => ({ section: outcome.section, result: outcome.result, code: outcome.code }));
      if (frames.initialAccounting && !frames.accounting1) {
        const classId = (0x1000 + (port & 0xfff)).toString(16);
        const probes = [
          ["tc", "filter", "replace", "dev", "eth0", "parent", "ffff:", "protocol", "ip", "prio", "1", "handle", "0x1", "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", "nsp-ifb-eth0"],
          ["tc", "class", "replace", "dev", "eth0", "parent", "1:", "classid", `1:${classId}`, "htb", "rate", "256kbit", "ceil", "256kbit"],
          ["tc", "filter", "replace", "dev", "eth0", "parent", "1:", "protocol", "ip", "prio", "16", "handle", `0x${classId}`, "u32", "match", "ip", "protocol", "6", "0xff", "match", "ip", "sport", String(port), "0xffff", "flowid", `1:${classId}`],
        ];
        frames.reapplyCommands = [];
        for (const argv of probes) (frames.reapplyCommands as unknown[]).push({ argv, ...await dockerExec(argv, { failOk: true }) });
        frames.afterCommandProbes = await snapshot();
      }
      console.error("managed SS shaping diagnostics", JSON.stringify(frames));
      await Bun.write("/results/managed-ss-shaping.json", JSON.stringify(frames, null, 2));
    }
  }, 120_000);

  test("SS, SOCKS5 and HTTP CONNECT credentials rotate and revoke live access", async () => {
    const service = await descriptor();
    for (const capability of ["ss", "socks5", "http_connect"]) expect(service.capabilities).toContain(capability);
    await sh(["sslocal", "--version"]);
    const user = richUser("managed-traffic");
    const first = secret(16); const second = secret(16);
    const password = secret(24); const rotatedPassword = secret(24);
    user.ss = { psk: first }; user.proxy = { username: "managed-traffic", password };
    const control = richUser("managed-traffic-control");
    control.ss = { psk: secret(16) }; control.proxy = { username: "managed-traffic-control", password: secret(24) };
    await publish({ kind: "full", cursor: "traffic-installed", users: [user, control], settings: managedSettings(service), firewall: [] });
    for (const result of [await ssTraffic(service, first), await proxyTraffic(service, user.proxy.username, password), await proxyTraffic(service, user.proxy.username, password, true)]) {
      expect(result.code).toBe(0); expect(result.stdout).toContain('"ok":true');
    }
    user.ss.psk = second; user.proxy.password = rotatedPassword;
    await publish({ kind: "delta", cursor: "traffic-rotated", upsert: [user] });
    await ssDenied(service, first, second);
    expect(await proxyDenied(service, user.proxy.username, password, user.proxy)).toBe(true);
    expect((await proxyTraffic(service, user.proxy.username, password, true)).code).not.toBe(0); expect((await proxyTraffic(service, user.proxy.username, password, true)).authenticationRejected).toBe(true);
    expect(await proxyDenied(service, user.proxy.username, password, user.proxy, true)).toBe(true);
    for (const result of [await ssTraffic(service, second), await proxyTraffic(service, user.proxy.username, rotatedPassword), await proxyTraffic(service, user.proxy.username, rotatedPassword, true)]) expect(result.code).toBe(0);
    const controls = [await liveSs(service, control.ss.psk), await liveProxy(service, control.proxy.username, control.proxy.password), await liveProxy(service, control.proxy.username, control.proxy.password, true)];
    const live = [await liveSs(service, second), await liveProxy(service, user.proxy.username, rotatedPassword), await liveProxy(service, user.proxy.username, rotatedPassword, true)];
    try {
      for (const connection of controls) await connection.assertActive();
      for (const connection of live) await connection.assertActive();
      await publish({ kind: "delta", cursor: "traffic-revoked", delete: [user.id] });
      for (const connection of live) await connection.assertRevoked();
      for (const connection of controls) await connection.assertActive();
    } finally { for (const connection of [...live, ...controls]) await connection.close(); }
    await ssDenied(service, second, control.ss.psk);
    expect(await proxyDenied(service, user.proxy.username, rotatedPassword, control.proxy)).toBe(true);
    expect(await proxyDenied(service, user.proxy.username, rotatedPassword, control.proxy, true)).toBe(true);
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
    // The node addresses and raises its own TUN link.
    const link = JSON.parse((await dockerExec(["ip", "-j", "address", "show", "dev", status.interface])).stdout);
    expect(link[0].flags).toContain("UP");
    expect(link[0].mtu).toBe(1420);
    expect(link[0].addr_info.some((entry: { local: string; prefixlen: number }) =>
      entry.local === service.wg_reserved_addresses[0] && entry.prefixlen === 24)).toBe(true);
    const direct = await wgClient(service, keys.privateKey, psk, user.wg_peers[0].allowed_ip);
    try {
      const ping = await direct.ping();
      await Bun.write("/results/packet-wg-first.json", JSON.stringify(await captureShapingPacketState(), null, 2));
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
      {
        // A distinct freshly granted peer controls the same packet path before
        // checking the original peer's first packet result.
        const freshKeys = await generateWgKeypair();
        const fresh = richUser("managed-wg-first-packet-control");
        const freshPsk = secret(32);
        fresh.wg_peers = [{ id: "fresh-packet-peer", label: "fresh packet control", public_key: freshKeys.publicKey,
          psk: freshPsk, allowed_ip: runValue("E2E_WG_CONTROL_IP"), rate_kbps: 0 }];
        await publish({ kind: "delta", cursor: "wg-first-packet-control", upsert: [fresh] });
        const freshClient = await wgClient(service, freshKeys.privateKey, freshPsk, fresh.wg_peers[0].allowed_ip);
        try {
          const freshPing = await freshClient.ping();
          const diagnostic = await captureWgPacket({ client, clientInterface: freshClient.name, nodeInterface: status.interface,
            userId: fresh.id, peerId: fresh.wg_peers[0].id, cursor: "wg-first-packet-control", since: diagnosticStart, ping: freshPing,
            desired: { subnet: runValue("E2E_WG_SUBNET"), peer_address: fresh.wg_peers[0].allowed_ip, peer_public_key: freshKeys.publicKey } });
          await Bun.write("/results/managed-wg-fresh-control.json", JSON.stringify({ originalPing: ping, control: diagnostic }, null, 2));
          console.error("WG fresh peer packet control", JSON.stringify(freshPing));
          expect(freshPing.code).toBe(0);
        } finally {
          await freshClient.close();
          await publish({ kind: "delta", cursor: "wg-first-packet-control-removed", delete: [fresh.id] });
        }
      }
      expect(ping.code).toBe(0);
    } finally { await direct.close(); }
    const controlKeys = await generateWgKeypair();
    const control = richUser("managed-wg-control");
    const controlPsk = secret(32); const controlTunnel = secret(32);
    control.wg_peers = [{ id: "managed-control-peer", label: "positive packet control", public_key: controlKeys.publicKey, psk: controlPsk,
      allowed_ip: runValue("E2E_WG_CONTROL_IP"), rate_kbps: 0, tunnel: { psk: controlTunnel } }];
    await publish({ kind: "delta", cursor: "wg-control-installed", upsert: [control] });
    const controlBridge = companion(service, controlTunnel, 51823);
    const controlClient = await wgClient(service, controlKeys.privateKey, controlPsk, control.wg_peers[0].allowed_ip, "127.0.0.1:51823");
    const positivePackets = async () => {
      const result = await controlClient.ping();
      expect(result.code).toBe(0);
      expect(controlBridge.proc.exitCode).toBeNull();
    };
    let bridge = companion(service, tunnelPsk, 51821);
    const tunneled = await wgClient(service, keys.privateKey, psk, user.wg_peers[0].allowed_ip, "127.0.0.1:51821");
    try {
      await waitUntil(10_000, async () => (await tunneled.ping()).code === 0, { label: "WG packets through QUIC" });
      await waitUntil(10_000, async () => (await controlClient.ping()).code === 0, { label: "independent WG-over-QUIC positive control" });
      await positivePackets();
      expect(bridge.proc.exitCode).toBeNull();
      user.wg_peers[0].tunnel.psk = rotatedTunnel;
      await publish({ kind: "delta", cursor: "tunnel-rotated", upsert: [user] });
      await waitUntil(15_000, async () => bridge.proc.exitCode !== null, { label: "live QUIC connection reaped by rotation" });
      requireCompanionDenial(bridge.proc.exitCode, await bridge.diagnostic);
      await positivePackets();
      const stale = companion(service, tunnelPsk, 51822);
      try { await waitUntil(10_000, async () => stale.proc.exitCode !== null, { label: "superseded tunnel credential rejected" }); expect(stale.proc.exitCode).not.toBe(0); requireCompanionDenial(stale.proc.exitCode, await stale.diagnostic); await positivePackets(); } finally { await stale.close(); }
      await bridge.close(); bridge = companion(service, rotatedTunnel, 51821);
      await waitUntil(10_000, async () => (await tunneled.ping()).code === 0, { label: "new tunnel credential works" });
      await positivePackets();
      expect(bridge.proc.exitCode).toBeNull();
      await publish({ kind: "delta", cursor: "wg-revoked", delete: [user.id] });
      await waitUntil(15_000, async () => bridge.proc.exitCode !== null, { label: "live tunnel revoked" });
      requireCompanionDenial(bridge.proc.exitCode, await bridge.diagnostic);
      await positivePackets();
      expect((await client.ok<{ total_peers: number }>("GET", "/api/protocol/wg/status")).total_peers).toBe(1);
      const deniedPing = await tunneled.ping();
      expect(deniedPing.code).not.toBe(0);
      expect(deniedPing.code).toBe(1);
      expect(deniedPing.stdout).toContain("100% packet loss");
      await positivePackets();
    } finally { await tunneled.close(); await bridge.close(); await controlClient.close(); await controlBridge.close(); }
  }, 120_000);

  test("expiry during center outage remains revoked through restart until extension", async () => {
    const service = await descriptor();
    const user = richUser("managed-expiry"); const password = secret(24);
    user.proxy = { username: "managed-expiry", password };
    const control = richUser("managed-expiry-control");
    control.proxy = { username: "managed-expiry-control", password: secret(24) };
    await publish({ kind: "full", cursor: "expiry-initial", users: [user, control], settings: managedSettings(service), firewall: [] });
    expect((await proxyTraffic(service, user.proxy.username, password)).code).toBe(0);
    user.expires_at = Math.floor(Date.now() / 1000) + 15;
    await publish({ kind: "delta", cursor: "expiry-scheduled", upsert: [user] });
    await center("transport", "PUT", { config_outage: true });
    try {
      await waitUntil(30_000, async () => proxyDenied(service, user.proxy.username, password, control.proxy), { label: "expiry without center connectivity" });
      await dockerRestart(); await waitForApi(runValue("NSP_BASE"), 30_000);
      expect(await proxyDenied(service, user.proxy.username, password, control.proxy)).toBe(true);
    } finally { await center("transport", "PUT", { config_outage: false }); }
    user.expires_at = Math.floor(Date.now() / 1000) + 3600;
    await publish({ kind: "delta", cursor: "expiry-extended", upsert: [user] });
    expect((await proxyTraffic(service, user.proxy.username, password)).code).toBe(0);
    expect((await captures()).register).toHaveLength(1);
  }, 120_000);
});
