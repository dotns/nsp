import { expect, test } from "bun:test";
import { createServer } from "node:net";
import { proxyTraffic, proxyDenied, requireCompanionDenial } from "./managed-traffic.ts";

async function withEnvironment(address: string, port: number, run: () => Promise<void>) {
  const names = ["E2E_NSP_IP", "NSP_BASE", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"];
  const previous = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  process.env.E2E_NSP_IP = address;
  process.env.NSP_BASE = `http://${address}:${port}`;
  for (const name of names.slice(2)) process.env[name] = "";
  try { await run(); }
  finally { for (const name of names) {
    if (previous[name] === undefined) delete process.env[name]; else process.env[name] = previous[name];
  } }
}

test("HTTP CONNECT distinguishes authentication denial from gateway and redirect failures", async () => {
  let status = 502;
  const server = createServer((socket) => {
    socket.on("error", () => {});
    socket.once("data", () => socket.end(`HTTP/1.1 ${status} Response\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fixture listener missing");
  try { await withEnvironment(address.address, address.port, async () => {
    for (const response of [502, 302, 407]) {
      status = response;
      const result = await proxyTraffic({ http_connect_port: address.port }, "login", "password", true);
      expect(result.code).toBe(56);
      expect(result.authenticationRejected).toBe(response === 407);
    }
  }); } finally { await new Promise<void>((resolve) => server.close(() => resolve())); }
});

test("SOCKS5 observes userpass rejection while retained credentials carry traffic", async () => {
  const server = createServer((socket) => {
    socket.on("error", () => {});
    let state = 0;
    let buffered = Buffer.alloc(0);
    socket.on("data", (data) => {
      buffered = Buffer.concat([buffered, data]);
      if (state === 0) {
        if (buffered.length < 2 + buffered[1]) return;
        buffered = buffered.subarray(2 + buffered[1]);
        socket.write(Buffer.from([5, 2])); state = 1;
      }
      if (state === 1) {
        if (buffered.length < 2) return;
        const passwordOffset = 2 + buffered[1];
        if (buffered.length < passwordOffset + 1) return;
        const end = passwordOffset + 1 + buffered[passwordOffset];
        if (buffered.length < end) return;
        const password = buffered.subarray(passwordOffset + 1, end).toString();
        buffered = buffered.subarray(end);
        if (password !== "retained-password") { socket.end(Buffer.from([1, 1])); return; }
        socket.write(Buffer.from([1, 0])); state = 2;
      }
      if (state === 2) {
        if (buffered.length < 5) return;
        const end = buffered[3] === 3 ? 7 + buffered[4] : 10;
        if (buffered.length < end) return;
        buffered = buffered.subarray(end);
        socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 80])); state = 3;
      }
      if (state === 3 && buffered.includes(Buffer.from("\r\n\r\n"))) {
        const body = '{"ok":true}';
        socket.end(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fixture listener missing");
  try { await withEnvironment(address.address, address.port, async () => {
    const service = { socks5_port: address.port };
    const allowed = await proxyTraffic(service, "retained", "retained-password");
    expect(allowed.code).toBe(0); expect(allowed.stdout).toContain('"ok":true');
    const denied = await proxyTraffic(service, "retained", "removed-password");
    expect(denied.code).toBe(97); expect(denied.authenticationRejected, denied.stderr).toBe(true);
    expect(await proxyDenied(service, "retained", "removed-password", { username: "retained", password: "retained-password" })).toBe(true);
  }); } finally { await new Promise<void>((resolve) => server.close(() => resolve())); }
});

test("companion rejection requires AuthFailed rather than timeout or arbitrary exit", () => {
  requireCompanionDenial(1, "Error: Client(HelloDenied(AuthFailed))");
  for (const [code, diagnostic] of [[1, "ConnectTimeout"], [1, "HelloDenied(ServerBusy)"], [127, "HelloDenied(AuthFailed)"], [0, "HelloDenied(AuthFailed)"]] as const) {
    expect(() => requireCompanionDenial(code, diagnostic)).toThrow();
  }
});
