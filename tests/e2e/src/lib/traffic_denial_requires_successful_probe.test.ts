import { expect, test } from "bun:test";
import { createServer } from "node:net";
import { readFile } from "node:fs/promises";
import { proxyTraffic, proxyDenied } from "./managed-traffic.ts";
import { sh } from "./sh.ts";

test("credential denial assertion rejects an unrelated unavailable proxy", async () => {
  const sourcePath = new URL("../27-managed-traffic.test.ts", import.meta.url);
  const source = await readFile(sourcePath, "utf8");
  const assertion = source.split("\n").find((line) => line.includes("proxyTraffic(service, user.proxy.username, password, true)") && line.includes("not.toBe(0)"));
  expect(assertion).toBeDefined();
  console.log("traffic assertion source sha256", new Bun.CryptoHasher("sha256").update(source).digest("hex"));
  expect((await sh(["curl", "--version"])).code).toBe(0);
  const username = "retained-login";
  const password = "retained-password";
  const authorization = Buffer.from(`${username}:${password}`).toString("base64");
  let denied = 0;
  const server = createServer((socket) => {
    let connected = false;
    let buffered = "";
    socket.on("error", () => {});
    socket.on("data", (bytes) => {
      buffered += bytes.toString();
      if (!buffered.includes("\r\n\r\n")) return;
      const request = buffered;
      buffered = "";
      if (!connected) {
        if (!request.includes(`Proxy-Authorization: Basic ${authorization}\r\n`)) {
          denied++;
          socket.end("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          return;
        }
        connected = true;
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      } else {
        const body = '{"ok":true}';
        socket.end(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("missing fixture listener");
  const service = { http_connect_port: address.port };
  const names = ["E2E_NSP_IP", "NSP_BASE", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"];
  const previous = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  process.env.E2E_NSP_IP = address.address;
  process.env.NSP_BASE = `http://${address.address}:${address.port}`;
  for (const name of names.slice(2)) process.env[name] = "";
  let listening = true;
  try {
    const allowed = await proxyTraffic(service, username, password, true);
    expect(allowed.code).toBe(0);
    expect(allowed.stdout).toContain('"ok":true');
    const refused = await proxyTraffic(service, username, "incorrect-password", true);
    expect(refused.code).not.toBe(0);
    expect(denied).toBe(1);
    expect(allowed.authenticationRejected).toBe(false);
    expect(refused.authenticationRejected).toBe(true);
    expect(await proxyDenied(service, username, "incorrect-password", { username, password }, true)).toBe(true);
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    listening = false;
    const outage = await proxyTraffic(service, username, password, true);
    expect(outage.code).toBe(7);
    expect(outage.authenticationRejected).toBe(false);
    await expect(proxyDenied(service, username, "incorrect-password", { username, password }, true)).rejects.toThrow("positive traffic control failed");
    const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
    const check = new AsyncFunction("expect", "proxyTraffic", "service", "user", "password", assertion!);
    // The fixture retained the working credential. Only the listening prerequisite changed.
    // Run the traffic suite's assertion using its real helper and curl.
    await expect(check(expect, proxyTraffic, service, { proxy: { username } }, password)).rejects.toThrow();
  } finally {
    if (listening) await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const name of names) {
      if (previous[name] === undefined) delete process.env[name];
      else process.env[name] = previous[name];
    }
  }
});
