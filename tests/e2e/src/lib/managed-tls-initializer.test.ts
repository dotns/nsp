import { expect, test } from "bun:test";
import { mkdtemp, chmod, rm, access } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRunScope } from "./run-scope.ts";

async function execute(argv: string[], path: string) {
  const proc = Bun.spawn(argv, { env: { ...process.env, PATH: path }, stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { stdout, stderr, code };
}

test("managed TLS initializer generates and reuses valid certificates without a package index", async () => {
  const dir = await mkdtemp(join(tmpdir(), "managed-tls-offline-"));
  const path = `${dir}:${process.env.PATH}`;
  const marker = join(dir, "apk-called");
  try {
    const apk = join(dir, "apk");
    await Bun.write(apk, `#!/bin/sh\ntouch '${marker}'\nprintf 'WARNING: fetching main: IO ERROR\nopenssl (no such package)\n' >&2\nexit 1\n`);
    await chmod(apk, 0o755);
    // Calibrate the missing-index condition independently of the fixture script.
    expect((await execute([apk, "add", "--no-cache", "openssl"], path)).code).toBe(1);
    await rm(marker);
    expect((await execute(["openssl", "version"], path)).code).toBe(0);
    const scope = createRunScope(dir, "tls-offline");
    const fixture = await Bun.file(new URL("../../docker-compose.quic.yml", import.meta.url)).text();
    const block = fixture.split("      - |\n")[1]?.split("\n  nsp:")[0];
    if (!block) throw new Error("TLS initializer command missing");
    const command = block.split("\n").map((line) => line.replace(/^        /, "")).join("\n")
      .replaceAll("/certs", dir).replaceAll("/tmp/csr.cnf", join(dir, "csr.cnf"))
      .replaceAll("${E2E_NSP_CONTAINER:?}", scope.env.E2E_NSP_CONTAINER);
    const generated = await execute(["sh", "-c", command], path);
    expect(generated.code, generated.stderr).toBe(0);
    expect(generated.stdout).toContain("server cert fingerprint");
    await expect(access(marker)).rejects.toThrow();
    const verify = await execute(["openssl", "verify", "-CAfile", join(dir, "ca.crt"), join(dir, "server.crt")], path);
    expect(verify.code, verify.stderr).toBe(0);
    const certificate = await execute(["openssl", "x509", "-in", join(dir, "server.crt"), "-noout", "-ext", "subjectAltName"], path);
    expect(certificate.stdout).toContain(`DNS:${scope.env.E2E_NSP_CONTAINER}`);
    expect(certificate.stdout).toContain("IP Address:127.0.0.1");
    const before = await Bun.file(join(dir, "server.crt")).text();
    const reused = await execute(["sh", "-c", command], path);
    expect(reused.code, reused.stderr).toBe(0);
    expect(reused.stdout).toContain("existing cert material reused");
    expect(await Bun.file(join(dir, "server.crt")).text()).toBe(before);
    await expect(access(marker)).rejects.toThrow();
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("managed initializer reuses the run-scoped tester image with build-time OpenSSL", async () => {
  const control = Bun.YAML.parse(await Bun.file(new URL("../../docker-compose.control.yml", import.meta.url)).text()) as { services: Record<string, { image: string; pull_policy: string }> };
  expect(control.services["quic-tls-init"]?.image).toBe("${E2E_QUIC_TESTER_IMAGE:?}");
  expect(control.services["quic-tls-init"]?.pull_policy).toBe("never");
  const quic = await Bun.file(new URL("../../docker-compose.quic.yml", import.meta.url)).text();
  expect(quic).toMatch(/FROM oven\/bun:1\.3\.12 AS quic[\s\S]*?apt-get install[\s\S]*?openssl/);
  expect(quic).toContain("FROM quic AS managed");
});
