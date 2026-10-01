import { expect, test } from "bun:test";
import { mkdtemp, mkdir, chmod, copyFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { requireExecutableCompanion } from "./companion.ts";

test("companion prerequisite rejects the directory created by a missing short bind source", async () => {
  const dir = await mkdtemp(join(tmpdir(), "companion-directory-"));
  try {
    const path = join(dir, "nsp-quic-tun");
    await mkdir(path, { mode: 0o755 });
    await expect(requireExecutableCompanion(path)).rejects.toThrow("regular file");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("companion prerequisite rejects missing and non-executable files", async () => {
  const dir = await mkdtemp(join(tmpdir(), "companion-mode-"));
  try {
    const path = join(dir, "nsp-quic-tun");
    await expect(requireExecutableCompanion(path)).rejects.toThrow("companion");
    await writeFile(path, "invalid artifact");
    await chmod(path, 0o644);
    await expect(requireExecutableCompanion(path)).rejects.toThrow("executable");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("companion prerequisite identifies an executable Cargo artifact", async () => {
  const artifact = resolve(import.meta.dir, "../../../../target/debug/nsp-quic-tun");
  const dir = await mkdtemp(join(tmpdir(), "companion-artifact-"));
  try {
    const path = join(dir, "nsp-quic-tun");
    await copyFile(artifact, path);
    await chmod(path, 0o755);
    expect(await requireExecutableCompanion(path)).toBe(path);
    const command = Bun.spawn([path, "--help"], { stdout: "pipe", stderr: "pipe" });
    expect(await new Response(command.stdout).text()).toContain("Usage: nsp-quic-tun <COMMAND>");
    expect(await command.exited).toBe(0);
    const hash = (input: Uint8Array) => new Bun.CryptoHasher("sha256").update(input).digest("hex");
    expect(hash(new Uint8Array(await Bun.file(path).arrayBuffer()))).toBe(hash(new Uint8Array(await Bun.file(artifact).arrayBuffer())));
  } finally { await rm(dir, { recursive: true, force: true }); }
});
