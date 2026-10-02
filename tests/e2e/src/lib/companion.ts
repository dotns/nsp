import { access, stat } from "node:fs/promises";
import { constants } from "node:fs";
import { resolve } from "node:path";
import { homedir } from "node:os";

type Command = (argv: string[], options: { cwd?: string; env?: Record<string, string> }) => Promise<{ code: number; stdout: string; stderr: string }>;

export async function requireExecutableCompanion(path: string): Promise<string> {
  const absolute = resolve(path);
  const info = await stat(absolute).catch(() => { throw new Error(`missing companion artifact: ${absolute}`); });
  if (!info.isFile()) throw new Error(`companion artifact must be a regular file: ${absolute}`);
  await access(absolute, constants.X_OK).catch(() => { throw new Error(`companion artifact must be executable: ${absolute}`); });
  return absolute;
}

/** Cargo supplies the artifact path, including any configured target directory. */
export async function prepareManagedCompanion(repositoryRoot: string, command: Command, env: Record<string, string>): Promise<string> {
  if (env["NSP_QUIC_TUN_BIN"]) return requireExecutableCompanion(env["NSP_QUIC_TUN_BIN"]);
  const built = await command(["cargo", "build", "--release", "--locked", "-p", "nsp-quic-tun", "--message-format=json"], {
    cwd: repositoryRoot,
    env: { ...env, PATH: `${homedir()}/.cargo/bin:${env["PATH"] ?? ""}` },
  });
  if (built.code !== 0) throw new Error(`managed companion build failed: ${built.stderr}`);
  const artifacts = built.stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line) as { reason?: string; target?: { name?: string; kind?: string[] }; executable?: string });
  const artifact = artifacts.findLast((entry) => entry.reason === "compiler-artifact" && entry.target?.name === "nsp-quic-tun" && entry.target.kind?.includes("bin") && entry.executable);
  if (!artifact?.executable) throw new Error("Cargo did not produce the managed companion executable");
  return requireExecutableCompanion(artifact.executable);
}
