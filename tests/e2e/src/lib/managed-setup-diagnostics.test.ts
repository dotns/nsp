import { expect, test } from "bun:test";
import { createRunScope } from "./run-scope.ts";
import { captureManagedSetupFailure } from "./managed-setup-diagnostics.ts";

test("managed setup failure retains initializer state and both log streams before teardown", async () => {
  const scope = createRunScope("/fixture", "setup-check");
  const calls: string[][] = [];
  const diagnostic = await captureManagedSetupFailure(scope.env, async (argv) => {
    calls.push(argv);
    if (argv[1] === "inspect") return { code: 0, stdout: JSON.stringify({ Status: "exited", ExitCode: 1, Error: "", OOMKilled: false }), stderr: "" };
    return { code: 0, stdout: "package repository fetch\n", stderr: "repository request failed\n" };
  });
  expect(calls).toEqual([
    ["docker", "inspect", "--format", "{{json .State}}", scope.env.E2E_QUIC_TLS_CONTAINER],
    ["docker", "logs", "--timestamps", scope.env.E2E_QUIC_TLS_CONTAINER],
  ]);
  expect(diagnostic.container).toBe(scope.env.E2E_QUIC_TLS_CONTAINER);
  expect(diagnostic.state.stdout).toContain('"ExitCode":1');
  expect(diagnostic.logs.stdout).toBe("package repository fetch\n");
  expect(diagnostic.logs.stderr).toBe("repository request failed\n");
});

test("managed setup failure collects logs even when container state lookup fails", async () => {
  const scope = createRunScope("/fixture", "setup-missing");
  const diagnostic = await captureManagedSetupFailure(scope.env, async (argv) => {
    if (argv[1] === "inspect") throw new Error("state lookup unavailable");
    return { code: 1, stdout: "", stderr: "No such container" };
  });
  expect(diagnostic.state.code).toBeNull();
  expect(diagnostic.state.stderr).toContain("state lookup unavailable");
  expect(diagnostic.logs).toMatchObject({ code: 1, stderr: "No such container" });
});

test("TLS initializer preserves package installer diagnostics and stops on failure", async () => {
  const { mkdtemp, chmod, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = await mkdtemp(join(tmpdir(), "tls-installer-"));
  try {
    const executable = join(dir, "apk");
    await Bun.write(executable, "#!/bin/sh\nprintf 'installer output\\n'\nprintf 'installer failed\\n' >&2\nexit 1\n");
    await chmod(executable, 0o755);
    const execute = async (argv: string[]) => {
      const child = Bun.spawn(argv, { env: { ...process.env, PATH: `${dir}:${process.env.PATH}` }, stdout: "pipe", stderr: "pipe" });
      const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
      return { stdout, stderr, code };
    };
    // Independently known streams calibrate the capture before testing the fixture command.
    expect(await execute([executable])).toEqual({ code: 1, stdout: "installer output\n", stderr: "installer failed\n" });
    const fixture = await Bun.file(new URL("../../docker-compose.quic.yml", import.meta.url)).text();
    const command = fixture.match(/^\s+apk add --no-cache openssl.*$/m)?.[0].trim();
    expect(command).toBeDefined();
    const result = await execute(["sh", "-c", `set -e\n${command}\nprintf 'unexpected continuation'`]);
    expect(result).toEqual({ code: 1, stdout: "installer output\n", stderr: "installer failed\n" });
  } finally { await rm(dir, { recursive: true, force: true }); }
});
