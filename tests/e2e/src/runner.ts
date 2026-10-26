#!/usr/bin/env bun
// Wrapper for the nsp e2e suite. Replaces the previous bash wrapper
// so the entire test pipeline lives under Bun.
//
// What it does:
//   1. Builds the run-scoped node image from the repo Dockerfile (skip with NO_BUILD=1).
//   2. Generates an ephemeral 32-byte master key.
//   3. Brings up the e2e compose project (nsp + tester) on a private bridge.
//   4. Streams the tester's stdout to the parent and propagates its exit code.
//   5. Tears the compose project down — always, even on Ctrl-C / unhandled error.
//
// Run from anywhere: `bun run e2e` inside `tests/e2e/`, or
// `bun run tests/e2e/src/runner.ts` from the repo root.

import { createRunScope, createRunNetwork, runImageTags } from "./lib/run-scope.ts";
import { prepareManagedCompanion } from "./lib/companion.ts";
import { captureManagedSetupFailure } from "./lib/managed-setup-diagnostics.ts";
import { chmod, mkdir, rm } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// HERE       = tests/e2e/src/
// E2E_DIR    = tests/e2e/   (where docker-compose.yml lives)
// REPO_ROOT  = repository root (where the production Dockerfile lives)
const HERE = dirname(fileURLToPath(import.meta.url));
const E2E_DIR = resolve(HERE, "..");
const REPO_ROOT = resolve(E2E_DIR, "../..");
const COMPOSE_FILE = join(E2E_DIR, "docker-compose.yml");
const COMPOSE_CONTROL_OVERLAY = join(E2E_DIR, "docker-compose.control.yml");
const COMPOSE_READONLY_OVERLAY = join(E2E_DIR, "docker-compose.readonly.yml");
const COMPOSE_DISABLED_OVERLAY = join(E2E_DIR, "docker-compose.disabled.yml");
const COMPOSE_USERSPACE_OVERLAY = join(E2E_DIR, "docker-compose.userspace.yml");
const COMPOSE_TLS_STATIC_OVERLAY = join(E2E_DIR, "docker-compose.tls-static.yml");
const COMPOSE_TLS_SELFSIGN_OVERLAY = join(E2E_DIR, "docker-compose.tls-selfsign.yml");
const COMPOSE_TLS_ACME_OVERLAY = join(E2E_DIR, "docker-compose.tls-acme.yml");
const COMPOSE_QUIC_OVERLAY = join(E2E_DIR, "docker-compose.quic.yml");
const COMPOSE_NO_MK_OVERLAY = join(E2E_DIR, "docker-compose.no-mk.yml");
const COMPOSE_MK_ROTATE_OVERLAY = join(E2E_DIR, "docker-compose.mk-rotate.yml");
const COMPOSE_PEBBLE_OVERLAY = join(E2E_DIR, "docker-compose.pebble.yml");
const RESULTS_DIR = join(E2E_DIR, "results");
const QUARANTINE_FILE = join(E2E_DIR, "quarantine.json");
const SCOPE = createRunScope(REPO_ROOT, process.env["E2E_RUN_ID"]);
const PROJECT = SCOPE.env.E2E_PROJECT;
let activeEnv: Record<string, string> | undefined;

interface QuarantineCase {
  phase: string;
  name: string;
  reason: string;
  ticket?: string;
}

interface QuarantineFile {
  version: number;
  cases: QuarantineCase[];
}

/**
 * Load `quarantine.json` if present. Returns an empty list when the file
 * is absent or malformed — quarantine is operator-managed metadata, not a
 * gate, so a missing list must not break the suite. Filtering happens at
 * runtime inside each phase file via `lib/quarantine.ts`; the runner just
 * surfaces a summary line so operators see the live list without having
 * to grep test names out of the JUnit report.
 */
async function loadQuarantine(): Promise<QuarantineCase[]> {
  const file = Bun.file(QUARANTINE_FILE);
  if (!(await file.exists())) return [];
  try {
    const parsed = (await file.json()) as QuarantineFile;
    return parsed.cases ?? [];
  } catch (err) {
    console.warn(
      `WARNING: ${QUARANTINE_FILE} is not valid JSON; ignoring (${err instanceof Error ? err.message : String(err)})`,
    );
    return [];
  }
}

/**
 * One end-to-end run. Each iteration of the runner picks ONE entry
 * from the configured matrix, brings up an isolated compose stack
 * with the listed compose files + extra env, runs the tester, and
 * tears down. Managed mode receives a new bootstrap token on a
 * clean database at process startup.
 */
interface E2eMode {
  /** Display tag, also used as the JUnit suffix. */
  tag: string;
  /** Compose files to layer (in order). */
  composeFiles: string[];
  /** Extra env injected into compose + tester. */
  env: Record<string, string>;
}

const MODES: Record<string, E2eMode> = {
  // Default: phases 00-12, no control center, no mock.
  default: {
    tag: "default",
    composeFiles: [COMPOSE_FILE],
    env: {},
  },
  // A clean node enrolls before the managed scenarios run.
  managed: {
    tag: "managed",
    composeFiles: [COMPOSE_FILE, COMPOSE_USERSPACE_OVERLAY, COMPOSE_QUIC_OVERLAY, COMPOSE_CONTROL_OVERLAY],
    env: {
      NSP_CONTROL_INTERVAL_SECS: "30",
      NSP_CONTROL_STATUS_INTERVAL_SECS: "2",
      E2E_CONTROL_MODE: "managed",
      E2E_QUIC_TESTER_TARGET: "managed",
      E2E_WG_BACKEND: "userspace",
    },
  },
  // Admin surface in `readonly` lockdown: GET/HEAD/OPTIONS pass
  // through, every mutating method returns 403. The tester command
  // is narrowed to `20-api-lockdown.test.ts` because every other
  // phase needs `POST /api/auth/login`, which is itself blocked
  // under readonly.
  "api-readonly": {
    tag: "api-readonly",
    composeFiles: [COMPOSE_FILE, COMPOSE_READONLY_OVERLAY],
    env: {
      E2E_API_MODE: "readonly",
    },
  },
  // Admin surface `disabled`: no listener bound at all. The mock
  // control center is wired in so phase 20 can prove the outbound
  // poller and the backup loop still tick while the inbound admin
  // port is absent.
  "api-disabled": {
    tag: "api-disabled",
    composeFiles: [COMPOSE_FILE, COMPOSE_DISABLED_OVERLAY],
    env: {
      E2E_API_MODE: "disabled",
    },
  },
  // Userspace WG backend (nsplane + TUN). Forces nsp off the
  // kernel module so phase 21 can prove the userspace data plane
  // carries real packets, and so phase 7 (start-after-stop)
  // exercises the NSP-001 regression site.
  "wg-userspace": {
    tag: "wg-userspace",
    composeFiles: [COMPOSE_FILE, COMPOSE_USERSPACE_OVERLAY],
    env: {
      E2E_WG_BACKEND: "userspace",
    },
  },
  // Static TLS: a tester-generated cert + key dropped onto a
  // shared named volume by a one-shot `tls-init` service. Phase
  // 19 verifies the HTTPS handshake against the matching CA.
  "tls-static": {
    tag: "tls-static",
    composeFiles: [COMPOSE_FILE, COMPOSE_TLS_STATIC_OVERLAY],
    env: {
      E2E_TLS_MODE: "static",
    },
  },
  // Self-signed TLS fallback: NSP_TLS=true with no cert paths and
  // no ACME triggers the built-in `rcgen` self-signed branch.
  // Phase 19 verifies the cert has subject == issuer.
  "tls-selfsign": {
    tag: "tls-selfsign",
    composeFiles: [COMPOSE_FILE, COMPOSE_TLS_SELFSIGN_OVERLAY],
    env: {
      E2E_TLS_MODE: "selfsign",
    },
  },
  // ACME staging-like flow against a Pebble sidecar. The current
  // rustls-acme pin hardcodes the directory URL to Let's Encrypt,
  // so true Pebble-driven issuance is parked in DEFERRED.md. Phase
  // 19 still verifies the ACME acceptor is selected and Pebble is
  // reachable so a future nsp change flips on issuance assertions
  // without a compose rewrite.
  "tls-acme-staging": {
    tag: "tls-acme-staging",
    composeFiles: [COMPOSE_FILE, COMPOSE_TLS_ACME_OVERLAY],
    env: {
      E2E_TLS_MODE: "acme-staging",
    },
  },
  // QUIC obfuscation gateway: static TLS cert pin + real
  // `nsp-quic-tun` companion mounted into the tester. The overlay
  // narrows the tester command to phase 25 because the whole API
  // listener becomes HTTPS while obfuscation is enabled.
  quic: {
    tag: "quic",
    composeFiles: [COMPOSE_FILE, COMPOSE_QUIC_OVERLAY],
    env: {
      E2E_MODE: "quic",
    },
  },
  "no-mk": {
    tag: "no-mk",
    composeFiles: [COMPOSE_FILE, COMPOSE_NO_MK_OVERLAY],
    env: {
      E2E_MODE: "no-mk",
    },
  },
  "mk-rotate": {
    tag: "mk-rotate",
    composeFiles: [COMPOSE_FILE, COMPOSE_MK_ROTATE_OVERLAY],
    env: {
      E2E_MODE: "mk-rotate",
      NSP_MASTER_KEY: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      NSP_MASTER_KEY_B: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    },
  },
  pebble: {
    tag: "pebble",
    composeFiles: [COMPOSE_FILE, COMPOSE_PEBBLE_OVERLAY],
    env: {
      E2E_MODE: "pebble",
    },
  },
};

/** Resolve the requested mode string into one or more E2eMode entries. */
function resolveModes(arg: string): E2eMode[] {
  if (arg === "all") {
    return [
      "default",
      "managed",
      "api-readonly",
      "api-disabled",
      "wg-userspace",
      "tls-static",
      "tls-selfsign",
      "tls-acme-staging",
    ].map((k) => MODES[k]!);
  }
  if (arg === "control") {
    return [MODES["managed"]!];
  }
  if (arg === "lockdown") {
    return ["api-readonly", "api-disabled"].map((k) => MODES[k]!);
  }
  if (arg === "tls") {
    return ["tls-static", "tls-selfsign", "tls-acme-staging"].map(
      (k) => MODES[k]!,
    );
  }
  const m = MODES[arg];
  if (!m) {
    const known = Object.keys(MODES).concat(["control", "lockdown", "tls", "all"]).sort();
    throw new Error(`unknown E2E_MODE=${arg}; known: ${known.join(", ")}`);
  }
  return [m];
}

function junitPathFor(tag: string): string {
  return join(RESULTS_DIR, `junit-${tag}.xml`);
}
// Stable label every e2e container carries (set in docker-compose.yml).
// Teardown sweeps up by label so renames or new auxiliary services
// don't fall through. Anonymous volumes attached to those containers
// (e.g. the production nsp Dockerfile's `VOLUME ["/work"]`) come
// along for the ride via `docker rm -fv`.
const E2E_LABEL = SCOPE.env.E2E_LABEL;

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

interface RunOptions {
  cwd?: string;
  env?: Record<string, string>;
  /** Inherit the parent's stdio so docker output streams live. */
  inherit?: boolean;
  /** Don't care about non-zero exit (unused — caller can read code). */
  failOk?: boolean;
}

async function run(argv: string[], opts: RunOptions = {}): Promise<RunResult> {
  const proc = Bun.spawn(argv, {
    cwd: opts.cwd ?? REPO_ROOT,
    env: opts.env ?? (process.env as Record<string, string>),
    stdout: opts.inherit ? "inherit" : "pipe",
    stderr: opts.inherit ? "inherit" : "pipe",
  });
  const [stdout, stderr] = opts.inherit
    ? ["", ""]
    : await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
      ]);
  await proc.exited;
  return { code: proc.exitCode ?? -1, stdout, stderr };
}

function header(message: string): void {
  console.log(`==> ${message}`);
}

async function checkWireguardModule(): Promise<void> {
  // Read /proc/modules directly. It's the canonical Linux source and
  // doesn't depend on the `kmod` package — lightweight cloud images
  // (e.g. debian-13-cloud) ship without `lsmod`, and Bun.spawn throws
  // rather than returning a non-zero exit when the binary is absent.
  // Non-Linux hosts (macOS dev) have no /proc/modules at all; treat
  // that as "warn and move on" — the assertion against `backend:
  // kernel` will surface a real failure if the data plane can't come
  // up.
  const procModules = Bun.file("/proc/modules");
  if (!(await procModules.exists())) {
    console.warn(
      "WARNING: /proc/modules not readable; cannot verify the wireguard module.",
    );
    return;
  }
  const text = await procModules.text();
  const present = text
    .split("\n")
    .some((line) => line.startsWith("wireguard "));
  if (!present) {
    console.warn("WARNING: wireguard kernel module not loaded on host.");
    console.warn("         The kernel-backend assertion will fail.");
    console.warn("         Load it with: sudo modprobe wireguard");
  }
}

async function buildImage(): Promise<void> {
  if (process.env["NO_BUILD"] === "1") {
    header("NO_BUILD=1 — skipping run-scoped image rebuild");
    return;
  }
  header(`building ${SCOPE.env.E2E_NSP_IMAGE} from ${REPO_ROOT}/Dockerfile`);
  const r = await run(
    [
      "docker",
      "build",
      "--progress=plain",
      "--label",
      E2E_LABEL,
      "-f",
      "Dockerfile",
      "-t",
      SCOPE.env.E2E_NSP_IMAGE,
      REPO_ROOT,
    ],
    {
      inherit: true,
      env: { ...(process.env as Record<string, string>), DOCKER_BUILDKIT: "1" },
    },
  );
  if (r.code !== 0) {
    throw new Error(`docker build failed (exit ${r.code})`);
  }
}

function generateMasterKey(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return Buffer.from(buf).toString("base64");
}

/**
 * Return all docker IDs (containers, volumes, ...) carrying the e2e
 * label. The supplied `kind` is the docker resource (`ps`, `volume`,
 * `network`).
 */
async function listByLabel(kind: "ps" | "volume" | "network"): Promise<string[]> {
  const argv =
    kind === "ps"
      ? ["docker", "ps", "-aq", "--filter", `label=${E2E_LABEL}`]
      : ["docker", kind, "ls", "-q", "--filter", `label=${E2E_LABEL}`];
  const r = await run(argv);
  if (r.code !== 0) throw new Error(`docker ${kind} label query failed: ${r.stderr.trim()}`);
  return r.stdout
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

async function teardown(
  composeFiles: string[] = [COMPOSE_FILE],
  removeImages = false,
): Promise<void> {
  header("tearing down compose project");
  const composeArgs = composeFiles.flatMap((f) => ["-f", f]);
  if (activeEnv) {
    await run(
      [
        "docker",
        "compose",
        ...composeArgs,
        "-p",
        PROJECT,
        "down",
        "--remove-orphans",
        "--volumes",
      ],
      { failOk: true, env: activeEnv },
    );
  }

  // Belt-and-braces sweep by label. Catches:
  // - Containers compose missed (renamed, partial-create, etc.).
  // - Anonymous volumes attached to those containers (the production
  //   nsp Dockerfile declares `VOLUME ["/work"]`; without -fv the
  //   sealed sqlite DB persists across runs and the next bring-up
  //   fails with an `aead decrypt` error).
  const containers = await listByLabel("ps");
  if (containers.length > 0) {
    header(`force-removing ${containers.length} stale e2e container(s)`);
    await run(["docker", "rm", "-fv", ...containers], { failOk: true });
  }
  const volumes = await listByLabel("volume");
  if (volumes.length > 0) {
    await run(["docker", "volume", "rm", ...volumes], { failOk: true });
  }
  const networks = await listByLabel("network");
  if (networks.length > 0) {
    await run(["docker", "network", "rm", ...networks], { failOk: true });
  }
  activeEnv = undefined;

  // Reused images are not owned by a NO_BUILD invocation. Intermediate
  // mode cleanup also retains the tags needed by subsequent modes.
  if (removeImages && process.env["NO_BUILD"] !== "1") {
    const images = await run([
      "docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}",
    ]);
    if (images.code !== 0) {
      throw new Error(`docker image query failed: ${images.stderr.trim()}`);
    }
    const present = new Set(images.stdout.trim().split("\n"));
    for (const image of runImageTags(SCOPE)) {
      if (!present.has(image)) continue;
      const users = await run([
        "docker", "ps", "-aq", "--filter", `ancestor=${image}`,
      ]);
      if (users.code !== 0) {
        console.warn(`WARNING: retaining ${image}; container query failed: ${users.stderr.trim()}`);
        continue;
      }
      if (users.stdout.trim()) {
        console.warn(`WARNING: retaining ${image}; still in use by container(s): ${users.stdout.trim()}`);
        continue;
      }
      const removed = await run(["docker", "image", "rm", image], { failOk: true });
      if (removed.code !== 0 && !removed.stderr.includes(`No such image: ${image}`)) {
        console.warn(`WARNING: could not remove ${image}: ${removed.stderr.trim()}`);
      }
    }
  }
}

// Active compose-file set used by the signal-handler teardown so it
// removes containers from whichever mode is currently running.
let activeComposeFiles: string[] = [COMPOSE_FILE];

function installSignalHandlers(): void {
  const onSignal = (signal: string, exitCode: number) => {
    void (async () => {
      console.log(`\n==> received ${signal}; cleaning up`);
      await teardown(activeComposeFiles, true);
      process.exit(exitCode);
    })();
  };
  process.on("SIGINT", () => onSignal("SIGINT", 130));
  process.on("SIGTERM", () => onSignal("SIGTERM", 143));
}

async function prepareResultsDir(): Promise<void> {
  // Wipe any prior reports so a partial run can't leave a stale file
  // around, then recreate the host dir. The tester no longer bind-mounts
  // this path (see docker-compose.yml); it is now just the local
  // destination that `runner.ts` copies each mode's junit.xml into via
  // `docker cp`, plus where the tagged per-mode reports land for CI to
  // upload. 0777 keeps it writable regardless of the runner's uid.
  await rm(RESULTS_DIR, { recursive: true, force: true });
  await mkdir(RESULTS_DIR, { recursive: true, mode: 0o777 });
  await chmod(RESULTS_DIR, 0o777);
}

/** Run a single mode end-to-end and stash its JUnit report. */
async function runMode(
  mode: E2eMode,
  baseEnv: Record<string, string>,
): Promise<number> {
  header(`==[ mode: ${mode.tag} ]==`);
  const companion = mode.tag === "managed"
    ? await prepareManagedCompanion(REPO_ROOT, run, baseEnv)
    : undefined;
  if (companion) {
    const probe = await run([companion, "--help"]);
    if (probe.code !== 0) throw new Error(`managed companion execution failed: ${probe.stderr}`);
    const digest = new Bun.CryptoHasher("sha256").update(await Bun.file(companion).arrayBuffer()).digest("hex");
    header(`managed companion artifact ${companion} sha256=${digest}`);
  }
  activeComposeFiles = mode.composeFiles;
  // Always tear down before each mode so a prior run's anonymous
  // volume (sealed sqlite DB) doesn't leak into this nsp boot.
  await teardown(mode.composeFiles);

  const env: Record<string, string> = {
    ...baseEnv,
    ...mode.env,
    ...(companion ? { NSP_QUIC_TUN_BIN: companion } : {}),
    ...SCOPE.env,
    ...await createRunNetwork(SCOPE, run),
  };
  activeEnv = env;
  const composeArgs = mode.composeFiles.flatMap((f) => ["-f", f]);

  if (mode.tag === "managed" || mode.tag === "api-disabled") {
    // Compose resolves every service's required variables before selecting
    // the mock service. Replace this value before nsp is created.
    env["NSP_CONTROL_BOOTSTRAP_TOKEN"] = "pending-bootstrap";
    const mock = await run(
      ["docker", "compose", ...composeArgs, "-p", PROJECT, "up", "-d", "--wait", "--build", "mock-control"],
      { env },
    );
    if (mock.code !== 0) throw new Error(`mock-control startup failed: ${mock.stderr}`);
    const issued = await run([
      "docker", "exec", SCOPE.env.E2E_MOCK_CONTAINER, "bun", "-e",
      'const r = await fetch("http://127.0.0.1:9090/__test__/bootstrap", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ node_id: "node-e2e" }) }); if (!r.ok) process.exit(1); console.log(JSON.stringify(await r.json()));',
    ]);
    if (issued.code !== 0) throw new Error("bootstrap token issuance failed");
    const body = JSON.parse(issued.stdout) as { bootstrap_token: string };
    env["NSP_CONTROL_BOOTSTRAP_TOKEN"] = body.bootstrap_token;
  }

  const up = await run(
    [
      "docker",
      "compose",
      ...composeArgs,
      "-p",
      PROJECT,
      "up",
      "--build",
      "--exit-code-from",
      "tester",
      "tester",
    ],
    { inherit: true, env },
  );

  if (up.code !== 0) {
    if (mode.tag === "managed") {
      const diagnostic = await captureManagedSetupFailure(env, (argv) => run(argv, { env, failOk: true }));
      console.error("managed setup dependency diagnostics", JSON.stringify(diagnostic));
      await Bun.write(join(RESULTS_DIR, "managed-setup-failure.json"), JSON.stringify(diagnostic, null, 2));
    }
    header(`mode ${mode.tag} FAILED — capturing last 200 lines of nsp logs`);
    await run(
      [
        "docker",
        "compose",
        ...composeArgs,
        "-p",
        PROJECT,
        "logs",
        "nsp",
        "--tail=200",
      ],
      { inherit: true, env, failOk: true },
    );
  }

  // Extract the JUnit report from the tester container. The tester no
  // longer bind-mounts the host results dir (that breaks on
  // sibling-container runners whose host daemon can't resolve the job
  // workspace path), so `docker cp` it out here. `up --exit-code-from`
  // leaves the exited tester in place until teardown, so the copy
  // succeeds; `failOk` covers a tester that crashed before writing.
  const baseJunit = join(RESULTS_DIR, "junit.xml");
  await run(
    ["docker", "cp", `${SCOPE.env.E2E_TESTER_CONTAINER}:/results/junit.xml`, baseJunit],
    { failOk: true },
  );

  // Move the per-run junit.xml out of the way so the next mode's
  // tester doesn't overwrite it.
  const taggedJunit = junitPathFor(mode.tag);
  if (await Bun.file(baseJunit).exists()) {
    await Bun.write(taggedJunit, await Bun.file(baseJunit).bytes());
    await rm(baseJunit, { force: true });
    header(`JUnit report (${mode.tag}): ${taggedJunit}`);
  } else {
    console.warn(`WARNING: mode ${mode.tag} produced no JUnit report`);
  }

  await teardown(mode.composeFiles);
  return up.code;
}

async function main(): Promise<number> {
  installSignalHandlers();
  await checkWireguardModule();
  // Sweep a crashed invocation before creating any new image tags.
  await teardown(activeComposeFiles, true);
  if (process.env["E2E_MODE"] !== "split-tunnel") await buildImage();
  await prepareResultsDir();

  const quarantine = await loadQuarantine();
  if (quarantine.length > 0) {
    header(
      `quarantine: ${quarantine.length} sub-case(s) listed in ${QUARANTINE_FILE}; the runner reads each test's (phase, name) at runtime via lib/quarantine.ts`,
    );
    for (const q of quarantine) {
      console.log(`  - ${q.phase} :: ${q.name} — ${q.reason}`);
    }
  }

  const baseEnv: Record<string, string> = {
    ...(process.env as Record<string, string>),
    ...SCOPE.env,
    NSP_MASTER_KEY: process.env["NSP_MASTER_KEY"] ?? generateMasterKey(),
    NSP_ADMIN_PASSWORD: process.env["NSP_ADMIN_PASSWORD"] ?? "changeme-e2e",
  };

  const requested = process.env["E2E_MODE"] ?? "default";
  if (requested === "split-tunnel") {
    // The host-side harness consumes the same external networks and names.
    await teardown();
    activeEnv = {
      ...baseEnv,
      ...await createRunNetwork(SCOPE, run),
      ...await createRunNetwork(SCOPE, run, "cn"),
    };
    const result = await run(["bun", "test", "22-split-tunnel.test.ts"], {
      cwd: E2E_DIR, env: activeEnv, inherit: true,
    });
    await teardown();
    return result.code;
  }
  const modes = resolveModes(requested);
  header(`requested modes: ${modes.map((m) => m.tag).join(", ")}`);

  let exit = 0;
  for (const mode of modes) {
    const code = await runMode(mode, baseEnv);
    if (code !== 0 && exit === 0) exit = code;
  }

  if (quarantine.length > 0) {
    header(
      `skipped ${quarantine.length} quarantined case(s) — see ${QUARANTINE_FILE}`,
    );
  }
  return exit;
}

try {
  const code = await main();
  await teardown(activeComposeFiles, true);
  process.exit(code);
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  await teardown(activeComposeFiles, true);
  process.exit(1);
}
