// PHASE: 20-api-lockdown; OWNER: api-lockdown-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 20 — API lockdown (PLAN-002 section C).
//
// Two modes share this file:
//
//   - `api-readonly`: `NSP_API=readonly`. The listener still binds.
//     GET / HEAD / OPTIONS on `/api/*` pass through; every mutating
//     method (POST / PATCH / DELETE) is rejected with 403 before
//     the auth layer ever runs. Login is itself a POST, so we never
//     hold an admin token under this mode — assertions only need
//     unauthenticated calls.
//
//   - `api-disabled`: `NSP_API=disabled`. The binary skips the
//     listener entirely. The tester proves the admin port is gone
//     with `nc -z`, then confirms the *other* moving parts inside
//     nsp keep ticking:
//       * the outbound control poller still posts `/config` and
//         `/status` to mock-control;
//       * the backup loop still writes a snapshot into
//         `/work/data/backups/`.
//     Both come straight off the deferred E2E-004 N item ("Backup
//     runs even when api-disabled").
//
// Mode is selected by the runner via `E2E_API_MODE`. Phases other
// than this one are gated off in their respective compose overlays
// (the tester `command:` is narrowed to this single file) — every
// other phase depends on a working POST `/api/auth/login`, which
// readonly blocks and disabled removes.

import { describe, expect, test } from "bun:test";

import { Client } from "./lib/client.ts";
import { dockerExec } from "./lib/docker.ts";
import { sh } from "./lib/sh.ts";
import { env } from "./lib/setup.ts";
import { waitUntil } from "./lib/wait.ts";

const API_MODE = (process.env["E2E_API_MODE"] ?? "default") as
  | "default"
  | "readonly"
  | "disabled";
const MOCK_BASE = process.env["MOCK_CONTROL_BASE"] ?? "";

// nsp container alias on the e2e bridge (matches docker-compose.yml).
const NSP_HOST = process.env["NSP_SERVER_HOST"] ?? "nsp";
const NSP_PORT = 8443;
const BACKUP_DIR = "/work/data/backups";
const SNAPSHOT_RE = /^nsp-\d{8}-\d{2}\.sqlite$/;

interface ControlCaptures {
  register: unknown[];
  config: unknown[];
  status: unknown[];
  report: unknown[];
}

async function getControlCaptures(): Promise<ControlCaptures> {
  const r = await fetch(`${MOCK_BASE}/__test__/captures`);
  if (!r.ok) throw new Error(`read mock captures failed: ${r.status}`);
  return (await r.json()) as ControlCaptures;
}

async function tcpProbe(host: string, port: number): Promise<boolean> {
  // BusyBox `nc -z`: exit 0 means the TCP handshake succeeded.
  // `-w 2` caps each connect attempt at 2 seconds so a refused port
  // returns promptly instead of relying on the system default.
  const r = await sh(["nc", "-z", "-w", "2", host, String(port)], {
    failOk: true,
  });
  return r.code === 0;
}

async function listBackupSnapshots(): Promise<string[]> {
  const r = await dockerExec(["ls", "-1", BACKUP_DIR], { failOk: true });
  if (r.code !== 0) return [];
  return r.stdout
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && SNAPSHOT_RE.test(s));
}

// ----------------------------------------------------------------
// Readonly: GET allowed, every mutating method 403.
// ----------------------------------------------------------------
describe.skipIf(API_MODE !== "readonly")(
  "phase 20 — api-readonly lockdown",
  () => {
    // A token-less client is enough: the lockdown middleware fires
    // before the auth layer, so we should see the lockdown status
    // (403) on writes regardless of whether auth would also have
    // refused us.
    const anon = new Client(env.base);

    test("GET /api/healthz passes through (200)", async () => {
      const r = await anon.status<{ ok: boolean }>("GET", "/api/healthz");
      expect(r.status).toBe(200);
      expect(r.body.ok).toBe(true);
    });

    test("GET on a protected route reaches the auth layer (401, not 403)", async () => {
      // The middleware lets GET through; auth then rejects with 401.
      // Pinning 401 (not 403) catches a regression that would
      // accidentally route GETs through the lockdown branch.
      const r = await anon.status("GET", "/api/me");
      expect(r.status).toBe(401);
    });

    test("POST /api/auth/login is blocked with 403", async () => {
      // Login is the canonical write path. Blocking it is what
      // makes readonly a real lockdown: no caller can talk their way
      // into mutating state by acquiring a token first.
      const r = await anon.status("POST", "/api/auth/login", {
        password: env.adminPassword,
      });
      expect(r.status).toBe(403);
    });

    test("POST /api/users returns 403 before the auth layer", async () => {
      const r = await anon.status("POST", "/api/users", { name: "denied" });
      expect(r.status).toBe(403);
    });

    test("PATCH /api/users/:id returns 403", async () => {
      const r = await anon.status("PATCH", "/api/users/anything", {
        name: "denied",
      });
      expect(r.status).toBe(403);
    });

    test("DELETE /api/users/:id returns 403", async () => {
      const r = await anon.status("DELETE", "/api/users/anything");
      expect(r.status).toBe(403);
    });

    test("PATCH /api/settings returns 403", async () => {
      // Settings write covers a second protected sub-tree to confirm
      // the middleware applies uniformly across `/api/*`, not just
      // the users router.
      const r = await anon.status("PATCH", "/api/settings", {
        domain: "denied.example",
      });
      expect(r.status).toBe(403);
    });
  },
);

// ----------------------------------------------------------------
// Disabled: no listener, control poller still runs, backup ticks.
// ----------------------------------------------------------------
describe.skipIf(API_MODE !== "disabled")(
  "phase 20 — api-disabled lockdown",
  () => {
    test("TCP port 8443 is not bound on the nsp container", async () => {
      const reachable = await tcpProbe(NSP_HOST, NSP_PORT);
      expect(reachable).toBe(false);
    });

    test("/api/healthz is unreachable (fetch fails or is refused)", async () => {
      // The handshake failure surfaces as a network error from fetch,
      // not an HTTP status. Anything that reaches the server (even
      // a 404 from middleware) would mean the listener is bound,
      // which contradicts the documented disabled-mode contract.
      let networkError = false;
      try {
        await fetch(`${env.base}/api/healthz`, {
          signal: AbortSignal.timeout(2_000),
        });
      } catch {
        networkError = true;
      }
      expect(networkError).toBe(true);
    });

    test("enrolled control poller posts /config and /status to mock-control", async () => {
      // The disabled-mode overlay wires nsp's `NSP_CONTROL_*` env at
      // the mock-control alias. The poller runs in the same process
      // as the (absent) listener — its only job is outbound — so
      // captures appearing here proves the background task is alive
      // even with no admin port open.
      const captures = await waitUntil(
        20_000,
        async () => {
          const c = await getControlCaptures();
          return c.config.length > 0 && c.status.length > 0 ? c : false;
        },
        { intervalMs: 500, label: "mock-control sees /config + /status" },
      );
      expect(captures.config.length).toBeGreaterThan(0);
      expect(captures.status.length).toBeGreaterThan(0);
    });

    test("backup task still writes a snapshot file", async () => {
      // The backup loop's first iteration runs at task startup,
      // independent of the listener (`backup::spawn` in
      // crates/nsp/src/backup.rs). A snapshot must appear within a
      // single iteration on a fresh boot.
      const found = await waitUntil(
        30_000,
        async () => {
          const files = await listBackupSnapshots();
          return files.length > 0 ? files : false;
        },
        { intervalMs: 1_000, label: "backup snapshot file appears" },
      );
      expect(found.length).toBeGreaterThan(0);
      expect(SNAPSHOT_RE.test(found[0]!)).toBe(true);
    });
  },
);

// ----------------------------------------------------------------
// Self-skip guard for the default mode.
// ----------------------------------------------------------------
describe.skipIf(API_MODE === "readonly" || API_MODE === "disabled")(
  "phase 20 — skipped under default mode",
  () => {
    test("phase 20 only runs under the lockdown overlays", () => {
      // Pure marker so the JUnit report carries a visible "skipped"
      // entry for this phase under non-lockdown runs instead of an
      // empty file.
      expect(API_MODE).toBe("default");
    });
  },
);
