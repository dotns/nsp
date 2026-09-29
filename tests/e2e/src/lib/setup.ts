// Per-phase setup helpers.
//
// Phase files are self-contained: each one calls `bootstrapClient()`
// in its own `beforeAll`, creates the resources it needs with names
// suffixed by `uniqueSuffix()`, and cleans them up in `afterAll`. No
// state is shared across phase files — different files can run in
// any order (the CMD still pins alphabetical order so phases
// touching shared globals like `wg/stop` or password rotation never
// race the rest).

import { Client } from "./client.ts";
import { waitForApi } from "./wait.ts";

function required(name: string): string {
  const v = process.env[name];
  if (!v) {
    throw new Error(`environment variable ${name} not set`);
  }
  return v;
}

/** Environment inputs handed in by docker-compose.yml. */
export const env = {
  base: required("NSP_BASE"),
  adminPassword: required("NSP_ADMIN_PASSWORD"),
  metricsToken: process.env["NSP_METRICS_TOKEN"] ?? "",
  serverHost: process.env["NSP_SERVER_HOST"] ?? "nsp",
  tlsSkipVerify: process.env["NSP_TLS_SKIP_VERIFY"] === "1",
} as const;

// Admin session shared by every phase file in this process. nsp limits
// `POST /api/auth/login` per source IP, and the whole suite runs from one
// tester container, so a login per phase file exhausts that budget.
let sharedToken = "";

/**
 * Wait for the API to be reachable, then return a fresh [`Client`]
 * carrying the shared admin session. The session is checked against
 * `/api/me` first and replaced by a new login only when nsp no longer
 * accepts it, for example after password rotation (phase 10) or a
 * restart that invalidates tokens. Each phase file still gets its own
 * client, so a phase that swaps its token does not affect the others.
 */
export async function bootstrapClient(): Promise<Client> {
  const client = new Client(env.base);
  await waitForApi(env.base, 30_000);
  if (sharedToken) {
    client.setToken(sharedToken);
    const me = await client.status("GET", "/api/me");
    if (me.status === 200) {
      return client;
    }
    if (me.status !== 401) {
      throw new Error(`GET /api/me → HTTP ${me.status}: ${me.raw.slice(0, 400)}`);
    }
    client.setToken("");
  }
  sharedToken = await client.login(env.adminPassword);
  return client;
}

/**
 * Short random suffix for resource names within a phase. Keeps
 * `alice-<suffix>` / `bob-<suffix>` unique across re-runs and across
 * phases so concurrent retries (or a previous failed run that left
 * users behind) don't produce 409 collisions.
 */
export function uniqueSuffix(): string {
  return crypto.randomUUID().slice(0, 8);
}
