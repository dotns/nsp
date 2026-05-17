// Helpers for inspecting nsp's SQLite database from the tester.
//
// Pulls `proxy.db` (plus its WAL sidecar if present) out of the
// nsp container via `docker cp`, then runs the local `sqlite3`
// CLI shipped by `Dockerfile.tester`. WAL is enabled inside nsp,
// so copying only `proxy.db` would miss recent writes; we also try
// to copy `-wal` / `-shm` (best-effort: they may not exist if WAL
// has been checkpointed).

import { sh, shTrim } from "./sh.ts";
import { dockerCpFromNsp } from "./docker.ts";

const NSP_DB_PATH = "/work/data/proxy.db";

/**
 * Copy `proxy.db` (plus `-wal` / `-shm` if present) out of the nsp
 * container into a unique path under `/tmp` on the tester and
 * return the local path. Each call gets its own filename to avoid
 * stale-WAL collisions across tests.
 */
export async function copyNspDbToTester(label: string): Promise<string> {
  const local = `/tmp/${label}-${Date.now()}.db`;
  await dockerCpFromNsp(NSP_DB_PATH, local);
  for (const suffix of ["-wal", "-shm"]) {
    await dockerCpFromNsp(`${NSP_DB_PATH}${suffix}`, `${local}${suffix}`, {
      failOk: true,
    });
  }
  return local;
}

/** Run a SELECT against a local sqlite file; return rows as raw text. */
export async function sqliteSelect(dbPath: string, query: string): Promise<string> {
  return shTrim(["sqlite3", "-readonly", dbPath, query]);
}

/** Run a query that returns hex-encoded bytes (one row per line). */
export async function sqliteSelectHex(
  dbPath: string,
  query: string,
): Promise<string[]> {
  const out = await sqliteSelect(dbPath, query);
  if (!out) return [];
  return out
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/** Remove a sqlite file along with its WAL sidecars, if any. */
export async function removeSqlite(dbPath: string): Promise<void> {
  await sh(["rm", "-f", dbPath, `${dbPath}-wal`, `${dbPath}-shm`], {
    failOk: true,
  });
}
