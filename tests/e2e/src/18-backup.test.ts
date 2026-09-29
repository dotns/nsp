// PHASE: 18-backup; OWNER: backup-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 18 — Backup snapshot + retention + restore (PLAN-002 section N).
//
// `crates/nsp/src/backup.rs` writes hourly `nsp-YYYYMMDD-HH.sqlite`
// snapshots to `backup.dir` via `VACUUM INTO`, prunes files older
// than `retention_days`, and runs at every `interval_secs` tick
// (60s floor). The e2e compose file enables backup with the
// minimum interval so this phase can verify all three behaviors
// within a single run.
//
// Coverage:
//   1. Snapshot present with the documented filename pattern.
//   2. Retention prunes a clock-skewed file on the next loop tick.
//   3. Restore round-trip: stop nsp, swap proxy.db with a snapshot,
//      start nsp, verify the snapshot's user reappears.
//
// "Backup runs even when api-disabled" is covered in
// `20-api-lockdown.test.ts` under the `api-disabled` mode.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import {
  NSP_CONTAINER,
  dockerExec,
  dockerStart,
  dockerStop,
} from "./lib/docker.ts";
import { sh, shTrim } from "./lib/sh.ts";
import type { User } from "./lib/types.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";

const BACKUP_DIR = "/work/data/backups";
const SNAPSHOT_RE = /^nsp-\d{8}-\d{2}\.sqlite$/;
const STALE_SNAPSHOT = "nsp-19990101-00.sqlite";
// The backup loop is hard-floored at 60s in `backup::spawn`. Allow
// 90s slack for slow CI hosts; the prune assertion only fires once
// per interval, so a tight budget here flakes badly.
const PRUNE_BUDGET_MS = 90_000;

let client: Client;
let suffix: string;
let env: { base: string; adminPassword: string };
let userId = "";
let userName = "";

function newestSnapshot(files: string[]): string | undefined {
  return files.filter((name) => SNAPSHOT_RE.test(name)).sort().at(-1);
}

async function newestRewrittenSnapshot(
  files: string[],
  baselineMtime: number,
  createdAt: number,
  getMtime: (name: string) => Promise<number>,
): Promise<string | null> {
  const name = newestSnapshot(files);
  if (!name) return null;
  const mtime = await getMtime(name);
  return mtime >= createdAt && mtime > baselineMtime ? name : null;
}

async function listSnapshots(): Promise<string[]> {
  const r = await dockerExec(["ls", "-1", BACKUP_DIR], { failOk: true });
  if (r.code !== 0) return [];
  return r.stdout
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

async function getSnapshotMtime(name: string): Promise<number> {
  const out = await shTrim([
    "docker",
    "exec",
    NSP_CONTAINER,
    "stat",
    "-c",
    "%Y",
    `${BACKUP_DIR}/${name}`,
  ]);
  return parseInt(out, 10);
}

test("newest snapshot ignores the retention fixture and older hour", () => {
  expect(
    newestSnapshot([
      "nsp-20260929-08.sqlite",
      "nsp-20260929-09.sqlite",
      STALE_SNAPSHOT,
    ]),
  ).toBe("nsp-20260929-09.sqlite");
  expect(STALE_SNAPSHOT < "nsp-20260929-08.sqlite").toBe(true);
});

test("rewrite wait accepts a snapshot from the next hour", async () => {
  const mtimes = new Map([
    ["nsp-20260929-08.sqlite", 100],
    ["nsp-20260929-09.sqlite", 101],
    [STALE_SNAPSHOT, 0],
  ]);
  const selected = await newestRewrittenSnapshot(
    [...mtimes.keys()],
    100,
    101,
    async (name) => mtimes.get(name)!,
  );
  expect(selected).toBe("nsp-20260929-09.sqlite");
});

describe("phase 18 — backup snapshot + retention + restore", () => {
  beforeAll(async () => {
    const setup = await import("./lib/setup.ts");
    client = await setup.bootstrapClient();
    suffix = setup.uniqueSuffix();
    env = setup.env;
  });

  afterAll(async () => {
    if (!client) return;
    // The restore test may have rolled the DB back to a state that
    // still carries the phase-18 user. Best-effort delete so the
    // suite teardown sees the API in a clean state.
    if (userId) {
      await client.status("DELETE", `/api/users/${userId}`);
    }
  });

  test("snapshot file matches nsp-YYYYMMDD-HH.sqlite within first cycle", async () => {
    // The backup loop fires immediately at task startup, so by the
    // time the suite reaches phase 18 (several seconds after nsp
    // booted) at least one snapshot must already exist.
    const found = await waitUntil(
      30_000,
      async () => {
        const files = await listSnapshots();
        const match = newestSnapshot(files);
        return match ?? null;
      },
      { label: "backup snapshot file appears" },
    );
    expect(SNAPSHOT_RE.test(found)).toBe(true);
  });

  test("retention prunes a clock-skewed snapshot on the next loop tick", async () => {
    // Inject a synthetic snapshot with an mtime far past the
    // 7-day retention window. The next prune cycle must remove it.
    // The filename intentionally uses a date in the year 1999 so a
    // future test run sorting snapshots never picks it up.
    const stale = STALE_SNAPSHOT;
    await dockerExec(["sh", "-c", `: > ${BACKUP_DIR}/${stale}`]);
    // touch -d in BusyBox accepts "@<unix-ts>"; pick a timestamp 30
    // days in the past.
    const thirtyDaysAgo = Math.floor(Date.now() / 1000) - 30 * 86_400;
    await dockerExec([
      "touch",
      "-d",
      `@${thirtyDaysAgo}`,
      `${BACKUP_DIR}/${stale}`,
    ]);
    const present = await listSnapshots();
    expect(present).toContain(stale);

    await waitUntil(
      PRUNE_BUDGET_MS,
      async () => {
        const files = await listSnapshots();
        return files.includes(stale) ? false : true;
      },
      {
        intervalMs: 2_000,
        label: "clock-skewed snapshot pruned by retention loop",
      },
    );
  });

  test(
    "restore round-trip: snapshot user reappears after proxy.db swap",
    async () => {
      // 1. Create a uniquely-named user so the post-restore check
      //    can distinguish "snapshot really restored" from "user
      //    was never touched".
      userName = `restore-${suffix}`;
      const user = await client.ok<User>("POST", "/api/users", {
        name: userName,
      });
      userId = user.id;

      // 2. Wait until the newest backup snapshot includes this user.
      //    A new UTC hour may create a new file instead of rewriting
      //    the previous hour's file.
      const initialSnap = await waitUntil(
        30_000,
        async () => {
          const files = await listSnapshots();
          return newestSnapshot(files) ?? null;
        },
        { label: "snapshot exists pre-rewrite" },
      );
      const baselineMtime = await getSnapshotMtime(initialSnap);
      const createdAt = Math.floor(Date.now() / 1000);
      const freshSnap = await waitUntil(
        PRUNE_BUDGET_MS,
        async () => {
          const files = await listSnapshots();
          return newestRewrittenSnapshot(
            files,
            baselineMtime,
            createdAt,
            getSnapshotMtime,
          );
        },
        {
          intervalMs: 2_000,
          label: "snapshot rewritten after user create",
        },
      );

      // 3. Mutate state: delete the user. The on-disk snapshot
      //    still contains the row — the restore must surface it.
      await client.ok("DELETE", `/api/users/${userId}`);
      const beforeRestore = await client.ok<User[]>("GET", "/api/users");
      expect(beforeRestore.find((u) => u.id === userId)).toBeUndefined();

      // 4. Stop nsp, swap proxy.db with the snapshot, start nsp.
      //    Both steps run against the same anonymous /work volume
      //    via a one-shot alpine container.
      await dockerStop();
      await sh([
        "docker",
        "run",
        "--rm",
        "--volumes-from",
        NSP_CONTAINER,
        "alpine:3.20",
        "sh",
        "-c",
        // Wipe WAL sidecars too — they were written against the
        // post-delete DB and would otherwise replay over the
        // restored snapshot on next open.
        `cp /work/data/backups/${freshSnap} /work/data/proxy.db && rm -f /work/data/proxy.db-wal /work/data/proxy.db-shm`,
      ]);
      await dockerStart();
      await waitForApi(env.base, 30_000);
      // Re-auth: token_generation lives in the settings row, which
      // came from the snapshot. The pre-snapshot token might no
      // longer match — log in again to be safe.
      await client.login(env.adminPassword);

      const afterRestore = await client.ok<User[]>("GET", "/api/users");
      const found = afterRestore.find((u) => u.id === userId);
      expect(found?.name).toBe(userName);
    },
    120_000,
  );
});
