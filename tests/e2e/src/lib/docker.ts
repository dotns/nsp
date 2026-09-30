// Docker-host helpers used by the restart / backup / crypto phases.
//
// These tests need to step outside the API surface — restart the
// running nsp container, peek at the on-disk SQLite blobs, swap
// proxy.db with a backup snapshot. The tester runs inside its own
// container and reaches the docker daemon through the host socket
// (`/var/run/docker.sock`, bind-mounted in docker-compose.yml). The
// nsp container's name is pinned in docker-compose.yml.

import { runValue, scopedHelperArgs } from "./run-scope.ts";
import { sh, type ShResult } from "./sh.ts";

/** Container name set on the nsp service in `docker-compose.yml`. */
export const NSP_CONTAINER = runValue("E2E_NSP_CONTAINER");

/**
 * Image of the tester service in `docker-compose.yml`. It carries the
 * sqlite CLI from its build, so one-shot helpers need no package install
 * (and no package mirror) at test time.
 */
export const TESTER_IMAGE = runValue("E2E_TESTER_IMAGE");

/** Run `docker exec <NSP_CONTAINER>` with the given argv. */
export async function dockerExec(
  argv: readonly string[],
  options: { failOk?: boolean } = {},
): Promise<ShResult> {
  return sh(["docker", "exec", NSP_CONTAINER, ...argv], {
    failOk: options.failOk,
  });
}

/** Run `docker restart <NSP_CONTAINER>`. */
export async function dockerRestart(): Promise<void> {
  await sh(["docker", "restart", NSP_CONTAINER]);
}

/** Stop the nsp container. */
export async function dockerStop(): Promise<void> {
  await sh(["docker", "stop", NSP_CONTAINER]);
}

/** Start the nsp container (assumes it has been stopped). */
export async function dockerStart(): Promise<void> {
  await sh(["docker", "start", NSP_CONTAINER]);
}

/** Copy a file out of the nsp container onto the tester's local fs. */
export async function dockerCpFromNsp(
  srcInsideNsp: string,
  destOnTester: string,
  options: { failOk?: boolean } = {},
): Promise<ShResult> {
  return sh(
    ["docker", "cp", `${NSP_CONTAINER}:${srcInsideNsp}`, destOnTester],
    { failOk: options.failOk },
  );
}

/**
 * Run a one-shot tester-image container with nsp-e2e's anonymous /work
 * volume mounted and run the given SQL against `/work/data/proxy.db`. Used by phases 16 and 18 to inject audit
 * rows / restore proxy.db from a snapshot — `docker exec` can't help
 * because the production nsp image ships no sqlite CLI.
 */
export async function sqliteAgainstNspDb(
  sql: string,
  options: { failOk?: boolean } = {},
): Promise<ShResult> {
  return sh(
    [
      "docker",
      "run",
      "--rm",
      "--volumes-from",
      NSP_CONTAINER,
      "--entrypoint",
      "sqlite3",
      ...scopedHelperArgs(TESTER_IMAGE),
      "/work/data/proxy.db",
      sql,
    ],
    { failOk: options.failOk },
  );
}
