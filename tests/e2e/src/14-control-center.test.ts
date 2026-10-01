// PHASE: 14-control-center; OWNER: control-center-suite; QUARANTINED: false; SINCE: pre-2026-05-22
import { beforeAll, describe, expect, test } from "bun:test";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import { dockerStop, dockerStart, sqliteAgainstNspDb } from "./lib/docker.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";
import { captures, center, descriptor, managedSettings, publish, richUser } from "./lib/managed-center.ts";
import { runValue } from "./lib/run-scope.ts";
import { stageResumeSql } from "./lib/managed-recovery.ts";
import type { Client } from "./lib/client.ts";
import type { User } from "./lib/types.ts";

const managed = process.env["E2E_CONTROL_MODE"] === "managed";
let client: Client;
beforeAll(async () => { client = await bootstrapClient(); });

if (managed) describe("managed control processing", () => {
  test("enrollment descriptor and local ownership", async () => {
    const service = await descriptor();
    expect(service.wg_public_key).toBeTruthy();
    expect(service.ss_identity_key).toBeTruthy();
    expect(service.capabilities).toContain("wg");
    const response = await client.status<{ code: string }>("POST", "/api/users", { name: "refused" });
    expect(response.status).toBe(409);
    expect(response.body.code).toBe("managed_by_center");
  });

  test("full then delta processes valid users despite rejection and clears corrected failures", async () => {
    const service = await descriptor();
    const cursor = `  full|\ncafé-${uniqueSuffix()}  `;
    const bad = richUser("center-invalid");
    bad.wg_peers = [{ id: "outside", label: "outside", public_key: Buffer.alloc(32, 19).toString("base64"), psk: null, allowed_ip: runValue("E2E_TESTER_IP"), rate_kbps: 0 }];
    await publish({ kind: "full", cursor, users: [richUser("center-before"), bad, richUser("center-after")], settings: managedSettings(service), firewall: [] });
    const seen = await captures();
    const status = seen.status.findLast((capture) => capture.body.cursor === cursor)!;
    expect(status.body.runtime.managed_failures).toContainEqual(expect.objectContaining({ section: "user", user_id: bad.id, code: "invalid_user", cursor }));
    const after = await client.ok<User>("GET", "/api/users/center-after");
    expect(after.source).toBe("control");
    await waitUntil(30_000, async () => (await captures()).report.filter((capture) => capture.body.cursor === cursor).flatMap((capture) => capture.body.outcomes).some((outcome: any) => outcome.user_id === "center-after" && outcome.result === "completed"), { label: "valid user outcome after rejected user" });
    await publish({ kind: "delta", cursor: "delta-corrected", upsert: [richUser(bad.id)], delete: ["center-before"] });
    const corrected = (await captures()).status.findLast((capture) => capture.body.cursor === "delta-corrected")!;
    expect(corrected.body.runtime.managed_failures.some((failure: any) => failure.user_id === bad.id)).toBe(false);
    expect((await client.status("GET", "/api/users/center-before")).status).toBe(404);
  });

  test("report transport retries the same correlated payload after rejection", async () => {
    const before = (await captures()).report.length;
    await center("transport", "PUT", { reject_reports: 1, reject_report_cursor: "retry-report" });
    await publish({ kind: "delta", cursor: "retry-report", upsert: [richUser("redelivery")] });
    const repeated = await waitUntil(45_000, async () => {
      const reports = (await captures()).report.slice(before).filter((capture) => capture.body.cursor === "retry-report");
      const first = reports[0];
      return first && reports.filter((capture) => JSON.stringify(capture.body) === JSON.stringify(first.body)).length >= 2 ? reports : false;
    }, { label: "durable report redelivery" });
    expect(repeated[0]!.body.cursor).toBe("retry-report");
    expect(repeated[0]!.response_status).toBe(503);
    expect(repeated.find((capture) => capture.response_status === 204 && JSON.stringify(capture.body) === JSON.stringify(repeated[0]!.body))).toBeTruthy();
  });

  test("restart resumes incomplete receipt and does not reprocess completed work", async () => {
    await center("snapshot", "PUT", { kind: "noop" });
    await dockerStop();
    const sealedBefore = await sqliteAgainstNspDb("SELECT id FROM managed_config_work WHERE completed=1 ORDER BY id;");
    const ids = sealedBefore.stdout.trim().split("\n").map(Number);
    expect(ids.length).toBeGreaterThan(0);
    expect(ids.every((id) => Number.isSafeInteger(id) && id > 0)).toBe(true);
    const completedIds = ids.join(",");
    const completedItemsSql = `SELECT work_id,section,user_id,rule_id,attempted,result FROM managed_work_items WHERE work_id IN (${completedIds}) ORDER BY work_id,section,user_id,rule_id;`;
    const completedItemsBefore = await sqliteAgainstNspDb(completedItemsSql);
    const source = await sqliteAgainstNspDb("SELECT w.id FROM managed_config_work w JOIN managed_work_items i ON i.work_id=w.id WHERE w.kind='full' AND w.completed=1 AND i.section='user' AND i.user_id='center-after' ORDER BY w.id LIMIT 1;");
    const sourceId = Number(source.stdout.trim());
    expect(Number.isSafeInteger(sourceId) && sourceId > 0).toBe(true);
    const resumedCursor = await sqliteAgainstNspDb(`SELECT hex(cursor) FROM managed_config_work WHERE id=${sourceId};`);
    const cursor = Buffer.from(resumedCursor.stdout.trim(), "hex").toString("utf8");
    await sqliteAgainstNspDb(stageResumeSql(sourceId, "center-after"));
    const configBefore = (await captures()).config.length;
    await dockerStart();
    await waitForApi(runValue("NSP_BASE"), 30_000);
    client = await bootstrapClient();
    await waitUntil(20_000, async () => (await captures()).config.slice(configBefore).find((capture) => capture.body.cursor === cursor), { label: "processed cursor after restart" });
    await waitUntil(20_000, async () => (await client.status("GET", "/api/users/center-after")).status === 200, { label: "unfinished item resumed" });
    const pending = await sqliteAgainstNspDb("SELECT COUNT(*) FROM managed_config_work WHERE completed=0;");
    expect(pending.stdout.trim()).toBe("0");
    const sealedAfter = await sqliteAgainstNspDb(`SELECT id FROM managed_config_work WHERE completed=1 AND id IN (${completedIds}) ORDER BY id;`);
    expect(sealedAfter.stdout).toBe(sealedBefore.stdout);
    expect((await sqliteAgainstNspDb(completedItemsSql)).stdout).toBe(completedItemsBefore.stdout);
    expect((await client.status("GET", "/api/users/center-before")).status).toBe(404);
    expect((await captures()).register).toHaveLength(1);
  });

  test("reset removes the cursor and the next noop leaves it absent", async () => {
    const before = (await captures()).config.length;
    await center("snapshot", "PUT", { kind: "reset" });
    await waitUntil(20_000, async () => (await captures()).config.slice(before).some((capture) => !("cursor" in capture.body)), { label: "unconditional pull after reset" });
    const count = await sqliteAgainstNspDb("SELECT COUNT(*) FROM managed_config_work WHERE completed=0;");
    expect(count.stdout.trim()).toBe("0");
  });
});

if (!managed) describe("standalone behavior", () => {
  test("a never-enrolled node accepts local business writes", async () => {
    const user = await client.ok<User>("POST", "/api/users", { name: `standalone-${uniqueSuffix()}` });
    expect(user.source).toBe("local");
    await client.ok("DELETE", `/api/users/${user.id}`);
  });
});
