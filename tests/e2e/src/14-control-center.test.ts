// PHASE: 14-control-center; OWNER: control-center-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Enrollment and durable ownership against the private mock center.

import { runValue } from "./lib/run-scope.ts";
import { beforeAll, describe, expect, test } from "bun:test";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import { dockerRestart } from "./lib/docker.ts";
import { sh } from "./lib/sh.ts";
import { waitForApi, waitUntil } from "./lib/wait.ts";
import type { Client } from "./lib/client.ts";
import type { User } from "./lib/types.ts";

const mockBase = process.env["MOCK_CONTROL_BASE"] ?? "";
const managed = process.env["E2E_CONTROL_MODE"] === "managed";
const apiBase = process.env["NSP_BASE"] ?? "http://nsp:8443";

type Captures = {
  register: Array<{ node_id: string; body: { service: Record<string, unknown> } }>;
  config: unknown[];
  status: unknown[];
  report: unknown[];
};

async function captures(): Promise<Captures> {
  const response = await fetch(`${mockBase}/__test__/captures`);
  if (!response.ok) throw new Error(`mock captures returned ${response.status}`);
  return response.json() as Promise<Captures>;
}

let client: Client;

beforeAll(async () => {
  client = await bootstrapClient();
});

if (managed) describe("managed enrollment", () => {
  test("an empty node enrolls with its own service descriptor", async () => {
    const seen = await waitUntil(20_000, async () => {
      const value = await captures();
      return value.register.length === 1 && value.status.length > 0 ? value : false;
    }, { label: "registration and status" });
    expect(seen.register[0]?.node_id).toBe("node-e2e");
    expect(seen.register[0]?.body.service["public_host"]).toBe("nsp.e2e.local");
    expect(seen.register[0]?.body.service["wg_public_key"]).toBeTruthy();
    expect(seen.register[0]?.body.service["ss_identity_key"]).toBeTruthy();
    expect(JSON.stringify(seen.register[0]?.body)).not.toContain("private_key");
  });

  test("local business writes return managed_by_center", async () => {
    const response = await client.status<{ code: string }>("POST", "/api/users", {
      name: `managed-refused-${uniqueSuffix()}`,
    });
    expect(response.status).toBe(409);
    expect(response.body.code).toBe("managed_by_center");
  });

  test("ownership and identity survive a node restart", async () => {
    await dockerRestart();
    await waitForApi(apiBase, 30_000);
    client = await bootstrapClient();
    const response = await client.status<{ code: string }>("POST", "/api/users", {
      name: `restart-refused-${uniqueSuffix()}`,
    });
    expect(response.status).toBe(409);
    expect(response.body.code).toBe("managed_by_center");
    expect((await captures()).register).toHaveLength(1);
  });

  test("ownership survives loss of center connectivity", async () => {
    await sh(["docker", "stop", runValue("E2E_MOCK_CONTAINER")]);
    const response = await client.status<{ code: string }>("POST", "/api/users", {
      name: `offline-refused-${uniqueSuffix()}`,
    });
    expect(response.status).toBe(409);
    expect(response.body.code).toBe("managed_by_center");
  });
});

if (!managed) describe("standalone behavior", () => {
  test("a never-enrolled node accepts local business writes", async () => {
    const user = await client.ok<User>("POST", "/api/users", {
      name: `standalone-${uniqueSuffix()}`,
    });
    expect(user.source).toBe("local");
    await client.ok("DELETE", `/api/users/${user.id}`);
  });
});
