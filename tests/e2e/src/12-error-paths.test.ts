// PHASE: 12-error-paths; OWNER: initial-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 12 — error-path hygiene: 404 on unknown user / unknown route,
// 401 without auth, RFC 7807 problem+json shape on malformed bodies,
// and the legacy `/api/{ss,wg}/...` user-scoped routes 404 (a unit
// test already pins this; the e2e cross-checks the routing table
// matches what the server actually serves). Self-contained — no
// resources created.

import { beforeAll, describe, expect, test } from "bun:test";

import { Client } from "./lib/client.ts";
import { bootstrapClient, env } from "./lib/setup.ts";

let client: Client;

beforeAll(async () => {
  client = await bootstrapClient();
});

describe("phase 12 — error paths", () => {
  test("GET unknown user — 404", async () => {
    const r = await client.status(
      "GET",
      "/api/users/00000000-0000-0000-0000-000000000000",
    );
    expect(r.status).toBe(404);
  });

  test("unauthenticated request rejected (401)", async () => {
    // Use a fresh client with no token rather than mutating the
    // shared one — keeps the assertion scoped and avoids any
    // cleanup ordering hazards.
    const anon = new Client(env.base);
    const r = await anon.status("GET", "/api/me");
    expect(r.status).toBe(401);
  });

  test("unknown route returns 404", async () => {
    // axum's fallback. Pin this so a future router rework that
    // accidentally routes /api/* to a permissive handler is caught.
    const r = await client.status("GET", "/api/this-route-does-not-exist");
    expect(r.status).toBe(404);
  });

  test("legacy /api/ss/* user-scoped routes return 404", async () => {
    // The v1 surface routed user CRUD under /api/ss/users and
    // /api/wg/peers. The current API serves user-scoped operations
    // only under /api/users/:id/{ss,wg}/.... Pin the legacy paths to
    // 404 so a regression that resurrects them (e.g. a stray
    // .route("/api/ss/users", ...) call) fails loudly.
    for (const path of [
      "/api/ss/users",
      "/api/wg/peers",
      "/api/ss/users/anything",
      "/api/wg/peers/anything",
    ]) {
      const r = await client.status("GET", path);
      expect(r.status).toBe(404);
    }
  });

  test("missing required body field rejected (400 or 422)", async () => {
    // POST /api/users requires a `name`; empty body fails the serde
    // extractor. axum surfaces deny_unknown_fields and missing-field
    // errors via the JSON extractor as 422; the explicit
    // BadRequest path lands at 400. Accept either — the assertion
    // here is "the server refused without crashing".
    const r = await client.status("POST", "/api/users", {});
    expect([400, 422]).toContain(r.status);
  });

  test("malformed JSON body rejected with 4xx", async () => {
    // Send a raw non-JSON payload to /api/users (which requires a
    // JSON body). axum's built-in Json extractor catches the syntax
    // error before our handler runs, so the response is the
    // framework's `400 text/plain` rather than the
    // `application/problem+json` shape that ApiError emits on the
    // explicit error paths.
    //
    // We pin the bare-minimum invariants the framework path
    // guarantees today: status is in the 4xx range and the body
    // mentions JSON in some form so a regression that swallows the
    // syntax error silently (200 + empty body) fails. The full
    // RFC 7807 problem+json shape on this path needs an nsp source
    // change — tracked in `tests/e2e/DEFERRED.md` under section R.
    const r = await fetch(`${env.base}/api/users`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Authorization: `Bearer ${client.getToken()}`,
      },
      body: "{this is not valid json",
    });
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect(r.status).toBeLessThan(500);
    const body = await r.text();
    // The framework path mentions "JSON" in its error message; the
    // ApiError path embeds the parse error in problem+json `detail`.
    // Either way the body has a hint of the failure source.
    expect(body.toLowerCase()).toContain("json");
  });
});
