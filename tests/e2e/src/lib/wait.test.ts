import { afterEach, describe, expect, test } from "bun:test";

import { waitForApi } from "./wait.ts";

const servers: Array<ReturnType<typeof Bun.serve>> = [];

afterEach(() => {
  for (const server of servers.splice(0)) {
    server.stop(true);
  }
});

describe("waitForApi", () => {
  test("keeps polling with a fresh per-probe abort signal", async () => {
    const readyAt = Date.now() + 5_000;
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname !== "/api/healthz") {
          return new Response("not found", { status: 404 });
        }
        if (Date.now() < readyAt) {
          return new Response("starting", { status: 503 });
        }
        return Response.json({ ok: true });
      },
    });
    servers.push(server);

    await expect(
      waitForApi(`http://${server.hostname}:${server.port}`, 10_000),
    ).resolves.toBe(true);
  }, 12_000);
});
