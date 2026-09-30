import { expect, test } from "bun:test";
import { captureCommands, managedPacketSummary } from "./managed-wg-diagnostics.ts";

test("packet diagnostics retain both streams and collect later probes after a failed command", async () => {
  const result = await captureCommands([
    ["bun", "-e", "process.stdout.write('known stdout'); process.stderr.write('known stderr'); process.exit(7)"],
    ["bun", "-e", "process.stdout.write('second probe')"],
  ]);
  expect(result).toEqual([
    { argv: ["bun", "-e", "process.stdout.write('known stdout'); process.stderr.write('known stderr'); process.exit(7)"], code: 7, stdout: "known stdout", stderr: "known stderr" },
    { argv: ["bun", "-e", "process.stdout.write('second probe')"], code: 0, stdout: "second probe", stderr: "" },
  ]);
});

test("packet diagnostics correlate outcomes and status without disclosing descriptor secrets", () => {
  const snapshot = { register: [], config: [], status: [
    { at: 1, node_id: "node", body: { cursor: "earlier", runtime: { managed_failures: [] } } },
    { at: 2, node_id: "node", body: { cursor: "packet", service: { wg_reserved_addresses: ["service address"], wg_public_key: "public", wg_port: 12, ss_identity_key: "secret", future_secret: "secret" }, runtime: { wg_running: true, managed_failures: [{ section: "settings", code: "runtime_apply_failure", diagnostic_secret: "secret" }] } } },
  ], report: [
    { at: 3, node_id: "node", response_status: 204, body: { cursor: "packet", outcomes: [{ section: "user", user_id: "peer owner", result: "rejected", code: "invalid_user", credentials: "secret" }] } },
    { at: 4, node_id: "node", body: { cursor: "unrelated", outcomes: [] } },
  ] };
  const result = managedPacketSummary(snapshot, "packet");
  expect(result.status).toHaveLength(1);
  expect(result.report).toHaveLength(1);
  expect(result.status[0].runtime.managed_failures).toEqual([{ section: "settings", code: "runtime_apply_failure" }]);
  expect(result.report[0]).toMatchObject({ response_status: 204, outcomes: [{ section: "user", user_id: "peer owner", result: "rejected", code: "invalid_user" }] });
  expect(JSON.stringify(result)).not.toContain("secret");
});

test("packet diagnostics continue after a probe cannot spawn", async () => {
  const result = await captureCommands([["/nonexistent-managed-diagnostic-command"], ["bun", "-e", "process.stdout.write('available')"]]);
  expect(result[0].code).toBeNull();
  expect(result[0].stderr).toContain("nonexistent-managed-diagnostic-command");
  expect(result[1]).toMatchObject({ code: 0, stdout: "available", stderr: "" });
});
