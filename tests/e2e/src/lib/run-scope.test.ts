import { describe, expect, test } from "bun:test";
describe("run scope", () => {
  test("repository roots are stable and distinct across every resource", async () => {
    const { createRunScope } = await import("./run-scope.ts");
    const first = createRunScope("/checkout/first");
    const second = createRunScope("/checkout/second");
    expect(createRunScope("/checkout/first")).toEqual(first);
    expect(createRunScope("/checkout/first/.")).toEqual(first);
    expect(first.id).not.toBe(second.id);
    for (const [key, value] of Object.entries(first.env)) {
      if (key.startsWith("E2E_WG_")) expect(value).toMatch(/^10\.232\.\d{1,3}\./);
      else expect(value).toContain(first.id);
      expect(value).not.toBe(second.env[key as keyof typeof second.env]);
    }
    const wgPrefix = first.env.E2E_WG_SUBNET.split(".").slice(0, 3).join(".");
    expect(first.env.E2E_WG_SERVER_IP).toBe(`${wgPrefix}.1`);
    expect(first.env.E2E_WG_PEER_IP).toBe(`${wgPrefix}.3`);
    expect(first.env.E2E_WG_PEER_IP).not.toBe(first.env.E2E_WG_SERVER_IP);
    expect(first.env.E2E_WG_CONTROL_IP).toBe(`${wgPrefix}.4`);
    expect(first.env.E2E_WG_CONTROL_IP).not.toBe(first.env.E2E_WG_PEER_IP);
    expect(Object.keys(first.env).sort()).toEqual([
      "E2E_CN_NETWORK", "E2E_CN_TARGET_CONTAINER", "E2E_DEFAULT_TARGET_CONTAINER",
      "E2E_LABEL", "E2E_MOCK_CONTAINER", "E2E_MOCK_IMAGE", "E2E_NETWORK",
      "E2E_NSP_CONTAINER", "E2E_NSP_IMAGE", "E2E_PEBBLE_CONFIG_CONTAINER",
      "E2E_PEBBLE_CONFIG_VOLUME", "E2E_PEBBLE_CONTAINER", "E2E_PROJECT",
      "E2E_QUIC_TESTER_IMAGE", "E2E_QUIC_TLS_CONTAINER", "E2E_QUIC_TLS_VOLUME",
      "E2E_RUN_ID", "E2E_TESTER_CONTAINER", "E2E_TESTER_IMAGE",
      "E2E_TLS_CONTAINER", "E2E_TLS_VOLUME",
      "E2E_WG_SUBNET", "E2E_WG_SERVER_IP", "E2E_WG_PEER_IP", "E2E_WG_CONTROL_IP",
    ].sort());
  });

  test("image tag lists contain exactly the four tags owned by each scope", async () => {
    const { createRunScope, runImageTags } = await import("./run-scope.ts");
    const first = createRunScope("/checkout/first", "first");
    const second = createRunScope("/checkout/second", "second");
    const firstTags = runImageTags(first);
    const secondTags = runImageTags(second);
    expect(firstTags).toEqual([
      "nsp:e2e-first",
      "nsp-e2e-tester:e2e-first",
      "nsp-e2e-tester-quic:e2e-first",
      "nsp-e2e-mock-control:e2e-first",
    ]);
    expect(secondTags).toEqual([
      "nsp:e2e-second",
      "nsp-e2e-tester:e2e-second",
      "nsp-e2e-tester-quic:e2e-second",
      "nsp-e2e-mock-control:e2e-second",
    ]);
    for (const tag of firstTags) expect(secondTags).not.toContain(tag);
  });

  test("explicit run ids override the root hash and reject invalid values", async () => {
    const { createRunScope } = await import("./run-scope.ts");
    expect(createRunScope("/checkout/first", "custom-01").id).toBe("custom-01");
    expect(createRunScope("/checkout/second", "custom-01")).toEqual(createRunScope("/checkout/first", "custom-01"));
    for (const id of ["", "Upper", "a_b", "a/b", "a b", "a\n", "a".repeat(17)]) {
      expect(() => createRunScope("/checkout/first", id)).toThrow("E2E_RUN_ID");
    }
    expect(createRunScope("/checkout/first", "a".repeat(16)).id).toBe("a".repeat(16));
    for (const id of ["-", "-abc"]) {
      const scope = createRunScope("/checkout/first", id);
      expect(scope.id).toBe(id);
      for (const image of [scope.env.E2E_NSP_IMAGE, scope.env.E2E_TESTER_IMAGE, scope.env.E2E_QUIC_TESTER_IMAGE, scope.env.E2E_MOCK_IMAGE]) {
        expect(image.split(":")[1]).toMatch(/^[a-z0-9_][a-z0-9_.-]*$/);
      }
    }
  });

  test("overlap advances in fixed order and retains host offsets", async () => {
    const { createRunScope, createRunNetwork } = await import("./run-scope.ts");
    const scope = createRunScope("/checkout/first");
    const calls: string[][] = [];
    const env = await createRunNetwork(scope, async (args) => {
      calls.push(args);
      return calls.length === 1
        ? { code: 1, stdout: "", stderr: "Error response from daemon: Pool overlaps with other one on this address space" }
        : { code: 0, stdout: "network-id", stderr: "" };
    });
    expect(calls).toHaveLength(2);
    const firstSubnet = calls[0]![calls[0]!.indexOf("--subnet") + 1]!;
    const nextSubnet = calls[1]![calls[1]!.indexOf("--subnet") + 1]!;
    expect(Number(nextSubnet.split(".")[2])).toBe((Number(firstSubnet.split(".")[2]) + 1) % 256);
    expect(calls[1]).toContain(scope.env.E2E_LABEL!);
    expect(calls[1]!.at(-1)).toBe(scope.env.E2E_NETWORK);
    const prefix = nextSubnet.slice(0, nextSubnet.lastIndexOf(".") + 1);
    expect(env["E2E_SUBNET"]).toBe(nextSubnet);
    expect(env["E2E_NSP_IP"]).toBe(`${prefix}10`);
    expect(env["E2E_TESTER_IP"]).toBe(`${prefix}30`);
    expect(env["E2E_DEFAULT_TARGET_IP"]).toBe(`${prefix}20`);
    expect(env["E2E_GATEWAY"]).toBe(`${prefix}1`);
    const repeated: string[][] = [];
    await createRunNetwork(scope, async (args) => {
      repeated.push(args);
      return { code: 0, stdout: "", stderr: "" };
    });
    expect(repeated[0]).toEqual(calls[0]);
  });

  test("all overlapping pools fail explicitly after every candidate", async () => {
    const { createRunScope, createRunNetwork } = await import("./run-scope.ts");
    const subnets = new Set<string>();
    await expect(createRunNetwork(createRunScope("/checkout/first"), async (args) => {
      subnets.add(args[args.indexOf("--subnet") + 1]!);
      return { code: 1, stdout: "", stderr: "Pool overlaps with other one on this address space" };
    })).rejects.toThrow("exhausted all 256 /24 subnets in 10.231.0.0/16");
    expect(subnets.size).toBe(256);
  });

  test("non-overlap Docker errors fail immediately", async () => {
    const { createRunScope, createRunNetwork } = await import("./run-scope.ts");
    let calls = 0;
    await expect(createRunNetwork(createRunScope("/checkout/first"), async () => {
      calls++;
      return { code: 1, stdout: "", stderr: "permission denied" };
    })).rejects.toThrow("permission denied");
    expect(calls).toBe(1);
  });
});

test("temporary Docker helpers inherit the run label and distinct scoped names", async () => {
  const { createRunScope, scopedHelperArgs } = await import("./run-scope.ts");
  const scope = createRunScope("/checkout/helpers");
  const args = scopedHelperArgs(scope.env.E2E_TESTER_IMAGE, scope.env);
  const other = scopedHelperArgs(scope.env.E2E_TESTER_IMAGE, scope.env);
  expect(args[args.indexOf("--label") + 1]).toBe(scope.env.E2E_LABEL);
  expect(args[args.indexOf("--name") + 1]).toStartWith(`${scope.env.E2E_PROJECT}-helper-`);
  expect(args[args.indexOf("--name") + 1]).not.toBe(other[other.indexOf("--name") + 1]);
  expect(args.at(-1)).toBe(scope.env.E2E_TESTER_IMAGE);
});


test("the second external bridge preserves its static host offsets", async () => {
  const { createRunScope, createRunNetwork } = await import("./run-scope.ts");
  const scope = createRunScope("/checkout/second-bridge");
  let command: string[] = [];
  const env = await createRunNetwork(scope, async (args) => {
    command = args;
    return { code: 0, stdout: "network-id", stderr: "" };
  }, "cn");
  expect(command.at(-1)).toBe(scope.env.E2E_CN_NETWORK);
  expect(command[command.indexOf("--label") + 1]).toBe(scope.env.E2E_LABEL);
  const prefix = env["E2E_CN_SUBNET"]!.slice(0, env["E2E_CN_SUBNET"]!.lastIndexOf("."));
  expect(env["E2E_NSP_CN_IP"]).toBe(`${prefix}.10`);
  expect(env["E2E_CN_TARGET_IP"]).toBe(`${prefix}.20`);
});
