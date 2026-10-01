import { createHash, randomUUID } from "node:crypto";
import { resolve } from "node:path";

function hash(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

/** The wrapper is the sole source of names consumed inside the tester. */
export function runValue(name: string, env: Record<string, string | undefined> = process.env): string {
  const value = env[name];
  if (!value) throw new Error(`missing ${name}; start the suite through the runner`);
  return value;
}

export function createRunScope(repositoryRoot: string, override?: string) {
  const id = override ?? hash(resolve(repositoryRoot)).slice(0, 12);
  if (!/^[a-z0-9-]{1,16}$/.test(id)) {
    throw new Error("E2E_RUN_ID must contain 1 to 16 lowercase letters, digits or hyphens");
  }
  const prefix = `nsp-e2e-${id}`;
  const wgPrefix = `10.232.${Number.parseInt(hash(`${id}:wg`).slice(0, 2), 16)}`;
  return {
    id,
    env: {
      E2E_RUN_ID: id,
      E2E_WG_SUBNET: `${wgPrefix}.0/24`,
      E2E_WG_SERVER_IP: `${wgPrefix}.1`,
      E2E_WG_PEER_IP: `${wgPrefix}.3`,
      E2E_WG_CONTROL_IP: `${wgPrefix}.4`,
      E2E_PROJECT: prefix,
      E2E_LABEL: `nsp.e2e=${id}`,
      E2E_NSP_CONTAINER: prefix,
      E2E_TESTER_CONTAINER: `${prefix}-tester`,
      E2E_MOCK_CONTAINER: `${prefix}-mock-control`,
      E2E_PEBBLE_CONTAINER: `${prefix}-pebble`,
      E2E_PEBBLE_CONFIG_CONTAINER: `${prefix}-pebble-config`,
      E2E_TLS_CONTAINER: `${prefix}-tls-init`,
      E2E_QUIC_TLS_CONTAINER: `${prefix}-quic-tls-init`,
      E2E_CN_TARGET_CONTAINER: `${prefix}-split-cn-target`,
      E2E_DEFAULT_TARGET_CONTAINER: `${prefix}-split-default-target`,
      E2E_NETWORK: `${prefix}-net`,
      E2E_CN_NETWORK: `${prefix}-cn-net`,
      E2E_NSP_IMAGE: `nsp:e2e-${id}`,
      E2E_TESTER_IMAGE: `nsp-e2e-tester:e2e-${id}`,
      E2E_QUIC_TESTER_IMAGE: `nsp-e2e-tester-quic:e2e-${id}`,
      E2E_MOCK_IMAGE: `nsp-e2e-mock-control:e2e-${id}`,
      E2E_TLS_VOLUME: `${prefix}-tls-certs`,
      E2E_QUIC_TLS_VOLUME: `${prefix}-quic-tls-certs`,
      E2E_PEBBLE_CONFIG_VOLUME: `${prefix}-pebble-config`,
    },
  };
}

export type RunScope = ReturnType<typeof createRunScope>;

/** Exact locally built tags belonging to this run scope. */
export function runImageTags(scope: RunScope): string[] {
  return [
    scope.env.E2E_NSP_IMAGE,
    scope.env.E2E_TESTER_IMAGE,
    scope.env.E2E_QUIC_TESTER_IMAGE,
    scope.env.E2E_MOCK_IMAGE,
  ];
}

interface DockerResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** Docker's IPAM validates overlap against all existing network pools. */
export async function createRunNetwork(
  scope: RunScope,
  docker: (args: string[]) => Promise<DockerResult>,
  kind: "e2e" | "cn" = "e2e",
): Promise<Record<string, string>> {
  const offset = Number.parseInt(hash(`${scope.id}:${kind}`).slice(0, 8), 16) % 256;
  const name = kind === "e2e" ? scope.env.E2E_NETWORK : scope.env.E2E_CN_NETWORK;
  for (let candidate = 0; candidate < 256; candidate++) {
    const prefix = `10.231.${(offset + candidate) % 256}`;
    const subnet = `${prefix}.0/24`;
    const result = await docker([
      "docker", "network", "create", "--driver", "bridge",
      "--label", scope.env.E2E_LABEL, "--subnet", subnet, name,
    ]);
    if (result.code === 0) {
      return kind === "e2e"
        ? {
            E2E_SUBNET: subnet,
            E2E_GATEWAY: `${prefix}.1`,
            E2E_NSP_IP: `${prefix}.10`,
            E2E_TESTER_IP: `${prefix}.30`,
            E2E_DEFAULT_TARGET_IP: `${prefix}.20`,
          }
        : {
            E2E_CN_SUBNET: subnet,
            E2E_NSP_CN_IP: `${prefix}.10`,
            E2E_CN_TARGET_IP: `${prefix}.20`,
          };
    }
    if (!result.stderr.includes("Pool overlaps with other one on this address space")) {
      throw new Error(`docker network create ${name} failed: ${result.stderr.trim()}`);
    }
  }
  throw new Error(`network ${name}: exhausted all 256 /24 subnets in 10.231.0.0/16`);
}

/** Name and label each one-shot helper before supplying its image to Docker. */
export function scopedHelperArgs(
  image: string,
  env: Record<string, string | undefined> = process.env,
): string[] {
  return [
    "--name", `${runValue("E2E_PROJECT", env)}-helper-${randomUUID()}`,
    "--label", runValue("E2E_LABEL", env),
    image,
  ];
}
