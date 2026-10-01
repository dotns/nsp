import { runValue } from "./run-scope.ts";

type Result = { code: number; stdout: string; stderr: string };

/** Collect setup dependency evidence before the runner removes its containers. */
export async function captureManagedSetupFailure(
  env: Record<string, string | undefined>,
  run: (argv: string[]) => Promise<Result>,
) {
  const container = runValue("E2E_QUIC_TLS_CONTAINER", env);
  const collect = async (argv: string[]) => {
    try { return { argv, ...await run(argv) }; }
    catch (error) { return { argv, code: null, stdout: "", stderr: String(error) }; }
  };
  // Preserve the actual container ExitCode separately from the inspect command's code.
  const state = await collect(["docker", "inspect", "--format", "{{json .State}}", container]);
  const logs = await collect(["docker", "logs", "--timestamps", container]);
  return { container, state, logs };
}
