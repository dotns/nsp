// Runtime quarantine table. Each entry in `tests/e2e/quarantine.json`
// names a `(phase, case-name)` sub-case the suite must skip rather
// than fail. Phase files feed `q.skip` / `q.displayName` into
// `test.skipIf(...)` so quarantined cases land in the test report
// as skip entries with the reason embedded in the test name —
// without dropping the rest of the file from the run.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

interface QuarantineCase {
  phase: string;
  name: string;
  reason: string;
  ticket?: string;
}

interface QuarantineFile {
  version: number;
  cases: QuarantineCase[];
}

// The Dockerfile bakes `quarantine.json` at `/e2e/quarantine.json`
// and the repo holds it at `tests/e2e/quarantine.json`; both
// resolve to the same relative path from `src/lib/`, so a single
// import.meta.url lookup covers tester-container + host runs.
const QUARANTINE_PATH = fileURLToPath(
  new URL("../../quarantine.json", import.meta.url),
);

let cache: QuarantineCase[] | null = null;

function loadCases(): QuarantineCase[] {
  if (cache !== null) return cache;
  try {
    const parsed = JSON.parse(
      readFileSync(QUARANTINE_PATH, "utf-8"),
    ) as QuarantineFile;
    cache = parsed.cases ?? [];
  } catch {
    cache = [];
  }
  return cache;
}

export interface QuarantineHit {
  skip: boolean;
  reason?: string;
  ticket?: string;
  displayName: string;
}

/**
 * Look up `(phase, name)` in `quarantine.json`. When present,
 * `skip=true` and `displayName` carries a `[quarantined: ...]`
 * annotation so the test report records the reason on the skip
 * entry. Use as:
 *
 *   const q = quarantined("09-metrics", "the case name");
 *   test.skipIf(q.skip)(q.displayName, async () => { ... });
 */
export function quarantined(phase: string, name: string): QuarantineHit {
  for (const c of loadCases()) {
    if (c.phase === phase && c.name === name) {
      return {
        skip: true,
        reason: c.reason,
        ticket: c.ticket,
        displayName: `${name} [quarantined: ${c.reason}]`,
      };
    }
  }
  return { skip: false, displayName: name };
}
