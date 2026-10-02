import { expect, test } from "bun:test";
import { assertSettledEventWindow } from "./managed-event-window.ts";

test("current lifecycle window excludes an expired startup phase and unsettled delivery", () => {
  // Independently known timestamps calibrate the same duration comparison.
  const known = { restartRequestedAt: 100, intervalMs: 30_000, streamGeneration: 4, configCount: 7 };
  expect(() => assertSettledEventWindow(known, { now: 1100, streamGeneration: 4, activeStreams: 1, configCount: 7 }, 5000)).not.toThrow();
  expect(() => assertSettledEventWindow(known, { now: 67_000, streamGeneration: 4, activeStreams: 1, configCount: 7 }, 5000)).toThrow("periodic deadline");
  // Previous work and restarts retain older capture history; only the current start bounds the timer.
  const current = { restartRequestedAt: 67_000, intervalMs: 30_000, streamGeneration: 9, configCount: 31 };
  const settled = { now: 72_000, streamGeneration: 9, activeStreams: 1, configCount: 31 };
  expect(() => assertSettledEventWindow(current, settled, 5000)).not.toThrow();
  expect(() => assertSettledEventWindow(current, { ...settled, streamGeneration: 10 }, 5000)).toThrow("event stream changed");
  expect(() => assertSettledEventWindow(current, { ...settled, activeStreams: 0 }, 5000)).toThrow("event stream changed");
  expect(() => assertSettledEventWindow(current, { ...settled, configCount: 32 }, 5000)).toThrow("fetch has not settled");
  expect(() => assertSettledEventWindow(current, { ...settled, now: 92_000 }, 5000)).toThrow("periodic deadline");
  expect(() => assertSettledEventWindow(current, { ...settled, now: Number.NaN }, 5000)).toThrow("invalid observation clock");
  expect(() => assertSettledEventWindow(current, { ...settled, streamGeneration: Number.NaN }, 5000)).toThrow("missing stream generation");
});
