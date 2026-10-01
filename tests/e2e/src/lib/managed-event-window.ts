/** A start call precedes creation of the node's periodic timer. */
export type EventWindow = {
  restartRequestedAt: number;
  intervalMs: number;
  streamGeneration: number;
  configCount: number;
};
export type EventObservation = {
  now: number;
  streamGeneration: number;
  activeStreams: number;
  configCount: number;
};

export function assertSettledEventWindow(window: EventWindow, observed: EventObservation, budgetMs: number): void {
  if (!Number.isFinite(window.restartRequestedAt) || !Number.isFinite(observed.now) || observed.now < window.restartRequestedAt || !Number.isFinite(budgetMs) || budgetMs < 0) throw new Error("invalid observation clock");
  if (!Number.isSafeInteger(window.streamGeneration) || window.streamGeneration < 1 || !Number.isSafeInteger(observed.streamGeneration)) throw new Error("missing stream generation");
  if (!Number.isSafeInteger(window.configCount) || window.configCount < 0 || !Number.isSafeInteger(observed.configCount)) throw new Error("missing configuration capture count");
  if (!Number.isFinite(window.intervalMs) || window.intervalMs < 30_000) throw new Error("periodic interval is not deliberately long");
  if (observed.activeStreams !== 1 || observed.streamGeneration !== window.streamGeneration) throw new Error("event stream changed during observation");
  if (observed.configCount !== window.configCount) throw new Error("configuration fetch has not settled");
  if (observed.now + budgetMs >= window.restartRequestedAt + window.intervalMs) throw new Error("periodic deadline can explain delivery");
}
