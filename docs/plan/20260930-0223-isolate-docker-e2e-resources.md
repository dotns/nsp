# Isolate Docker end-to-end resources

- **status**: completed

## Problem

Global Docker resource names and cleanup labels prevent independent checkouts from running concurrently.

## Design

Derive a stable run id from the absolute repository root unless a validated override is supplied. Derive every mutable resource name and label value from that id. Create a bridge by trying every /24 in the dedicated /16, starting from a hash-derived offset and retrying only Docker pool-overlap refusals. Compose consumes the external bridge. Pass the selected subnet and unchanged host offsets into tests through the environment. Cleanup remains confined to that run.

The split-tunnel harness receives a second external bridge and its addresses from the wrapper. Existing protocol behavior, assertions, skips and BuildKit cache sharing remain unchanged.

## Validation

Run focused unit tests and static compose/resource checks. Docker end-to-end and concurrency verification run separately.

## Results

The focused unit suite and configured TypeScript check pass. Read-only compose validation covers every overlay with two independent ids. Existing protocol test declarations, assertions and skip lines are unchanged. The existing root-level todo declaration still fails a supplemental standalone typecheck. Docker execution and concurrency verification remain pending.
