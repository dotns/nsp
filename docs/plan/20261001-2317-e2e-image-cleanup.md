# Remove run-owned end-to-end image tags

- **status**: proposed
- **createdAt**: 2026-10-01 23:17

## Context

The run scope defines four locally built image tags: node, tester, QUIC tester, and mock control. Container, volume, and network cleanup currently leaves those tags behind. Cleanup must remove only these exact names after containers are gone, without forcing image removal or pruning build caches.

The runner builds the node image in `main()` before `runMode()` calls its pre-run teardown. Each mode also tears down before returning, and `main()` can run multiple modes. Removing image tags in every existing teardown therefore deletes the freshly built node image before its first use and between modes. The split-tunnel path also has separate pre-run and final teardown calls.

## Proposal

Expose an explicit list of the scope's four image tags and test exact ownership against another scope. Remove tags by name using non-forced Docker image removal; ignore an already absent tag and report other removal failures. Keep cleanup after the container sweep.

Run the stale-resource cleanup before building the node image. Preserve images through intermediate mode cleanup and remove them at the final run teardown, including failure and signal cleanup. This requires changes to lifecycle call sites in addition to the teardown body. Restricting edits to the teardown body cannot express this ordering faithfully.

## Scope

The image list, its focused tests, the runner cleanup lifecycle, and one README sentence describing image cleanup. No cache pruning, base-image removal, or unrelated cleanup.

## Validation

Establish a failing ownership-list test before implementing it. Run the focused run-scope tests and the complete Rust and UI self-check. Docker lifecycle verification remains outstanding until the runner lifecycle can be changed safely.

## Open constraint

The permitted runner edits currently cover teardown only. Implementation requires permission to change the pre-run, intermediate, and final cleanup call sites and move the node build after the stale-resource sweep. No executable changes have been made while this constraint is unresolved.

The existing Rust and UI self-check completed successfully. The existing run-scope tests also passed. These results establish the current baseline; image cleanup has not been implemented or verified.
