# Remove run-owned end-to-end image tags

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-10-01 23:17

## Description

Remove the four image tags named by the current end-to-end run scope after its containers are gone. Already absent tags are acceptable; images still used by containers must remain and be reported. Preserve other runs, base images, and BuildKit caches.

## Investigation

`createRunScope()` defines the four exact tags. `teardown()` sweeps containers before volumes and networks. It is also called before each mode and after each mode. `main()` builds the node image before the first pre-run teardown, so unconditional image deletion there would remove the fresh node tag. Intermediate cleanup would also delete the node image needed by the next mode.

## Proposal

See [the image cleanup plan](../plan/20261001-2317-e2e-image-cleanup.md). Correct cleanup needs a pre-build stale sweep, resource-only intermediate cleanup, and final image cleanup on success, failure, and signals.

## Acceptance

- Exact four-tag ownership list: pending; executable changes require the lifecycle scope constraint to be resolved.
- Non-forced cleanup and already absent handling: pending.
- Rust and UI self-check: passed on the existing code; each command returned exit status zero. This does not verify the unimplemented image cleanup.
- Docker verification: pending.

## Notes

The prescribed UI setup completed successfully with actual exit status zero. The runner lifecycle ordering conflicts with the current teardown-only edit restriction. No executable changes or implementation tests have been made. Shared indexes and changelog are unchanged.

The existing run-scope tests reported 7 passed and 0 failed. The Rust workspace test command reported 854 passed, 0 failed, and 6 ignored in its result summaries. UI tests reported 84 passed across 16 files. Formatting, Clippy, UI typecheck, and UI lint all passed. No new failing-first test was created because the lifecycle scope constraint prevents the proposed implementation. Acceptance remains pending.
