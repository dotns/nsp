# Remove run-owned end-to-end image tags

- **status**: completed
- **priority**: P1
- **createdAt**: 2026-10-01 23:17

## Description

Remove the four image tags named by the current end-to-end run scope after its containers are gone. Already absent tags are acceptable; images still used by containers remain and are reported. Preserve other scopes, base images, and BuildKit caches. An invocation using `NO_BUILD=1` retains all image tags because it did not build them.

## Investigation

`createRunScope()` defines the four tags. The runner's pre-mode and post-mode teardown calls also run between modes, so image deletion must be separated from intermediate resource cleanup. Stale image cleanup belongs before the node build; final cleanup belongs on success, exceptions, signals, and the split-tunnel path.

## Proposal

See [the image cleanup plan](../plan/20261001-2317-e2e-image-cleanup.md). Add the exact image list, separate resource-only teardown from image cleanup, and preserve the reuse boundary without changing build behavior or execution modes.

## Acceptance

- Four-tag ownership regression: failed first with `TypeError: runImageTags is not a function`; the failing run reported 7 passed and 1 failed with exit status 1. The complete failure output is retained in `failing-first.log`.
- Exact non-forced image cleanup and lifecycle: implemented for pre-build and final cleanup, with resource-only cleanup between modes and complete image retention for `NO_BUILD=1`.
- Focused run-scope acceptance: 8 passed, 0 failed, 107 assertions; exit status 0.
- Rust and UI self-check on the implementation: all six commands returned exit status 0. Rust test summaries reported 854 passed, 0 failed, and 6 existing ignored tests; UI tests reported 84 passed across 16 files.
- Docker verification: not run with these checks; post-run image inventory verification remains outstanding.

## Notes

The prescribed UI setup previously completed successfully with exit status zero and was not repeated. Earlier passing checks establish the existing baseline only. Shared indexes and changelog remain unchanged.

Runner bundling and whitespace validation passed. Local code review found no remaining high-confidence defects in the changed code. The image build function, execution modes, and controls are unchanged. Images still referenced by containers are reported and retained; already absent tags are harmless. No cache pruning or image force removal was added.

Implementation completed at 2026-10-01 23:34 UTC.
