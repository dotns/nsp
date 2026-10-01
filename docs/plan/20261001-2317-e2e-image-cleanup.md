# Remove run-owned end-to-end image tags

- **status**: completed
- **createdAt**: 2026-10-01 23:17

## Context

The run scope defines four locally built image tags: node, tester, QUIC tester, and mock control. Existing cleanup leaves those tags behind. The node image is built before per-mode cleanup, so deleting images during every cleanup would remove the fresh node tag and prevent later modes from using it.

## Proposal

Expose the scope's four exact image tag names and test ownership against another scope. Sweep stale containers, volumes, networks, and tags before the node build. Keep intermediate mode cleanup limited to containers, volumes, and networks. Remove the exact tags after container cleanup when the invocation finishes, including exceptions, signals, and split-tunnel execution.

Image removal uses exact tag names and no force flag. Already absent tags are acceptable. Check for containers using each image and retain and report images still in use. Do not prune BuildKit caches or remove base images or another scope's tags.

With `NO_BUILD=1`, retain all image tags during both pre-run and final cleanup because the invocation reuses images it does not own. Resource cleanup is unchanged. Keep the image build function, execution modes, and their controls unchanged.

## Scope

The image list, its tests, the runner's teardown lifecycle, and one README sentence describing image cleanup and the reuse boundary. No unrelated cleanup or shared documentation changes.

## Validation

Establish a failing four-tag ownership test before implementing the list. Run focused run-scope acceptance and the complete Rust and UI self-check with recorded exit statuses. Container and image lifecycle verification uses the Docker suite separately.

## Results

The initial ownership regression failed because `runImageTags` was absent: `TypeError: runImageTags is not a function`. After implementation, the focused tests reported 8 passed and 0 failed, including exact ownership for two distinct scopes.

The runner now sweeps stale tags before building, retains images between modes, and requests image cleanup on normal completion, exceptions, and signals. Split-tunnel execution also reaches final cleanup. `NO_BUILD=1` disables image cleanup during both sweeps. Existing image names are matched against the four owned tags; containers using an image cause it to be retained and reported. Removal uses tag names without force and tolerates an already absent tag.

Formatting, Clippy, Rust tests, UI typecheck, UI lint, and UI tests completed with exit status zero. Rust test summaries reported 854 passed, 0 failed, and 6 existing ignored tests. UI tests reported 84 passed across 16 files. Runner bundling also passed. The image build function is unchanged.

Implementation completed at 2026-10-01 23:34 UTC. Docker lifecycle verification remains external to these unit and workspace checks.
