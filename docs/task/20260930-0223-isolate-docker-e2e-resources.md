# Isolate Docker end-to-end resources

- **status**: completed
- **priority**: P1
- **createdAt**: 2026-09-30 02:23

## Description

Give each invocation an explicit validated run id or a stable repository-root hash. Scope Docker projects, containers, images, volumes, networks and cleanup labels to that id. Allocate non-overlapping bridge subnets through Docker and preserve static host offsets.

## Investigation

The wrapper and compose overlays use global names and a global cleanup label. Restart helpers recreate containers using those same names. The split-tunnel harness also has fixed bridge addresses. Shared BuildKit caches already use locked sharing and need no change.

## Proposal

Use a single dependency-free run-scope module for deterministic names and ordered subnet allocation. Pass its environment into compose and the tester. Create external networks before startup and remove only resources matching the run label. Keep existing test assertions, modes and skip conditions unchanged. Keep the standalone split-tunnel assertions intact and supply its resources through the wrapper.

## Acceptance

Unit tests cover deterministic and overridden ids, the full resource inventory, subnet retry and exhaustion, non-overlap failures, and static address offsets. Static scans check that callers consume scoped values. Docker execution and concurrent runs require separate integration verification.

## Notes

Resource isolation is implemented. Locally built image tags use a fixed leading tag prefix so even ids beginning with a hyphen remain valid. One-shot database and rate-test helpers also receive scoped names and labels. The split-tunnel wrapper owns both external bridges, including cleanup after the harness exits.

The initial unit run failed before implementation because the run-scope module did not exist. The helper-name regression also failed before its implementation. The final focused unit run passed all seven tests with 88 assertions. The suite project typecheck passed. Read-only compose validation passed for twelve configurations under each of two ids, including an id beginning with a hyphen. Existing assertion, declaration and skip lines are unchanged; the tester's existing file glob excludes library unit tests.

A supplemental typecheck of the root-level split-tunnel file reports the existing single-argument `it.todo` declaration as a type error. The unchanged source reproduces that error; its declaration remains untouched. Workspace checks and Docker execution, including simultaneous runs from different checkouts, remain pending.
