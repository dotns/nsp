# Test fixture ownership

- **status**: implementing
- **createdAt**: 2026-10-01 04:55
- **approvedAt**: 2026-10-01 04:55
- **relatedTask**: [Test fixture ownership](../task/20261001-0455-test-fixture-ownership.md)

## Context

The UDP address helpers close their sockets before the listener binds. An intervening allocation can occupy the released address. Script-writing descriptors can also survive in a concurrent fork until its exec, causing Linux to reject another exec with ETXTBSY after the original writer closes.

## Proposal

Let test listeners bind loopback port zero and publish the active endpoint address after readiness and acknowledged policy changes. Convert every reservation-helper caller and remove both helpers. Preserve occupied fixed-port startup errors. Move the existing ownership witness into the policy suite and run it before changing the fixture.

Retry only process spawn failures with ETXTBSY in the policy command runner, with five retries separated by ten milliseconds. Never retry a started command or another error. A real concurrent fork retaining a script writer establishes the failure, then verifies recovery and exhausted retries.

## Risks

An ephemeral listener can receive a different address after re-enablement. Tests must refresh the published address. Spawn retries add a bounded delay only for ETXTBSY; they must not repeat a command that ran.

## Scope

QUIC listener address publication and test fixtures, split policy command spawning and regression tests, and these records. No unrelated cleanup.

## Alternatives

Serializing every fixture writer and every process spawn would require test-global synchronization spanning other command runners. Bounded spawn retries directly handle the transient kernel exclusion without changing successful command execution or serializing unrelated tests.

## Validation

Run both witnesses failing first, the fixed-port control, twenty consecutive package-test iterations, and the complete Rust and UI self-check. Keep complete command output and exit statuses outside the repository.

## Progress

Listener address publication, the single-address helper conversions, the occupied-port control, and bounded executable spawn retries are implemented and pass focused regressions. The paired-address client fixtures remain pending a supported client-local address contract; preserve their loopback and reconnect assertions rather than replacing their ownership test with a weaker check.

The live-address storage belongs to the existing policy handle rather than a new field in the public running-server structure. This preserves callers that destructure the complete public field set.

The corrected structure passed twenty package-test iterations and the complete self-check. Rust tests reported 820 passed with 6 existing ignored tests; all 84 UI tests passed. Completion still depends on removing the paired client reservation helper without weakening its socket-ownership assertions.
