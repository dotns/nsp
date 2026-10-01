# Test fixture ownership

- **status**: completed
- **createdAt**: 2026-10-01 04:55
- **approvedAt**: 2026-10-01 04:55
- **relatedTask**: [Test fixture ownership](../task/20261001-0455-test-fixture-ownership.md)

## Context

The UDP address helpers close their sockets before the listener binds. An intervening allocation can occupy the released address. Script-writing descriptors can also survive in a concurrent fork until its exec, causing Linux to reject another exec with ETXTBSY after the original writer closes.

## Proposal

Let test listeners bind loopback port zero and publish the active endpoint address after readiness and acknowledged policy changes. Publish the client-local UDP address through an optional readiness sender in a new adjacent `run_with_ready` entry point. Keep `ClientArgs` and the existing `run` entry point unchanged. The existing client socket is bound once outside the reconnect loop, so its published address remains stable through reconnects. Convert every reservation-helper caller and remove both helpers. Preserve occupied fixed-port startup errors. Move the existing ownership witness into the policy suite and run it before changing the fixture.

Retry only process spawn failures with ETXTBSY in the policy command runner, with five retries separated by ten milliseconds. Never retry a started command or another error. A real concurrent fork retaining a script writer establishes the failure, then verifies recovery and exhausted retries.

## Risks

An ephemeral listener can receive a different address after re-enablement. Tests must refresh the published address. Spawn retries add a bounded delay only for ETXTBSY; they must not repeat a command that ran.

## Scope

QUIC listener and client address publication and test fixtures, split policy command spawning and regression tests, and these records. No unrelated cleanup.

## Alternatives

Serializing every fixture writer and every process spawn would require test-global synchronization spanning other command runners. Bounded spawn retries directly handle the transient kernel exclusion without changing successful command execution or serializing unrelated tests.

## Validation

Run both witnesses failing first, the fixed-port control, twenty consecutive package-test iterations, and the complete Rust and UI self-check. Keep complete command output and exit statuses outside the repository.

## Results

Listeners publish their bound addresses before startup readiness and before acknowledged policy changes. Disabled listeners publish no address. The disable/re-enable fixture retains the old address with another socket and verifies the newly published listener through a real handshake. Address storage belongs to the private policy handle, preserving callers that destructure the public running-server fields.

The client readiness sender publishes its actual address immediately after the existing single local bind. Existing secure and insecure entry points keep their signatures and use the same connection loop. Client fixtures bind port zero, use the published address for real datagram and stream traffic, and verify ownership before, during, and after reconnect. Both released-address helpers and all their callers are removed. Occupied fixed listener and client addresses retain their original startup errors.

The listener ownership witness failed with AddrInUse before its correction. The concurrent fork witness independently proved that an inherited writer excluded exec, then failed with ETXTBSY before spawn retries were added. An additional client witness failed with AddrInUse before its fixture conversion. All corrected witnesses and both occupied-address controls passed.

On the final source, twenty consecutive package iterations passed with exit zero. Each iteration passed 33 QUIC tests and 119 split-driver tests, with one existing split-driver test ignored. Totals were 660 and 2380 passed respectively. All forty per-package exit statuses were zero. The complete self-check passed format, Clippy, 822 Rust tests, UI typecheck, lint, and 84 UI tests in 16 files, with six existing Rust tests ignored. Complete output, actual exit statuses, and hashes of the executed test binaries are retained outside the repository. The full integration check remains separate from these acceptance commands.
