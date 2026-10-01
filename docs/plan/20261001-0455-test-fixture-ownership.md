# Test fixture ownership

- **status**: completed
- **createdAt**: 2026-10-01 04:55
- **approvedAt**: 2026-10-01 04:55
- **relatedTask**: [Test fixture ownership](../task/20261001-0455-test-fixture-ownership.md)

## Context

The UDP address helpers close their sockets before the listener binds. An intervening allocation can occupy the released address. Script-writing descriptors can also survive in a concurrent fork until its exec, causing Linux to reject another exec with ETXTBSY after the original writer closes.

## Proposal

Let test listeners bind loopback port zero and publish the active endpoint address after readiness and acknowledged policy changes. Publish the client-local UDP address through an optional readiness sender in a new adjacent `run_with_ready` entry point. Keep `ClientArgs` and the existing `run` entry point unchanged. The existing client socket is bound once outside the reconnect loop, so its published address remains stable through reconnects. Convert every reservation-helper caller and remove both helpers. Preserve occupied fixed-port startup errors. Move the existing ownership witness into the policy suite and run it before changing the fixture.

Use one shared helper to retry only process spawn failures with ETXTBSY in the policy output, ipset output, and ipset batch runners, with five retries separated by ten milliseconds. Never retry a started command or another error. A real concurrent fork retaining a script writer establishes the failure, then verifies recovery and exhausted retries.

## Risks

An ephemeral listener can receive a different address after re-enablement. Tests must refresh the published address. Spawn retries add a bounded delay only for ETXTBSY; they must not repeat a command that ran.

## Scope

QUIC listener and client address publication and test fixtures, split policy command spawning and regression tests, and these records. No unrelated cleanup.

## Alternatives

Serializing every fixture writer and every process spawn would require test-global synchronization spanning other command runners. Bounded spawn retries directly handle the transient kernel exclusion without changing successful command execution or serializing unrelated tests.

## Validation

Run both witnesses failing first, the fixed-port control, twenty consecutive package-test iterations, and the complete Rust and UI self-check. Keep complete command output and exit statuses outside the repository.

## Results

Listeners publish their bound addresses before startup readiness and before acknowledged policy changes. Disabled listeners publish no address. The ordinary disable/re-enable fixture never reclaims a released address and verifies only the newly published live listener through a real handshake. A separate witness owns the old address before startup and through the complete lifecycle, proving that re-enablement uses the configured ephemeral address while the old address remains unavailable. Address storage belongs to the private policy handle, preserving callers that destructure the public running-server fields.

The client readiness sender publishes its actual address immediately after the existing single local bind. Existing secure and insecure entry points keep their signatures and use the same connection loop. Client fixtures bind port zero, use the published address for real datagram and stream traffic, and verify ownership before, during, and after reconnect. Both released-address helpers and all their callers are removed. Occupied fixed listener and client addresses retain their original startup errors.

The listener ownership witness failed with AddrInUse before its correction. The concurrent fork witness independently proved that an inherited writer excluded exec, then failed with ETXTBSY before spawn retries were added. An additional client witness failed with AddrInUse before its fixture conversion. All corrected witnesses and both occupied-address controls passed.

On the final source, twenty consecutive package iterations passed with exit zero. Each iteration passed 34 QUIC tests and 120 split-driver tests, with one existing split-driver test ignored. Totals were 680 and 2400 passed respectively. All forty per-package exit statuses were zero. The complete self-check passed format, Clippy, 824 Rust tests, UI typecheck, lint, and 84 UI tests in 16 files, with six existing Rust tests ignored. Complete output, actual exit statuses, and hashes of the executed test binaries are retained outside the repository. The full integration check remains separate from these acceptance commands.

## Additional ownership corrections

The ipset output and batch runners also execute writable-script fixtures and need the same bounded spawn retry as policy commands. Extract one shared spawn helper in the policy module and use it at all three process launch sites. Keep the five-retry, ten-millisecond limit and return immediately once a child starts; input, output, and status handling stay in their existing callers. Preserve the supplied driver cleanup witness and all its controls inside the existing test module.

The listener lifecycle fixture must not reclaim a released address. Use only the live address published after acknowledged re-enablement. A separate witness keeps the original bound socket alive for the entire test, starts the listener from a clone, and verifies that re-enablement binds the configured ephemeral address and completes a real handshake. For server restart, retain one caller-owned UDP socket across both instances and supply a clone to each instance, preserving the reconnect address without a probe or rebind. Keep public argument and handle structures unchanged and preserve the configured-address startup path.

The supplied driver cleanup witness failed with ETXTBSY before the shared helper was introduced. The Rust allocator witness passed its artifact and retained-socket controls, then failed with AddrInUse at the fixture's second bind before that prerequisite was removed. Both corrected witnesses passed focused tests. Policy recovery and retry exhaustion, occupied fixed-port startup, real reconnect traffic, client-local ownership, and terminal authentication failure also passed. All three production process launch sites use the shared helper; other process launches are intentional kernel-exclusion controls. The only server-restart fixture now keeps its bound socket owned across both instances. Connection-only reconnect fixtures keep a live listener throughout. On the final source, all twenty package iterations and the complete self-check passed with actual exit zero. The allocator witness, supplied driver cleanup witness, original kernel and ownership witnesses, fixed-address error controls, and real reconnect traffic are included in those passing runs. No separate assertion source or shell allocator file remains. Test artifact hashes and checked source hashes are retained with complete logs and actual exit files.

The caller-supplied socket is an adjacent startup option; configured-address startup continues through the original bind path. Public argument and running-server fields remain unchanged. The reconnect fixture owns one original socket throughout its lifetime and passes a clone to each instance, proving the address remains occupied during downtime without probing, retrying, sleeping, or serializing. No additional affected process or tunnel lifecycle site was found outside the corrected files.

## Continuous listener ownership

The earlier allocator witness claimed an unowned address after disabling, allowing an external allocator to win before that claim. The corrected witness must own its old address before startup and throughout the complete lifecycle. Bind one original loopback port-zero socket, start the actual listener from a clone while keeping its configured listen address at port zero, and prove that the held address excludes another bind before disabling. Disable and re-enable through actual acknowledged policy changes. Re-enablement uses the configured address rather than the initial socket, publishes its fresh live address after acknowledgement, and completes a real handshake. The external allocation demonstrated against the earlier witness cannot occur because the original socket never releases the old address. Keep the artifact-selection control and all existing fixed-address, connection, reconnect and executable-writer controls.

Verify this contract failing first against the existing supplied-socket lifecycle, then make the socket option apply only to initial startup. Complete the same-class lifecycle audit, twenty package iterations and the complete self-check, retaining command output, actual exit statuses and committed artifact identities. The corrected held-address witness first failed because acknowledged re-enablement published the same old address. Both held-address exclusion controls and artifact selection completed before that assertion. The supplied socket is now dropped from startup state after the actual endpoint is created, and policy re-enablement always binds the configured address. Focused tests passed the eight policy tests, two client reconnect/authentication tests, the independent ipset cleanup writer test, and both policy writer recovery/exhaustion controls. On the corrected final source, all twenty package iterations passed with actual exit zero. Each QUIC command passed 34 tests, totaling 680 passed; each split-driver command passed 120 tests, totaling 2400 passed, with one existing split-driver test ignored per iteration. All forty per-package exit files contain zero. The complete self-check passed format, Clippy, 824 Rust tests with zero failed and six existing ignored, UI typecheck, lint, and 84 tests in 16 files, with actual exit zero. Complete streaming logs, exit files, binary hashes, and checked source hashes are retained separately from the unchanged original evidence. The same-class lifecycle audit found no additional affected requirement outside the corrected files. All executable retry and independent writer controls, fixed-port errors, reconnection traffic and ownership assertions passed again. No separate reproduction file was added. A fresh isolated full integration check is required after the executable changes.
