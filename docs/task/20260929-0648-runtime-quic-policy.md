# Runtime QUIC gateway policy

- **status**: completed
- **priority**: P1
- **owner**: gateway runtime
- **createdAt**: 2026-09-29 06:48

## Description

Apply complete validated QUIC policy to an existing gateway, including listener disable and reenable, while keeping host addresses and TLS fixed. Serve status from the current policy.

## ActiveForm

Applying validated policy changes to the running QUIC gateway.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Investigation

The gateway currently binds once and stores connection, stream, idle, Hello, and mode settings in immutable server state. The HTTP status handler reads a startup copy. Gateway setup is conditional on initial enablement.

## Proposal

Add a command handle to the running QUIC server. Validate a complete policy before applying it; rebuild new-connection transport configuration and Hello accounting, close and release the endpoint when disabled, and bind it again when enabled. Keep active tunnels on limits-only updates. Share the current host policy between gateway construction and API status; publish it only after an update succeeds.

## Risks

Binding on reenable can fail if another process occupies the address. The previous policy must remain in effect on failure. Existing connections must survive limits-only updates.

## Notes

The first gateway test compilation failed because the runtime policy type and handle did not exist. The failure is recorded in `failing-first.log`.

The runtime gateway tests pass for connection and stream limits, idle timeout, Hello rate accounting, invalid policies, and listener disable and reenable. The node construction test confirms the running handle updates shared policy. The API status and tunnel provisioning paths read that shared policy. The focused gateway, node, and API tests pass. Formatting, Clippy, workspace tests, UI type checking, UI lint, and UI tests pass.
