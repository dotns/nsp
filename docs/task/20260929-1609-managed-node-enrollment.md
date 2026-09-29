# Managed node enrollment

- **status**: in_progress
- **priority**: P1
- **owner**: managed-node-enrollment
- **createdAt**: 2026-09-29 16:09

## Description

Enroll empty nodes with a single-use bootstrap token, seal the durable identity, and enforce managed ownership across restarts.

## ActiveForm

Implementing and verifying enrollment, transport, and managed end-to-end behavior.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Investigation found a static control credential client, a durable ownership record, and an exclusive enrollment guard shared with local business writes. The proposal is recorded in the matching plan file.

The first transport test failed with `plain HTTP must require explicit opt-in` and then passed after adding the explicit option and disabling redirects. The full enrollment and descriptor work is pending because the allowed context omits the node-generated WireGuard and Shadowsocks identity APIs and the business table schemas needed for the emptiness check. The task remains in progress until that context is supplied.
