# 20261022-0427-config-listen-ports Take listen ports from the node configuration

- **status**: completed
- **priority**: P0
- **owner**: coordinator-6qew
- **createdAt**: 2026-10-22 04:27

## Description

Configured SS and WireGuard listen ports never take effect: startup replaces them with the ports stored in the settings row, which the initial migration seeds with 4433 and 51820. Implement plan [20261022-0427-config-listen-ports](../plan/20261022-0427-config-listen-ports.md): the configuration is authoritative, the row mirrors it, the admin API and UI no longer change ports.

Acceptance: a node configured for WireGuard on a non-default port listens on it, reports it in `GET /api/settings` and its service descriptor; `PATCH /api/settings` rejects port changes; workspace checks and the UI checks pass; a real client completes a handshake against such a node.

## ActiveForm

Taking listen ports from the node configuration.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- Found 2026-10-22 on the test node at 156.146.56.201: `NSP_WG_PORT=19740` was set, the container's WireGuard socket listened on 51820, and client handshakes went unanswered.
- Implementation: `hydrate_config_from_settings` seeds the configured SS and WireGuard ports into the settings row on every boot (host seed, outside business history) and no longer overlays ports from the row. `PATCH /api/settings` accepts the current port values and rejects any other with 400 `listen ports come from the node configuration`. The UI settings page shows both ports read-only. The end-to-end settings phase asserts the rejection; `docs/api.md` documents it.
- Tests: `settings_hydrate_keeps_configured_listen_ports_and_records_them` failed before the change (WireGuard port 51820 instead of 19740) and passes after it; `settings_hydrate_replaces_a_stored_port_with_the_configured_one` replaces the test of the removed row-overlay rule; `patch_settings_rejects_listen_port_changes` failed before the change and passes; the managed write matrix now expects 400 for a changed port and uses `domain` for its body-size case; the UI test for read-only ports failed before the change and passes.
- Verification (2026-10-22): `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` clean; `cargo test --workspace --all-features --locked` 865 passed, 0 failed, 6 ignored; UI typecheck, lint, 86 tests in 16 files and build pass. `bun run typecheck` in `tests/e2e` reports the same 168 existing errors before and after the change (tracked separately).
- Live check (2026-10-22): image 85692dca75a4 deployed by the deploy playbook to a Debian 12 host with the bonding module loaded (WireGuard on 19740, kernel backend). Logs carry no WARN or ERROR; a real client enabled through `POST /api/users/:id/wg` with its own public key completed a handshake, pinged the gateway with 0% loss and left through the tunnel with the host's public address. The test user was removed afterwards.

- complete: Fixed in 85692dca; verified on the test node.
