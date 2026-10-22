# 20261022-0427-config-listen-ports Take listen ports from the node configuration

- **status**: implementing
- **createdAt**: 2026-10-22 04:27
- **approvedAt**: 2026-10-22 04:27 (the owner replied "proceed")
- **relatedTask**: 20261022-0427-config-listen-ports

## Context

`hydrate_config_from_settings` (`crates/nsp/src/main.rs`) overlays the settings row onto the loaded configuration at startup. The row is created by the initial migration with `ss_listen_port = 4433` and `wg_listen_port = 51820`; first boot copies `wg_subnet` and `domain` from the configuration into the row but not the ports, and every boot then replaces the configured ports with the row's. `NSP_WG_PORT`, `NSP_SS_PORT` and the TOML ports therefore never take effect: a node configured for WireGuard on 19740 listens on 51820, and its service descriptor (`descriptor.rs`) reports the row's ports to nsp-center. The admin API lets an operator change `ss_listen_port` at runtime (also in managed mode) and refuses a `wg_listen_port` change until restart. Plan 20260928-1331-managed-node-mode decided (O10) that listen ports are node configuration reported in the service descriptor.

## Proposal

- Startup writes the configured SS and WireGuard listen ports into the settings row (as host seed, outside business history) and no longer reads ports back from the row. The row records the ports in use, so the service descriptor and `GET /api/settings` report them.
- `PATCH /api/settings` rejects a `ss_listen_port` or `wg_listen_port` that differs from the current value with 400 (`listen ports come from the node configuration`); an unchanged value is accepted as before.
- The nsp UI settings page shows both ports read-only.
- Tests: startup with a fresh database and configured ports listens on and records those ports; the API rejects port changes in standalone and managed mode; the end-to-end settings phase asserts the rejection instead of a listener swap.

## Risks

- Behaviour change: an operator who changed the SS default port through the API or UI must now set it in the node configuration; a node whose row holds an API-set port starts with the configured port after upgrade.
- If the configured SS port collides with a per-user override, startup fails with the existing in-use error instead of silently keeping another port.

## Scope

`crates/nsp/src/main.rs`, `crates/api/src/settings.rs`, `crates/api/tests/managed_api_write_matrix.rs`, `ui/src/features/settings/settings-page.tsx` and its strings, `tests/e2e/src/02-settings.test.ts`, and the docs that describe changing ports through the API.

## Alternatives

- Keep the row authoritative and have deployment set ports through the API and restart: two-step deploys, ports not declarative, contrary to O10.

## Open Questions

(none)

## Annotations

(empty)
