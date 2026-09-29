# Clean test temporary directories

- **status**: completed
- **priority**: P1
- **owner**: assigned
- **createdAt**: 2026-09-29 20:00

## Description

Ensure test-created directories in the specified API, database, network control, proxy driver, and Shadowsocks driver files are removed when each test ends, including on panic.

## ActiveForm

Replacing unowned test directories with scoped temporary directory owners.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

The plan records the investigation and approved implementation. A focused database test checks that dropping its directory owner removes the database path.

## Verification

The focused `tests::open_creates_tables` check failed before the change with `database directory remains after the test owner drops`. The source scan finds no remaining `temp_dir()` calls in the specified test files, and formatting and diff whitespace checks pass. The approved Cargo-generated lockfile update adds only the existing `tempfile` entry to the dependency arrays for `nsp-api`, `nsp-db`, and `nsp-netctl`. It adds or removes no package and changes no version. The focused test, targeted package tests, and full self-check pass.

The focused cleanup test passes after the change. The targeted five-package test command passes twice. In an earlier isolated marker run, before the managed control state integration tests entered scope, `find /tmp -maxdepth 1 -newer <marker>` recorded 0 new top-level entries before the run and 46 remaining afterward. None matched the prefixes converted at that point; excluded helpers produced the remaining entries. The previous unowned-helper behavior was confirmed by the failing focused assertion. The repository-wide directory count cannot reach zero while the excluded helpers remain unchanged.

The full self-check passed: formatting, workspace Clippy with warnings denied, workspace tests with all features, UI typecheck, UI lint, and UI tests. Rust tests reported 738 passed and 6 ignored across the workspace; the UI tests reported 84 passed. The targeted package tests reported 348 passed and 1 ignored. The source scan found no remaining `temp_dir()` calls in the specified files. The remaining total `/tmp` entries are owned by excluded test helpers and are tracked separately.

## Expanded integration test coverage

The managed control state integration tests also created unowned directories. Their `managed-control-`, `managed-order-`, `managed-outbox-`, `managed-code-`, and `managed-reset-order-` directories now have scoped `TempDir` owners that remain alive through database use. All seven tests in that file pass with their seal, cursor, outcome, and outbox assertions intact. The existing focused cleanup test supplies the pre-change failure evidence.

The final isolated five-package run passed. `find /tmp -maxdepth 1 -newer <marker>` recorded 0 new top-level entries before the run and 41 remaining afterward; none of the 41 starts with any of the 24 prefixes owned by this cleanup. The remaining test directory prefixes are:

| Prefix | Owner | Pending task |
| --- | --- | --- |
| `nsp-db-repo-test-`, `nsp-db-repo-raw-test-` | `repo.rs` | T19 |
| `nsp-dns-test-`, `nsp-dns-raw-test-` | Database DNS and DNS driver tests | T20 |
| `nsp-db-iptables-` | Database iptables tests | T20 |
| `nsp-settings-test-` | Database settings tests | T20 |

Two other top-level entries appeared during the marker interval and do not match a test helper prefix. Other excluded helpers remain assigned as follows: `expiry.rs` and the WireGuard driver to T19; the split driver and `server.rs` to T20; `control.rs` to T21. They left no matching entry in this five-package run.

The final complete self-check passed: formatting, workspace Clippy with warnings denied, workspace tests with all features, UI typecheck, UI lint, and UI tests. Rust tests reported 738 passed and 6 ignored; UI tests reported 84 passed. The final five-package run reported 348 passed and 1 ignored. `cargo tree -e dev --locked` passed, and the lockfile still contains only the three permitted existing-dependency additions. The source scan found no remaining `temp_dir()` construction in the scoped files.
