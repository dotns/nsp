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

The focused cleanup test passes after the change. The targeted five-package test command passes twice. In an isolated marker run, `find /tmp -maxdepth 1 -newer <marker>` recorded 0 new top-level entries before the run and 46 remaining afterward. None of those 46 match the prefixes of the helpers changed here; they come from test helpers in excluded files. The previous unowned-helper behavior was confirmed by the failing focused assertion. The repository-wide directory count cannot reach zero while the excluded helpers remain unchanged.

The full self-check passed: formatting, workspace Clippy with warnings denied, workspace tests with all features, UI typecheck, UI lint, and UI tests. Rust tests reported 738 passed and 6 ignored across the workspace; the UI tests reported 84 passed. The targeted package tests reported 348 passed and 1 ignored. The source scan found no remaining `temp_dir()` calls in the specified files. The remaining total `/tmp` entries are owned by excluded test helpers and are tracked separately.
