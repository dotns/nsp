# Clean test temporary directories

- **status**: in_progress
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

The focused `tests::open_creates_tables` check failed before the change with `database directory remains after the test owner drops`. The source scan finds no remaining `temp_dir()` calls in the specified test files, and formatting and diff whitespace checks pass. Compilation and the targeted test run are blocked because adding the development dependencies requires updating `Cargo.lock`, which is outside this task's edit scope. The lockfile and test suite must be checked after that scope is approved.
