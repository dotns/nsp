# Unique test database paths

Status: done

## Investigation

The dns-driver test pool and two nsp server tests use a process ID plus nanosecond timestamp. A concurrent dns-driver run failed while opening SQLite with `database is locked`. The database crate's test helper already names directories with a process ID and a version 7 UUID.

## Proposal

Use a process-wide atomic counter in dns-driver, which has no direct UUID dependency, and a fresh version 7 UUID for each nsp path. Assert the name format in the relevant tests, then run focused and required checks. The change is limited to test modules.

## Acceptance

The dns-driver regression test failed before the fix with `sequence prefix` and passed after it. The focused dns-driver and nsp server tests passed. The source scan found no nanosecond timestamp path names in the affected files. The workspace format check, Clippy with warnings denied, all-feature Rust tests, UI type check, UI lint, and UI tests passed.
