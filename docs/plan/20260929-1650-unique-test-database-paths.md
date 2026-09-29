# Unique test database paths

Status: done

## Context

Three test database paths use a process ID and a nanosecond timestamp. Concurrent calls can reuse a path and contend for one SQLite database. The database crate already uses a process ID and a version 7 UUID for its test directories.

## Proposal

Use a process-wide atomic counter for dns-driver, which has no direct UUID dependency, and a fresh version 7 UUID in each nsp path expression. Add assertions for the selected identifiers. Keep production code and dependencies unchanged.

## Verification

The focused package tests passed. The affected source has no nanosecond timestamp path names. The workspace format check, Clippy with warnings denied, all-feature Rust tests, UI type check, UI lint, and UI tests passed.
