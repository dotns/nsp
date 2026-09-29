# Unique database directories for unit tests

Status: done

## Investigation

The database unit tests run concurrently in one process. The DNS and settings helpers use a process ID plus a nanosecond timestamp; the library helper uses only the process ID and removes that directory before recreating it. A collision lets tests share a SQLite file or delete another test's database directory. The existing repository, iptables, and traffic helpers use a process ID plus a version 7 UUID.

## Proposal

Use the existing version 7 UUID pattern in every database test helper. Remove the library helper's directory deletion. Add a concurrent regression test that checks distinct paths and migrated pools. Keep production code unchanged.

## Acceptance

The concurrent regression test failed before the fix when a directory creation
encountered an existing path. After the fix, all database package tests pass,
including the new test. The test opens 64 pools concurrently, checks that each
has migration records, and checks that all returned directories differ.

The workspace format check, Clippy with warnings denied, all-feature workspace
tests, UI type check, UI lint, and UI tests pass. A source scan found no
nanosecond timestamp directory names or test helper that names a directory from
the process ID alone.

The isolated end-to-end check encountered the known F2 signature,
`waitUntil timeout after 90000ms: snapshot rewritten after user create`, in
`logs/nsp/*-7c16353866b7-a1.log` (lines 4753-4765 and 5054-5061).
The backup restore test can keep inspecting the previous hour's snapshot after
the writer starts using the current hour's filename. Its repair is tracked
separately. The required workspace self-check passed again after the branch
sync.
