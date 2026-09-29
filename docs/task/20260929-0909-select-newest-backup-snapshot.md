# Select newest backup snapshot

- **status**: in_progress
- **priority**: P1
- **owner**: backup suite
- **createdAt**: 2026-09-29 09:09

## Description

Ensure the backup end-to-end test follows the newest hourly snapshot through its restore round-trip.

## Investigation

The test selects the first filename matching the hourly snapshot pattern. When the run crosses a UTC hour boundary, the previous hour's file remains in the directory but is no longer rewritten. The rewrite wait therefore times out despite a fresh snapshot existing for the current hour. The retention test creates a synthetic snapshot dated 1999, which must stay older than real snapshots.

## Proposal

Select the lexically greatest matching filename at each selection point. Compare that file's mtime against both the creation timestamp and the baseline, then restore the selected file. Add focused tests for the listing and a new-hour snapshot that satisfies the rewrite wait. Keep production backup behavior unchanged.

## Acceptance

- The focused selection and new-hour rewrite tests pass without Docker.
- The repository self-check is running.
- The Docker end-to-end suite will be checked separately using its fixed-name environment.

## Notes

The task index and changelog are maintained when this change is integrated.
