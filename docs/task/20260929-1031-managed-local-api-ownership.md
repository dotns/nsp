# Managed local API ownership

- **status**: completed
- **priority**: P1
- **owner**: local API implementation
- **createdAt**: 2026-09-29 10:31

## Description

Persist enrollment ownership and reject local business mutations during pending and enrolled states while preserving local authentication maintenance and existing API lockdown behavior.

## ActiveForm

Completed durable enrollment and local API ownership checks.

## Dependencies

- **blocked by**: (none)
- **blocks**: enrollment flow

## Notes

Investigation: protected routes share authentication middleware; settings PATCH combines business fields and admin password maintenance. The ownership check must span handler runtime effects and serialize against enrollment.

The focused test first failed because the durable enrollment repository and API state loader did not exist; its output is retained in the external failing-first log. The managed route matrix now checks every documented business mutation in pending and enrolled states, unchanged database and status snapshots, local password maintenance, login, reads, lockdown precedence, standalone behavior, and serialization of local writes with enrollment. The API status test checks both deployment modes from persisted state. Scoped format, Clippy, API, database, and binary tests, and UI checks passed. Workspace-wide verification remains for integration review.

The route inventory now comes from mounted router builders rather than a copied route list. A focused omission test failed under the copied-list implementation and passes after the correction. The full matrix and scoped format and Clippy checks pass. The isolated concurrency profile remains unexecuted for integration verification:

```bash
PATH="$HOME/.cargo/bin:$PATH" cargo test -p nsp-api --test managed_api_write_matrix --locked ownership_lock_concurrency_profile -- --ignored --exact --nocapture
```

Its control runs 64 standalone writes and expects 64 completions. The ownership transition then waits for an in-flight write, holds the exclusive lock while 64 more writers start, and expects no completion before release, followed by 64 `managed_by_center` rejections and zero accepted writes. Counts are read twice after tasks settle.

The login endpoint retains a separate 64 KiB limit. A 65,537-byte standalone host settings update initially returned `413` in the ownership middleware; its failing output is retained externally. Standalone settings requests now reach the handler without a body pre-read and keep the default 2 MiB JSON limit. Managed settings requests use a 2 MiB classification limit and return `413 payload_too_large` above it with unchanged settings and status snapshots. In-limit JSON reaches the handler unchanged; standalone business settings, managed listener settings, and managed password maintenance succeed. Mixed business, host and password fields remain atomically rejected on managed nodes. The source-derived route classification matrix remains complete.

Oversized managed mixed business and password bodies return `413` before ownership classification. The moved standalone regression test, scoped API format check, strict Clippy check, full API package test suite and route matrix pass; the isolated concurrency profile remains available for integration verification.
