# 20261025-1700-split-cn-set-cache Start the split driver from a cached CN set

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 17:00

## Description

The split driver downloads the APNIC delegated file synchronously at start and
exits when the download fails; it keeps no copy of the last good CN set. From
Huawei Guangzhou the file downloads at about 40 KB/s against a 60 s request
timeout, so the 2026-10-25 15:53 UTC redeploy of 124.71.35.6 restarted in a
loop for about 9.5 minutes (tk #685). Separately, a file source holding the
real delegated file is not recognised as APNIC because detection looks only at
the first data line, which is the version line (tk #686).

Acceptance:

- After one successful fetch, a restart applies the cached CN set at once and
  refreshes in the background; a failed background fetch keeps the applied set
  and retries.
- With no cache, start behaves as today (fetch, fail on error).
- A file source holding the raw delegated-apnic-latest file parses as APNIC.

## ActiveForm

Caching the split CN set

## Dependencies

- **blocked by**: (none)
- **blocks**: further OL node migrations

## Notes

Follow-up from the outline pilot; tk #685, #686.

Plan: [docs/plan/20261025-1700-split-cn-set-cache.md](../plan/20261025-1700-split-cn-set-cache.md).

- complete: Implemented in 0db4dd16 (BKD et2iis2q): source fetch over a marked socket (hyper http1 + tokio-rustls, reqwest dropped from split-driver), CN set cached at <work_dir>/split/cn-ipv4.cidr with cache-first start and 5-min degraded retry, APNIC detection skips version/summary lines. Preflight: cache written on success, no-cache start fails, cached start succeeds with the fetch SYN leaving via btun0.
