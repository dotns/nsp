# 20260929-0509-e2e-offline-tools Stop the end-to-end suite installing tools from the network at test time

- **status**: completed
- **priority**: P1
- **owner**: coordinator-6qew
- **createdAt**: 2026-09-29 05:09

## Description

Two helpers of the docker end-to-end suite install packages from the Alpine mirror each time they run: `sqliteAgainstNspDb` in `tests/e2e/src/lib/docker.ts` (`apk add sqlite`, used by phases 16 and 18) and the `tls-init` service of `docker-compose.tls-static.yml` (`apk add openssl`). A mirror hiccup fails a whole full check. The tester image already installs `sqlite` and `openssl` at build time, where the layer is cached. Acceptance: neither helper installs anything at test time; they run the tester image instead; the phases that use them pass.

## ActiveForm

Running end-to-end helpers from the tester image.

## Dependencies

- **blocked by**: (none)
- **blocks**: 20260928-1331-managed-node-mode

## Notes

- Observed 2026-09-29: one `E2E_MODE=control-prune` run failed in phase 16 with `sqlite (no such package)` and passed on rerun; three probes of `docker run alpine:3.20 apk add sqlite` on this host failed once.
- The owner approved the fix on 2026-09-29 ("proceed").
- Implementation: `sqliteAgainstNspDb` runs `sqlite3` from the tester image (`--entrypoint sqlite3`, the SQL passed as one argument, so the `sh -c` quoting helper is gone). The `tls-init` service of `docker-compose.tls-static.yml` uses the tester image, with the tester's build definition so a run of that mode alone builds it instead of pulling it, and no longer installs openssl.
- Verification (2026-09-29, main at b4796ac1 plus this change): `bun run typecheck` in `tests/e2e` clean. `E2E_MODE=control-prune` 129 pass / 0 fail, phases 16 and 18 included; `E2E_MODE=tls-static` 5 pass / 0 fail with `tls-init` built from the tester definition. Package installs now happen only in image builds, whose layers are cached.

- complete: Helpers run from the tester image; control-prune and tls-static pass.
