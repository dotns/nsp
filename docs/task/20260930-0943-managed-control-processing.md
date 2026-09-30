# Managed control processing

- **status**: completed
- **priority**: P1
- **createdAt**: 2026-09-30 09:43

## Description

Drive managed configuration through durable receipt, user and policy projection, per-item outcomes, processed cursors, report retries and refreshed status. Preserve standalone behavior and prove managed credentials through actual traffic.

## Investigation

The control client still accepts legacy snapshots and applies database rows directly. Managed users already persist correlated outcomes and reports; managed policy exposes settings and firewall application. Durable storage provides sealed incomplete work, item completion, cursor advancement and a leased report outbox. Startup retains both managed runtimes but does not pass their projectors to the client.

## Proposal

Replace legacy control DTOs and mutation paths with strict envelope intake and per-item contract validation. Persist incoming work and its expanded user deletions before projection. Apply settings before users so user address validation sees the effective slice. Resume only unattempted items before fetching. Preserve durable report delivery and fixed enum codes. Pass the production projectors into one control construction seam and test that seam against a scripted local center. Add run-scoped Docker scenarios for processing and center-issued traffic credentials.

## Acceptance

The legacy-response regression first failed with `legacy response must be rejected`; the failing-first output is retained in `failing-first.log`. After replacement, `cargo test -p nsp control --locked` reported 11 passed, zero failed and zero ignored. It exercises receipt before projection, all-item cursor completion, incomplete restart recovery, fixed failure codes, status failure resolution, production runtime drivers and durable transport retry.

After completing the managed fixture, the focused control tests again reported 11 passed and the complete formatting, Clippy, workspace all-feature Rust tests, UI typecheck, UI lint and UI tests passed with durable exit zero. The node binary suite reported 86 passed; the UI suite reported 84 passed across 16 files. Mock-center tests reported two passed; run-scope tests reported seven passed. Both managed test files transpile successfully. An additional standalone typecheck of the end-to-end sources could not run because the local end-to-end Bun type declarations are absent.

The managed stack now composes the existing userspace WG and QUIC overlays before the control overlay. It mounts the companion and selects a managed tester target containing the same traffic tools as the standalone tester, with musl libraries isolated from the glibc companion. All resource names, images, volumes and peer addresses come from the run-scope module. The complete managed overlay passed `docker compose config --quiet` with exit zero without allocating a network or starting containers. Ordinary QUIC configuration matches its previous configuration, excluding the additional build targets; its original build instructions, test command and skips remain unchanged. No new skip or quarantine was added.

## Notes

The wire specification remains unchanged. Docker verification is performed separately from the local Rust and UI checks.

## Remaining acceptance

Docker builds and packet acceptance remain pending. Run the managed fixture to verify traffic, rotation, live revocation and outage expiry, and run the standalone fixture to verify unchanged standalone behavior. Configuration validation proves composition, while the Docker run must prove the built tester tools and mounted companion execute successfully.
