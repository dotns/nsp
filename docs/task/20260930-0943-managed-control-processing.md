# Managed control processing

- **status**: in_progress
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

The complete formatting, Clippy, workspace all-feature Rust tests, UI typecheck, UI lint and UI tests passed. The node binary suite reported 86 passed; the UI suite reported 84 passed across 16 files. Mock-center tests reported two passed; run-scope tests reported seven passed. Both managed test files transpile successfully. An additional standalone typecheck of the end-to-end sources could not run because the local end-to-end Bun type declarations are absent.

Managed Docker acceptance remains pending. The managed stack selects the userspace WG backend, but its allowed configuration does not provide the QUIC overlay or companion mount required by the new packet scenario. The scenario explicitly fails without these prerequisites; no new skip or quarantine was added.

## Notes

The wire specification remains unchanged. Docker verification is performed separately from the local Rust and UI checks.

## Remaining implementation

Complete the managed QUIC fixture with the existing TLS/gateway configuration and companion binary mount, then verify managed packet traffic, rotation, live revocation and outage expiry through the Docker runner. The existing QUIC overlay and tester image definitions must be available to complete this configuration accurately.
