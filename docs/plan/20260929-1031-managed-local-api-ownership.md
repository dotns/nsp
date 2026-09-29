# Managed local API ownership

- **status**: completed
- **createdAt**: 2026-09-29 10:31
- **approvedAt**: 2026-09-29 10:31
- **relatedTask**: 20260929-1031-managed-local-api-ownership

## Context

Protected local routes share authentication middleware. Enrollment is not stored yet, and the local API currently accepts business writes independently of center ownership.

## Proposal

Store one enrollment row with constrained states and credentials. Load its state when constructing the production API state. After authentication, classify mutations by the local API contract and hold a shared lock through the response. Enrollment holds the exclusive lock while checking emptiness and changing state. Password-only settings changes remain local authentication maintenance.

## Risks

Incorrect route classification could leave a write available or block a local maintenance operation. Contract-driven request tests cover each classified route and the settings split.

## Scope

Database migration and repository, API state and middleware, status response, contract tests, and API documentation.

## Alternatives

Per-handler locks would duplicate policy across many paths and make future omissions more likely.

## Verification

The managed business route matrix, enrollment serialization tests, API status test, API, database, and binary package suites, scoped format and Clippy checks, and UI typecheck, lint, and tests passed. The workspace-wide suite is reserved for integration review.

The route matrix now inventories mounted methods and paths from the router construction source, independently of the classification table. A focused omission test first showed that removing a route from both the table and a copied route list escaped detection; it now passes with the source-derived inventory. The complete matrix passes. An isolated concurrency profile is available for integration verification.

The settings ownership middleware uses the login endpoint's shared 64 KiB JSON body limit. Oversized settings requests receive `413 payload_too_large` before classification or effects. Listener port fields remain host configuration, while domain and WG subnet fields retain business ownership. Boundary, oversized, host-only, password-only, and mixed-body cases pass in the API matrix. Focused tests first showed an oversized password body changing settings and a host-only listener update returning an ownership conflict.
