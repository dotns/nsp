# Managed control processing

- **status**: completed
- **createdAt**: 2026-09-30 09:43
- **approvedAt**: 2026-09-30 09:43

## Context

The current control client accepts snapshots without the contract discriminator, mutates users and settings directly, and drops failed reports. Managed runtime projectors and durable work storage already exist.

## Design

Store the strict envelope before applying any item. Separate envelope identity validation from rich user and policy validation so one rejected user does not prevent processing other users. Capture full-snapshot removals in the durable payload. Use only managed runtime projectors for application. Queue safe outcomes before acknowledging item progress and advance the byte-exact processed cursor only after all items have outcomes. Resume incomplete work before the first pull and retry outstanding policy convergence. Drain the leased outbox independently of status and config polling. Refresh the effective descriptor on every status update.

## Scope

Control client, startup control construction, descriptor refresh, mock center, managed processing and traffic scenarios, control documentation, and isolated acceptance records.

## Risks

Crashes between projection and durable progress may repeat an unacknowledged idempotent application. Completed items must never replay. Outbox delivery may repeat after transport ambiguity, with stable cursor and identity correlation. Runtime diagnostics never supply wire codes.

## Verification

Establish a failing legacy-response rejection test before implementation. Exercise the production construction seam with actual managed user and policy projectors, durable replay and scripted transport failures. Run all Rust and UI checks with durable exit results. Managed traffic must fail on missing prerequisites and use userspace WireGuard.

## Results

Durable control processing and production projector integration are implemented. The strict-response regression failed before implementation and passes afterward. The focused control tests, complete Rust and UI checks, mock-center unit tests and scoped-resource tests passed. The managed traffic scenarios are written with explicit prerequisites and no skip branches. Their managed fixture now includes the existing QUIC gateway and companion overlay alongside userspace WireGuard. The managed tester target retains the companion ABI and supplies the existing traffic tools. Compose configuration validation passed without starting containers, and the original QUIC configuration and build instructions remain equivalent. Docker builds and packet execution remain pending as separate acceptance.

## Processing regressions

Docker execution exposed a descriptor refresh that reused startup hydration, report rejection that could target an unrelated outstanding cursor, broad recovery SQL that reopened completed work, and policy retry that blocked unconditional pulls after reset. Preserve the packet, correlated report and completed-work assertions. Refresh only committed policy over the live startup configuration, target transport rejection by cursor, stage a separate incomplete receipt, and defer cursor-correlated policy retries while an unconditional pull is required. Establish focused failing tests before these changes and repeat the complete Rust and UI checks. Docker traffic acceptance remains pending.

The new status and reset regressions failed before repair. The report selector and recovery SQL regressions also failed against their previous behavior. Focused control acceptance now reports 13 passed, and mock-center, recovery and scoped-resource tests report 11 passed. Status refresh reads committed policy without applying startup hydration. Missing processed cursors defer policy retries so reset can make its unconditional pull. Report rejection selects the requested cursor and records HTTP delivery status. Recovery stages a separate sealed receipt, preserves every original completed receipt and item outcome, and requires a fresh post-restart pull before checking completion.

The disabled split-tunnel transaction still reads both named routing tables through a shell manager that rejects nonzero exits. The repeated first-table reads in Docker output suggest a cold routing-table failure, but the original command stderr was not captured. This remains an unverified runtime concern outside the control-client changes; packet acceptance must expose any remaining settings failure.

The repaired source was committed before focused acceptance and the complete Rust and UI self-check. Both commands exited zero against a clean tree. The focused suite reported 13 passed and the isolated fixture suite reported 11 passed. Final documentation records these results while leaving actual managed and standalone Docker acceptance pending.
