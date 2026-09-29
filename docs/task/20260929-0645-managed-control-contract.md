# Managed control contract

- **status**: completed
- **priority**: P1
- **owner**: protocol specification
- **createdAt**: 2026-09-29 06:45

## Description

Replace the managed node wire contract in `docs/control-center.md` and add independent golden vector validation.

## ActiveForm

Defining the managed control messages and verifying their examples.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Investigation

The existing document specifies static node credentials, additive ownership, a small user payload, and host listen ports in managed settings. The approved managed node plan requires per-node registration, a complete user grant unit, node-local listener configuration, and content hashes over plaintext semantic values. Existing production structures remain unchanged until their own implementation work.

## Proposal

Write a closed `/api/v1` schema with field tables and exhaustive examples. Add standalone integration tests that read the specification and fixtures, validate the closed shapes and route classification, and recompute deterministic SHA-256 vectors without calling production code. Keep test dependencies within existing workspace crates.

## Risks

A documentary contract can precede implementation. Validation must reject old fields so later implementations cannot accidentally accept them.

## Scope

The protocol document, golden fixtures, independent validator, and this record.

## Alternatives

Adapting the current production parser would make the vectors depend on behavior slated for replacement.

## Notes

The first focused test failed with `golden fixture directory must exist`; `failing-first.log` preserves that result. A scalar firewall entry then reproduced a validation gap: `invalid-scalar-firewall.json: Ok(())` in `failing-first-t2.log`. The validator now rejects scalar entries in object arrays, including firewall hash vectors. Fixture text retains embedded delimiters and Latin non-ASCII characters in English words; updated hash vectors and config request hashes agree. The focused test, formatting, workspace lint and tests, and UI typecheck, lint and tests pass. The protocol document defines the closed message shapes, canonical hashes, service inventory, registration, event stream, and local route classes.
