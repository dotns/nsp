# 20260610-0000-per-process-dev-jwt-key Replace dev hardcoded JWT key with per-process key + loopback bind guard

- **status**: completed
- **priority**: P1
- **owner**: ijs
- **createdAt**: 2026-06-10 00:00

## Description

Findings `xc-secrets-1` (High) and `xc-secrets-2` (Medium). When
`NSP_ALLOW_INSECURE_NO_MASTER_KEY=true` and no master key is set,
`MasterKey::jwt_key()` (`crates/core/src/crypto.rs`) returns a compiled-in
constant key, so anyone reaching the API can forge an admin JWT. The mode
is fail-closed by default (`crates/nsp/src/main.rs` hard-fails unless the
flag is set) but nothing constrains the bind to loopback in this mode.

Acceptance criteria:
- In no-master-key mode, the JWT signing key is a per-process random 32
  bytes generated at startup, not a constant. Forged tokens become
  impossible; restarts invalidate sessions (acceptable for the dev path).
- At-rest plaintext remains the only intended effect of the override.
- Startup refuses to bind a non-loopback admin listener when
  `encryption_enabled()` is false (the listener that actually binds).
- `cargo test -p nsp-core` passes; binary builds.

## ActiveForm

Removing the compiled-in dev JWT key and gating the insecure bind.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Linked report: `docs/code-review-2026-06-10.md` §2 (`xc-secrets-1`,
`xc-secrets-2`).
