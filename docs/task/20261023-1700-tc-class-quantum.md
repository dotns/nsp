# 20261023-1700-tc-class-quantum Set an explicit quantum on rate-limit classes

- **status**: completed
- **priority**: P3
- **owner**: main/2026-10-23-lazy
- **createdAt**: 2026-10-23 17:00

## Description

HTB derives a class quantum from rate / r2q (r2q 10). At the 30 Mbit newv
rate that is 375000 bytes, above the kernel's 200000 limit, so every class
creation logs "HTB: quantum of class ... is big. Consider r2q change." On
156.146.56.201 that was about 230 kernel log lines an hour, as active-only
shaping creates and deletes classes. The classes hang off the root with
rate equal to ceil and never borrow, so the quantum has no effect on
shaping.

Acceptance:

- Every rate-limit class is created with an explicit quantum.
- No "quantum ... is big" lines from nsp classes.

Trivial fast path: one command argument plus tests.

## ActiveForm

Setting an explicit quantum on rate-limit classes

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: `TC_CLASS_QUANTUM` ("1514") in `ensure_command_plan`, crates/netctl/src/tc.rs. Unit test `classes_carry_an_explicit_quantum` failed before and passes; netns `rate_caps_on_tun` checks `quantum 1514` on a real class. netctl and netns suites and workspace clippy pass.
