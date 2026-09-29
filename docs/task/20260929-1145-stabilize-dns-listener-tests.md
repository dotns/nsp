# Stabilize DNS listener tests

- **status**: completed
- **priority**: P1
- **owner**: (assigned)
- **createdAt**: 2026-09-29 11:45

## Description

Prevent DNS API tests from racing over ports used by real UDP and TCP listeners. Accept when the focused DNS suite passes, a TCP-only occupied port is rejected by the chooser, and 50 repeated focused runs pass.

## ActiveForm

Stabilizing DNS listener tests.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Investigation and proposal

The existing helper binds UDP on an ephemeral loopback port and releases it without probing TCP. The DNS driver binds both protocols during listener creation. Serialize listener tests and check both protocols before returning a port. Retry only bind conflicts during successful listener creation, using a bounded number of attempts. Production DNS code stays unchanged.

## Notes

- Before the change, 50 runs of `cargo test -p nsp-api --lib dns::` passed 47 times and failed 3 times. A failing run reported `put_dns_success_marks_initialized` with HTTP 500 where 200 was expected.
- The new `pick_port_rejects_tcp_only_occupied_port` test failed first with a selected port returned as `Some` where `None` was expected (`0 passed; 1 failed`). It passed after the chooser change.
- After the change, 50 runs of `cargo test -p nsp-api --lib dns::` passed 50 times.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --all-features --locked` passed. UI type checking, linting, and testing passed; the UI tests reported 15 files and 62 tests passing.
