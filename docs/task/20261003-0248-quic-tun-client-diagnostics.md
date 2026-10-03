# QUIC tunnel client diagnostics

- **status**: completed
- **priority**: P2
- **owner**: agent-operator/2026-10-03
- **createdAt**: 2026-10-03 02:48

## Description

The `nsp-quic-tun` binary installs no tracing subscriber, so every warning from the client reconnect loop is dropped: Hello denials, certificate pin failures, connect timeouts and mode mismatches. A client whose forced `--mode` differs from the mode the server selects closes the connection and reconnects every few seconds forever, printing nothing.

## Investigation

`crates/quic-tun/src/bin/nsp-quic-tun.rs` calls the CLI entry point directly. `client::run` logs every failed connection with `warn!`, but nothing collects those events. `checked_mode` returns `ClientError::ModeMismatch`, which the reconnect loop treats as an ordinary connection failure and retries with backoff indefinitely. Auth and rate-limit denials already stop after a bounded number of consecutive failures.

## Proposal

- Install a stderr `tracing_subscriber` in the binary, filtered by `RUST_LOG` with a `warn` default, using the workspace `tracing-subscriber` dependency the node already uses. Disable its internal error reporting: it uses `eprintln!`, which panics when stderr is closed, and release builds abort on panic.
- Stop the client after the same bounded number of consecutive mode mismatches as an auth denial and return `ModeMismatch`, which names both modes.

## Acceptance

- A client forcing stream mode against a server that selects datagram returns `ModeMismatch` instead of reconnecting forever.
- The binary prints the client reconnect warnings to stderr by default.
- A closed stderr does not stop the client.

## Result

- `crates/quic-tun/src/client.rs`: a mode mismatch is logged and, after one grace retry, returned as `ModeMismatch`; other outcomes reset its counter.
- `crates/quic-tun/src/bin/nsp-quic-tun.rs`: stderr tracing subscriber, `warn` by default, `RUST_LOG` override, internal write errors not reported.
- Tests: `client_reconnect.rs` covers the mismatch exit; `cli_diagnostics.rs` runs the binary to check the stderr warning and that a closed stderr leaves the client running. All three failed before the change.
- Verification: `cargo test -p nsp-quic-tun` (37 tests), clippy for the crate with `-D warnings`, `cargo fmt --check`, and `cargo check --workspace --all-targets` pass. A static release build against a real node logged the mismatch and exited in 0.2 s, logged wrong-pin failures, and kept running with stderr closed.
