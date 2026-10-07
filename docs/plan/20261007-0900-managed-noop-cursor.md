# Accept the current cursor on a managed no-op response

- **status**: completed
- **createdAt**: 2026-10-07 09:00
- **relatedTask**: 20261007-0900-managed-noop-cursor

## Context

The center answers `/config` with `noop` when the hashes reported by the node equal the current content, and it attaches its current cursor. `docs/control-center.md` allows this ("`noop` has no content and may echo the current cursor"), and the valid fixture `config-noop.json` carries a cursor the node has not seen.

The node rejects a no-op whose cursor differs from its processed cursor (`noop cursor does not match processed cursor` in `crates/nsp/src/control.rs`). Every center write that produces a new cursor without changing content therefore stalls the node: saving a value equal to the current one, or a change followed by its reversal while the node is away. The node retries on every pull, the center keeps showing the node out of sync, and only an unrelated content change recovers it. Observed on 2026-10-03 after a peer rate was saved unchanged.

`ManagedControlRepo::receive` already accepts work of kind `noop`, and completing a work row is what advances the processed cursor.

## Proposal

- When a no-op carries a cursor that differs from the processed cursor and the node has a processed cursor, record it as completed work with no items so the processed cursor advances durably. Nothing is applied and no outcome is reported.
- A no-op without a cursor, or with the processed cursor, stays a no-op.
- A no-op with a cursor while the node has no processed cursor stays an error: the node sent no cursor, so the center cannot have compared content.
- After recording such a cursor the node sends one status at once. A no-op produces no outcome report, and without it the center would learn the processed cursor only at the next periodic status.
- State in the specification that a no-op cursor is the center's current cursor and that the node records it as processed.

The center is unchanged.

## Scope

`crates/nsp/src/control.rs` and its tests, and one sentence in `docs/control-center.md`.

## Validation

- Failing first: a scripted-center test where a no-op carries a new cursor shows the processed cursor advancing, the next pull carrying the new cursor, and no error; a no-op with a cursor before any processed cursor is still rejected.
- `cargo test -p nsp`, workspace clippy with `-D warnings`, `cargo fmt --check`.
- Real node: saving an unchanged peer rate in the center no longer produces the processing warning, and the center shows the node in sync.

## Results

The scripted-center test failed first with `noop cursor does not match processed cursor`, and its status assertion failed until the immediate status was added. The guard test for a no-op cursor without a processed cursor passed before and after. The workspace reports 863 passed, 0 failed and 6 ignored; workspace clippy with `-D warnings` and `cargo fmt --check` pass.

On a real node, two consecutive unchanged peer-rate writes in the center each produced a new cursor. The node logged no processing warning, and the center showed the node in sync within the polling interval of the check (under 20 s) both times. Without the immediate status the node no longer stalled, but the center showed it in sync only after the next periodic status, up to 60 s later. Direct and QUIC WireGuard traffic were unaffected.
