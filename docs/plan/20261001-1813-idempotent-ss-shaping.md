# Idempotent SS shaping

- **status**: implementing
- **createdAt**: 2026-10-01 18:13
- **approvedAt**: 2026-10-01 18:13
- **relatedTask**: [Idempotent SS shaping](../task/20261001-1813-idempotent-ss-shaping.md)

## Context

A managed domain change re-applies the dedicated SS shaping set. Persisted logical handles do not identify the kernel's full u32 table, bucket and node handle. Real reproduction rejects ingress and shaping replacement with ENOSPC while unchanged class replacement succeeds. The domain does not change listener or slot identities.

## Design

Keep logical owner/class identity separate from kernel selector identity. Parse the complete kernel handle, identify ownership through reserved priority and flowid, allocate new handles through the kernel, and replace/delete existing selectors using their observed full handles. Identify ingress redirects through the actual mirred target, egress direction and owned IFB. Read live shaping selectors once per batch. Delete each obsolete filter, then delete only classes unused by retained selectors.

Preserve shaping rates, exact ownership, driver apply/revert failures and traffic accounting. Qdisc clearing, dropped limits and repeated failed commands cannot repair identity replacement.

## Additional lifecycle corrections

The managed DNS fixture must own its actual listener endpoints. Historical retained-owner exclusion and released-address failure evidence establish the original fixture defect. The final witness continuously retains its first UDP socket through the exclusion control, real driver startup and shutdown, without releasing and reclaiming its address. Bind UDP and TCP to configured port zero independently and publish both actual endpoints through the existing spawn result and driver accessor. They may differ. Keep exact nonzero configured binds and startup-error propagation. Real UDP/TCP forwarding before and after an upstream change uses the published addresses and confirms stable sockets.

Three-point shaping and packet observations establish that SS cleanup removes no WG-owned state. The userspace backend prematurely evicts a never-handshaken peer despite successful installation less than a second earlier. A distinct fresh peer's first packet succeeds while the original first packet fails, without retry.

Store a monotonic timestamp for successful direct and lazy peer installation. Preserve it during routine updates; clear it after successful removal and record a new origin on reinstall. Never-handshaken expiry uses installation age with the existing 180-second interval and strict boundary. Handshaken expiry, explicit revocation and disable remain unchanged. Transport, packet forwarding and tc apply behavior are unchanged.

## Verification

Establish failing-first kernel identity, class retention, real managed domain traffic, deterministic DNS ownership and controlled-time peer-lifetime regressions. Time controls calibrate known monotonic intervals without sleeping; handshaken boundaries, failed installation, successful installation, routine sync and explicit removal remain covered.

Managed acceptance keeps initial rated traffic, real kernel rate and accounting controls, completed settings outcomes, stable identities through domain changes, exact port replacement, two increasing accounting observations, the original first-ping assertion and an independent fresh-peer control. Existing credential rotation, revocation and independent packet controls stay intact.

The previously measured production source `3a08c827` passes the complete formatting, strict Clippy, locked all-feature workspace and UI checks: 844 Rust tests passed with six existing ignored, and 84 UI tests passed, actual exit 0. Focused traffic-control and SS tests pass 131 tests with one existing ignored. Two whole nonoverlapping managed commands each pass 11 tests with zero failures/skips and 169 assertions, actual exits 0. The running images, real node executables, native test binaries, executed test source and all before/after packet and ownership observations are identified in retained evidence. Detailed command results and failing-first evidence are recorded in the linked completion record.

## Related-site review

Kernel logical storage remains separate from live selector handles. The direct/lazy WG install and removal paths all maintain the same installation-age ownership. Other handshake matches expose statistics or fixtures. The unrelated DNS port-probe helper remains unchanged and separately tracked; it does not weaken the managed fixture's ownership assertions. Shared tracking indexes and changelog are unchanged.

## Continuous witness ownership

The correction removes only the test witness's release and rebind gap. Production code and managed executable/test inputs remain unchanged; previously measured managed results stay associated with their original source. Verify the corrected committed test source with both real DNS regressions and the complete workspace command, and retain an exact source diff and native executable hashes.

The committed continuous-ownership witness passes both focused real DNS regressions and the complete corrected-source workspace/UI command, all actual exits 0. The complete command reports 844 Rust passed, six existing ignored and 84 UI passed, and all executed native test binaries are identified. Exact source reconstruction shows that changes are confined to the `cfg(test)` ownership witness and the two own records. Production, peer-age controls, real forwarding code and managed executable/test inputs are unchanged. Earlier successful managed results retain their measured source `3a08c827` and actual artifact identities; no new Docker run is claimed. The changed DNS fixture/test/publication sites are all reviewed for release/rebind gaps, and the unrelated port-probe helper stays unchanged and separately tracked.

## Inspection and validation recovery

Real command-boundary and repository controls show that failed traffic-control inspection and malformed JSON are accepted as an empty inventory, allowing owner removal to delete its recovery intent. Both shaping and ingress readers/parsers must reject unreadable or invalid inventories while preserving a successfully read empty array. Owner removal and desired-set replacement must commit persistence only after owned selectors/classes and obsolete ingress redirects are successfully handled. The broad delete-error text checks are reviewed candidates, not defects demonstrated by these controls.

A successful lazy device install currently publishes the fast-path cache before the fallible post-install currency check. A failed check or stale-removal failure then skips future authoritative lookup. Preserve the successful physical installation timestamp independently from validated fast-path eligibility: validation errors clear eligibility, not physical lifetime. Routine sync keeps the origin, successful removal clears it, and handshaken expiry remains unchanged. No packet or transport behavior changes.

Both supplied behavioral regressions and all controls are consolidated into the existing traffic-control and lazy-backend test modules. The traffic-control fixture uses a per-instance executable path instead of mutating process-wide PATH, preserving the actual command/parser/repository boundary under concurrent tests. Both regressions fail before implementation, with complete logs, actual exits 101, committed source and executed native hashes retained. Corrected-source focused checks, complete workspace validation and two new whole managed acceptance commands remain pending. Earlier results stay associated with their measured sources.
