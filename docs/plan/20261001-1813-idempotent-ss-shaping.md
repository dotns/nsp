# Idempotent SS shaping

- **status**: in_progress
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

Kernel logical storage remains separate from live selector handles. The direct/lazy WG install and removal paths all maintain the same installation-age ownership. Other handshake matches expose statistics or fixtures. The unrelated DNS port-probe helper remains unchanged and separately tracked; it does not weaken the managed fixture's ownership assertions.

## Continuous witness ownership

The correction removes only the test witness's release and rebind gap. Production code and managed executable/test inputs remain unchanged; previously measured managed results stay associated with their original source. Verify the corrected committed test source with both real DNS regressions and the complete workspace command, and retain an exact source diff and native executable hashes.

The committed continuous-ownership witness passes both focused real DNS regressions and the complete corrected-source workspace/UI command, all actual exits 0. The complete command reports 844 Rust passed, six existing ignored and 84 UI passed, and all executed native test binaries are identified. Exact source reconstruction shows that changes are confined to the `cfg(test)` ownership witness and the two own records. Production, peer-age controls, real forwarding code and managed executable/test inputs are unchanged. Earlier successful managed results retain their measured source `3a08c827` and actual artifact identities; no new Docker run is claimed. The changed DNS fixture/test/publication sites are all reviewed for release/rebind gaps, and the unrelated port-probe helper stays unchanged and separately tracked.

## Inspection and validation recovery

Before correction, real command-boundary and repository controls showed that failed traffic-control inspection and malformed JSON were accepted as an empty inventory, allowing owner removal to delete its recovery intent. Both shaping and ingress readers/parsers must reject unreadable or invalid inventories while preserving a successfully read empty array. Owner removal and desired-set replacement must commit persistence only after owned selectors/classes and obsolete ingress redirects are successfully handled. The broad delete-error text checks are reviewed candidates, not defects demonstrated by these controls.

Before correction, a successful lazy device install published the fast-path cache before the fallible post-install currency check. A failed check or stale-removal failure then skips future authoritative lookup. Preserve the successful physical installation timestamp independently from validated fast-path eligibility: validation errors clear eligibility, not physical lifetime. Routine sync keeps the origin, successful removal clears it, and handshaken expiry remains unchanged. No packet or transport behavior changes.

The command-boundary and currency regressions and all controls are consolidated into the existing traffic-control and lazy-backend test modules. The traffic-control fixture uses a per-instance executable path instead of mutating process-wide PATH, preserving the actual command/parser/repository boundary under concurrent tests. Both regressions fail before implementation, with complete logs, actual exits 101, committed source and executed native hashes retained. Corrected-source focused checks, complete workspace validation and two new whole managed acceptance commands pass. Earlier results stay associated with their measured sources.


## Verified inspection and validation recovery

The separate command-boundary and currency regressions were consolidated into the existing native test modules before implementation, in commit `afce1cfa0de25afc90dc8f05ff924d303163569e`. The real command/parser/SQLite and resolve/install/cache boundaries are preserved. Isolated per-instance command paths replace process-wide PATH changes, so concurrent native tests do not interfere. Both regressions then fail with actual exit 101: `inspection-consolidated-failing-first.log` shows permission-denied and malformed inspection returning success with zero retained rules; its missing-binary control returns an error and retains one rule. `currency-consolidated-failing-first.log` shows a post-install read error leaving one validated cache key; pre-install failure and successful validation controls retain their original assertions. Executed native SHA256 values are `300304f74f579102a6fd136bc4efc0aa6353031967ab7eb8c9901fbf9cfdb3d9` and `38783e0d4c842e76760c28ca7d3f93ce0e02f25cd423980b7af9ba8fee7c2716` respectively.

Both shaping and ingress inspections now reject failed commands, invalid UTF-8, malformed JSON and invalid inventory shape before publishing any live set. Successful empty inventories and legitimate u32 table/header rows remain readable. Every inspection and owned selector/class/ingress teardown error propagates. Desired-set replacement and owner deletion commit persistence only after complete kernel handling, leaving the previous recovery intent on failure. Exact logical/kernel identity, selector ownership, shared classes, configured rates and existing qdiscs are preserved.

Lazy installation records physical lifetime after successful installation but publishes fast-path eligibility only after successful currency validation. Post-install read and stale-removal failures retain age while leaving authoritative lookup eligible. The replacement path follows the same publication rule. Controlled clocks first calibrate known 20-second and seven-second intervals, then verify the original successful-installation origin, ages 180/181, stable routine updates, later successful validation without an age reset, successful removal and failed stale removal. Existing handshaken and never-handshaken expiry controls remain intact. The currency witness establishes cache behavior, without claiming unauthorized packet delivery.

Corrected executable source is committed as `4e4190e3cbbe8fc7dbfc572980fc85eae0ac3736`. `cargo test -p nsp-netctl -p nsp-wg-driver -p nsp-ss-driver --all-features --locked -- --nocapture` passes 245 tests with five existing ignored tests, actual exit 0 in `inspection-currency-focused-verified.log`. Earlier focused compilation output is retained: an erroneous Result assertion caused E0599 and was corrected. A subsequent inventory-shape test incorrectly treated `bad` as invalid despite its valid hexadecimal value; a known-value hexadecimal control and a truly invalid string correct the fixture without changing production parsing or weakening its error assertion. Both failed attempts retain their complete logs and exits 101.

The complete formatting, strict Clippy, locked all-feature workspace and UI command passes on that committed executable source, actual exit 0 in `self-check-inspection-currency.log`: 852 Rust tests passed, six existing ignored, and 84 UI tests passed across 16 files. All 41 executed native binaries are hashed separately. The focused netctl/WG binaries have SHA256 `aee8d4fe934b2a7f91b107e6c7abbe198ef8c2d160752cc93bc75e7ab707dc46` and `c81174e2fae12b43876931a9910c407fa9879702fe904f0e9355cd6604cd4e9b`; complete-command binaries are recorded in the native identity manifest.

Two new complete, sequential `E2E_MODE=managed bun run e2e` commands pass on the corrected production source. `managed-inspection-currency-one` and `managed-inspection-currency-two` each retain foreground streams, runner/tester exits 0 and JUnit reports with 11 passed, zero failures, zero executed skips and 169 assertions. Suite durations are 259.976570311 and 248.799956386 seconds. The generic runner summary still lists 11 quarantined cases belonging to other test files; the actual managed execution runs all 11 cases from its two files with no skips.

Both managed commands preserve initial 256 kbit/s rated SS traffic/accounting, completed domain settings, stable exact selector identity, and port replacement from class `1:1153` to `1:1154`. Received/transmitted accounting advances from 2122/2007 to 4244/4014 and 6366/6021 bytes in both commands. The original peer's single first ping and distinct fresh peer control both return exit 0 in each command. Existing credential rotation, revocation, outage expiry, independent positive/denied packet controls and managed control cases pass.

The two running node image manifests are `sha256:c02a59da4c92bf57d3d50426de8cc9405776a236090d82f6eb4b2858c6db8f44` and `sha256:91bc7b49efa3ad64e74a72e132cb332d12f91a9f7a1b1e3e597c6eda00ca7b01`. Both actual node executables have SHA256 `3717754be0f84bfefa444a6ec6a833ea619ec83b98635df2403c9353d7a586f7`; executed managed test-source SHA256 remains `50babb6b811c83506eb064727611a03e0e0e81d34d86ef2c11a05bae6cbb3690`. Each run retains three ownership/counter/WG snapshots, SS before/after/change identities and fresh-peer observations. Historical measurements retain their original source/artifact identities; all 48 files in the prior evidence manifest still match their preserved hashes.

The complete related-site review covers both inventory readers, all parsers and consumers, apply/reconcile/removal and ingress cleanup, both persistent commit points, exact teardown and shared-class checks, SS/WG callers, every backend cache publication/removal/currency check/error exit/fast-path reader, direct installation, routine sync, expiry and shutdown. Unchanged driver shutdown logging retains recovery rows after owner-removal errors. Broad delete-error string predicates remain reviewed, unconfirmed candidates. No additional confirmed correction outside the authorized traffic-control and lazy-backend files is established. Earlier DNS continuous ownership and independent actual UDP/TCP endpoint corrections and the unrelated deferred port helper remain unchanged.


## Replacement revocation cleanup

The replacement's final currency check withholds validation after explicit rejection but leaves the successfully installed replacement alive. The initial rollback has already consumed its one-use removal callback. Allow a cloneable callback to remove after either successful installation, using the same underlying backend. Forget physical bookkeeping only after removal succeeds; propagate removal failure while retaining age and withholding validated eligibility. Preserve authoritative read-error and return semantics, routine-sync origin, idle expiry and explicit revoke/disable.

The original revocation regression, unchanged assertion consolidation and 13-case installation boundary matrix are retained as separate commits. Establish their original failing observations before applying the production correction. Verify both rollback boundaries, removal/read errors, successful validation and independent physical-age/cache controls, then run the complete committed-source workspace command and two new complete sequential managed acceptances. Acceptance remains outstanding; historical results remain associated with their original source and artifacts.
