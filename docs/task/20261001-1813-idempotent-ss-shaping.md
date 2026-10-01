# Idempotent SS shaping

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-10-01 18:13

## Description

Keep dedicated SS traffic at its configured rate through managed domain changes. Settings application must complete, owned selectors must be replaced exactly, and traffic accounting must remain independent.

## Investigation

Real rated traffic and per-user accounting succeed before a domain change. Reapplying the unchanged shaping set then fails with kernel ENOSPC, including rollback. The rejecting commands are:

```text
tc filter replace dev eth0 parent ffff: protocol ip prio 1 handle 0x1 u32 match u32 0 0 action mirred egress redirect dev nsp-ifb-eth0
tc filter replace dev eth0 parent 1: protocol ip prio 16 handle 0x1153 u32 match ip protocol 6 0xff match ip sport 4435 0xffff flowid 1:1153
```

Before and after the failed domain change, persisted logical handles stay at `0x1153`, class IDs at `1:1153`, shaping priorities at 16/17, root HTB qdiscs at `1:`, and ingress at `ffff:`. Live shaping selectors have full handles `800::153` and `801::153`. The kernel does not install a second class or selector: replacing the class succeeds, but the incomplete handle cannot identify the existing selector and its attempted allocation collides. This is a replacement identity defect, rather than exhausted class capacity. SS allocation depends on listener port and occupied class slots; domain is not an input.

A separate identity assertion detects duplicate ingress redirects despite completed settings. The real mirred JSON target is `to_dev`; recognizing this field, an egress redirect action and the owned IFB is necessary to find the existing full handle. Shared TCP/UDP class deletion also needs to retain any class still used by a desired selector.

The complete checks expose a DNS fixture that releases a chosen UDP address before driver startup. An independent retained socket excludes another owner; after release, a competing retained owner deterministically causes the former fixture to fail with `AddrInUse`. The actual listener must bind port zero and publish its bound endpoints.

Packet observations before SS, after SS and at the first failed WG ping show no persisted or live WG-owned shaping selectors. SS cleanup leaves the WG interface's ordinary `fq_codel 0:` qdisc untouched. The node installs a peer and evicts it 0.52 seconds later with a 180-second idle message. The userspace predicate treats a missing handshake as immediately idle. The original first ping fails with no handshake, zero received bytes and 148 transmitted bytes; a distinct freshly granted peer on the same path succeeds with a handshake and 220/308 received/transmitted bytes. The original failed peer is not retried. This establishes a peer-lifetime defect independent of shaping cleanup.

## Implementation

The traffic-control implementation separates persisted logical owner/class identities from actual kernel u32 handles, preserving table, bucket and node fields. New selectors let the kernel allocate their handles; replacement and deletion use observed full handles. Ownership uses reserved priority and flowid for shaping, and the actual target and direction for ingress redirects. Live identities are read once per desired-rule batch. Obsolete filters are removed before each unused class is deleted once; retained selectors keep their shared class.

UDP and TCP DNS listeners bind the configured address independently, including port zero, and publish both actual addresses before returning their existing task handles. The driver stores these endpoints separately from the logical configured bind, so upstream-only updates retain both listeners. Nonzero configured binds and startup-error propagation are preserved. The managed fixture uses the actual UDP and TCP endpoints for real forwarding before and after a settings update, with an independent retained-owner exclusion witness. The final witness keeps its originally bound UDP socket alive continuously through the exclusion control, real driver startup and shutdown; it never releases and reclaims that address.

The WG installed-key mirror records a monotonic instant only after successful direct or lazy installation. Updates preserve the first installation instant. Successful explicit removal, eviction and stale-install rollback clear the entry; reinstalling starts a new interval. Never-handshaken peers expire only when installation age exceeds the existing 180-second interval. Handshaken peers retain the former last-handshake predicate and strict boundary. Disable still drops the device and context immediately. Packet forwarding, transport format and tc apply behavior are unchanged.

## Failing-first and independent controls

The kernel handle, ingress handle, shared-class retention and mirred-target regressions fail before their corrections, with preserved output in `failing-first.log`. The real managed rated SS/domain regression initially fails with `runtime_failure / runtime_revert_failure`; its initial traffic, configured rate and positive accounting succeed first. Kernel failure output and before/after identities remain in `managed-failing-first.log` and `managed-failing-shaping.json`.

The DNS ownership witness first fails deterministically with `AddrInUse`, actual exit 101 in `dns-ownership-failing-first.log`. After the fixture correction, the witness and real before/after UDP/TCP forwarding each pass. Both published endpoints exclude competing binds and remain stable through the upstream update.

The WG regression `never_handshaken_peer_receives_full_installation_interval` first fails with “a successfully installed peer must not expire after half a second”, actual exit 101 in `wg-installation-age-failing-first.log`. Independently supplied monotonic instants first verify 520 milliseconds and the existing 180-second interval. Additional injected-clock checks calibrate seven seconds, verify ages 179/180/181, preserve the installation origin through repeated sync, clear it on explicit removal, and start it only after successful installation. Handshaken boundary checks remain independent of installation age. These new time checks use no sleeps.

The focused backend command passes 16 tests with one existing ignored test, recorded in `wg-installation-age-verified.log`. A compilation attempt initially failed because the extracted predicate's parameter name still had its unused-name prefix; correcting that name resolves the compiler error, with the original output retained in `wg-installation-age-fixed.log`.

## Acceptance results

The previously measured executable source is committed as `3a08c82700ac7bef83f29dc4238cee1d33cde8c5`. Formatting, strict workspace Clippy, locked all-feature workspace tests, UI type checking, lint and tests all pass, actual exit 0 in `self-check-installation-age.log` and its exit file: 844 Rust tests passed, six existing tests ignored, and 84 UI tests passed. Focused `cargo test -p nsp-netctl -p nsp-ss-driver --locked` passes 131 tests with one existing ignored test, actual exit 0 in `focused-installation-age.log`.

Two complete nonoverlapping `E2E_MODE=managed bun run e2e` commands each pass 11 tests, zero failures, zero skips and 169 assertions, with actual exits 0. Complete streams, exits and JUnit reports are retained as `managed-installation-age-one` and `managed-installation-age-two`. Each run verifies initial rated SS traffic and accounting, completed domain settings, unchanged 256 kbit/s shaping and exact stable selector identities. Accounting increases from 4244/4014 to 6366/6021 received/transmitted bytes in both runs. Moving the dedicated port from 4435 to 4436 replaces class `1:1153` with `1:1154` and retains only the desired TCP/UDP selectors on both shaping devices.

Both managed runs retain the original peer's single first-ping assertion and run a distinct freshly granted peer control before it. All four first pings succeed without retrying the original peer. Both controls record an actual handshake and 220/308 received/transmitted bytes. Existing WG-over-QUIC credential rotation, revocation, denied traffic and independent positive packet controls pass.

Actual executed test source SHA256 is `50babb6b811c83506eb064727611a03e0e0e81d34d86ef2c11a05bae6cbb3690`; both actual node executables at `/proc/9/exe` have SHA256 `16feca7c4a64466f61ac16842d90420e474a389633185e2528b919933efc573b`. Running image identities, interface counters, qdiscs/classes/filters, persisted owners and WG observations are retained in each run's three snapshots and control results. Native test binaries are separately hashed. Source hashes remain unchanged after the documentation completion commit.

## Related-site review

All established kernel identity and cleanup sites are corrected in the traffic-control implementation. Logical database handles remain logical storage values; no other production selector parser has the established defect. DNS configured binding and startup failures stay unchanged; the availability-checking test spawner preserves its former reservation/error assertions while carrying the actual-address result.

The installation-age review covers direct add, lazy success and replacement, explicit remove, eviction, routine sync and shutdown. Other handshake matches publish statistics or construct fixtures; they do not implement another idle predicate. No WG tc correction is justified or included.

An unrelated DNS test helper, `pick_listener_port` at `dns-driver/src/lib.rs:597-607`, still releases both reservations before later fixture binds. It remains unchanged and separately tracked for an ownership-preserving fixture correction. The required acceptance checks pass. Shared tracking indexes and changelog are unchanged.

## Continuous witness ownership

The earlier ownership witness released its original socket and rebound the address as a competing owner. A different allocator could claim that address between those operations, causing the witness itself to fail before driver startup. Remove that release and rebind, and keep the original socket until after the real DNS driver shuts down. All original exclusion controls, nonzero actual UDP/TCP endpoint assertions and real upstream forwarding assertions remain intact. Historical released-address failures and successful managed measurements retain their original source and artifact identities. Corrected-source focused DNS and complete workspace validation now pass.

The corrected witness source is committed as `69cf2416e80108e07f734e3bc09c1d18771a6d48`. Each focused real DNS command passes one test with actual exit 0: `cargo test -p nsp --locked managed_dns_forwarding_fixture_retains_listener_ownership -- --nocapture` in `dns-continuous-ownership.log`, and `cargo test -p nsp --locked managed_settings_apply_changes_live_dns_forwarding -- --nocapture` in `dns-continuous-forwarding.log`. Both run the actual native test executable with SHA256 `00ead0b6041b7bf01a9753e8b89a41e7502b95da0b0367a1341cdb062438a523`.

The complete corrected-source formatting, strict Clippy, locked all-feature workspace and UI command passes, actual exit 0 in `self-check-continuous-ownership.log` and its exit file: 844 Rust tests passed, six existing ignored, and 84 UI tests passed. Its actual node test executable SHA256 is `57060bf5dec4a86e2fd3ce62afc6fa146904489f47352b64c5896aa4ecb7b2bc`; all 41 native executables are separately identified. The ownership and real before/after UDP/TCP forwarding assertions run again in this complete command. All existing peer-age controls remain unchanged and pass.

Exact whole-file reconstruction from the previously measured source proves that the only code changes remove two release/rebind lines and replace the final competing-owner drop with the original owner's drop, entirely within the `cfg(test)` witness. The production prefix hash stays `a809cb57bc47534c02e1ece41e6af81b635c4e0cd3cf89b4c3f45a2a04f08d4b`. Every other tracked code/build/test input is unchanged; only this test file and the two own records differ. The real upstream forwarding test is byte-identical. These proofs are retained in `dns-continuous-ownership-source-proof.json` and exact source diffs. No fresh Docker execution is claimed. The two earlier whole managed results remain associated with source `3a08c827`, their executed test hash, both running image identities and actual node executable hash recorded above.

The complete changed-site audit covers this witness, the real forwarding fixture and its owned upstream workers/client, the DNS listener state/accessor/spawn adoption, the existing availability-checking spawner, port-zero validation regression and actual server binds/results. No other changed site releases and reclaims a selected address. The unrelated port-probe helper remains deferred. A whole-file textual search also matches an unchanged DNS-disabled policy fixture's temporary port sampling expression; no additional required edit is established and it remains outside this fixture correction.

## Inspection and validation recovery

Real command-boundary and repository controls show that failed traffic-control inspection and malformed JSON are accepted as an empty inventory, allowing owner removal to delete its recovery intent. Both shaping and ingress readers/parsers must reject unreadable or invalid inventories while preserving a successfully read empty array. Owner removal and desired-set replacement must commit persistence only after owned selectors/classes and obsolete ingress redirects are successfully handled. The broad delete-error text checks are reviewed candidates, not defects demonstrated by these controls.

A successful lazy device install currently publishes the fast-path cache before the fallible post-install currency check. A failed check or stale-removal failure then skips future authoritative lookup. Preserve the successful physical installation timestamp independently from validated fast-path eligibility: validation errors clear eligibility, not physical lifetime. Routine sync keeps the origin, successful removal clears it, and handshaken expiry remains unchanged. No packet or transport behavior changes.

Both supplied behavioral regressions and all controls are consolidated into the existing traffic-control and lazy-backend test modules. The traffic-control fixture uses a per-instance executable path instead of mutating process-wide PATH, preserving the actual command/parser/repository boundary under concurrent tests. Both regressions fail before implementation, with complete logs, actual exits 101, committed source and executed native hashes retained. Corrected-source focused checks, complete workspace validation and two new whole managed acceptance commands remain pending. Earlier results stay associated with their measured sources.
