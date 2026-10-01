# Idempotent SS shaping

- **status**: implementing
- **createdAt**: 2026-10-01 18:13
- **approvedAt**: 2026-10-01 18:13
- **relatedTask**: [Idempotent SS shaping](../task/20261001-1813-idempotent-ss-shaping.md)

## Context

SS settings swaps reapply the full desired shaping set. Numeric filter handles differ from the kernel's structured u32 handles. Initial traffic succeeds but subsequent applications fail with ENOSPC. Real reproduction confirms that incomplete u32 handles reject both the ingress redirect and shaping filter, while replacing the HTB class succeeds. Persisted and live class identities remain unchanged by the domain mutation.

## Proposal

Separate logical owner/class identities from kernel-allocated u32 selector handles. Parse all table, bucket and node fields, identify shaping filters through reserved priorities and their flowid classes, and replace/delete using the observed full handle. Read live identities once per desired-rule batch. Recognize ingress redirects by reserved priority and their owned IFB target. Delete obsolete selectors before deleting each unused class once, preserving classes shared by retained TCP/UDP selectors. Preserve rates, ownership and failure outcomes. Managed coverage verifies a completed domain mutation, stable filter identities and rates, increasing accounting twice, and exact class/filter replacement after a dedicated-port change.

## Scope

Shared traffic-control implementation and its tests, managed traffic regression and its supporting diagnostics. Change SS driver or settings trigger only if reproduction establishes a need.

## Risks

Kernel u32 identities encode table, bucket and node fields. Identity conversion must preserve every supported class slot and avoid deleting another owner's rules or shared classes.

## Alternatives

Removing shaping or clearing qdiscs loses the configured behavior. Retrying the same invalid identity cannot establish idempotence.
