//! Mangle rule descriptors for split-tunnel ingress marking.

use nsp_netctl::RuleSpec;

/// Inputs needed to construct the mangle rule set for one WG interface.
#[derive(Debug, Clone)]
pub struct MangleInputs<'a> {
    /// WireGuard interface name (e.g. "wg0"). Resolved at install time from
    /// `WgDriver::interface()` - never hard-coded.
    pub wg_interface: &'a str,
    /// ipset name carrying the CN CIDR set. In production this is `ipset::PRIMARY_SET_NAME`
    /// ("nsp_cn").
    pub ipset_name: &'a str,
    /// fwmark value applied to CN-destined packets.
    pub mark_cn: u32,
    /// fwmark value applied to non-CN packets (the catch-all).
    pub mark_default: u32,
}

/// Construct the desired mangle rules for the WG-ingress chain.
///
/// Returns exactly two `RuleSpec` rows, in the order they must be applied
/// (the manager preserves insertion order via `priority`):
///
/// 1. Match packets entering the WG interface with a destination in the CN
///    ipset and set the CN mark.
/// 2. Mark packets entering the WG interface that are still unmarked with the
///    default catch-all mark.
///
/// `MARK` is not terminating, so the catch-all rule must not match packets
/// already marked by the CN-set rule.
///
/// Marks are rendered as `0x<lowercase hex>` to keep the rule canonical and
/// idempotent across reconcile passes.
pub fn build_wg_mangle_rules(inputs: &MangleInputs<'_>) -> Vec<RuleSpec> {
    vec![
        RuleSpec::new(
            "mangle",
            "PREROUTING",
            format!(
                "-i {} -m set --match-set {} dst -j MARK --set-mark 0x{:x}",
                inputs.wg_interface, inputs.ipset_name, inputs.mark_cn
            ),
        )
        .with_comment("split-driver wg-ingress cn-set")
        .with_priority(0),
        RuleSpec::new(
            "mangle",
            "PREROUTING",
            format!(
                "-i {} -m mark --mark 0x0 -j MARK --set-mark 0x{:x}",
                inputs.wg_interface, inputs.mark_default
            ),
        )
        .with_comment("split-driver wg-ingress catch-all")
        .with_priority(1),
    ]
}

#[cfg(test)]
mod tests {
    use super::{build_wg_mangle_rules, MangleInputs};

    #[test]
    fn build_wg_mangle_rules_produces_two_rules_in_priority_order() {
        let rules = build_wg_mangle_rules(&MangleInputs {
            wg_interface: "wg0",
            ipset_name: "nsp_cn",
            mark_cn: 0x100,
            mark_default: 0x101,
        });

        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].table, "mangle");
        assert_eq!(rules[0].chain, "PREROUTING");
        assert!(rules[0].spec.contains("-i wg0"));
        assert!(rules[0].spec.contains("--match-set nsp_cn dst"));
        assert!(rules[0].spec.contains("--set-mark 0x100"));
        assert_eq!(rules[0].priority, 0);
        assert!(rules[1].spec.contains("-m mark --mark 0x0"));
        assert!(rules[1].spec.contains("--set-mark 0x101"));
        assert!(!rules[1].spec.contains("--match-set"));
        assert_eq!(rules[1].priority, 1);
    }

    #[test]
    fn build_wg_mangle_rules_renders_marks_as_lowercase_hex() {
        let rules = build_wg_mangle_rules(&MangleInputs {
            wg_interface: "wg0",
            ipset_name: "nsp_cn",
            mark_cn: 256,
            mark_default: 257,
        });

        assert!(rules[0].spec.contains("--set-mark 0x100"));
        assert!(rules[1].spec.contains("--set-mark 0x101"));
    }

    #[test]
    fn build_wg_mangle_rules_preserves_marks_when_mark_default_is_smaller_than_mark_cn() {
        let rules = build_wg_mangle_rules(&MangleInputs {
            wg_interface: "wg0",
            ipset_name: "nsp_cn",
            mark_cn: 0x200,
            mark_default: 0x100,
        });

        assert_eq!(rules[0].priority, 0);
        assert_eq!(rules[1].priority, 1);
        assert!(rules[0].spec.contains("--set-mark 0x200"));
        assert!(rules[1].spec.contains("--set-mark 0x100"));
    }

    #[test]
    fn build_wg_mangle_rules_produces_distinct_comment_when_marks_collide_with_other_owners() {
        let inputs = MangleInputs {
            wg_interface: "wg0",
            ipset_name: "nsp_cn",
            mark_cn: 0x100,
            mark_default: 0x101,
        };

        let first = build_wg_mangle_rules(&inputs);
        let second = build_wg_mangle_rules(&inputs);

        assert_eq!(
            first[0].comment.as_deref(),
            Some("split-driver wg-ingress cn-set")
        );
        assert_eq!(
            first[1].comment.as_deref(),
            Some("split-driver wg-ingress catch-all")
        );
        assert_ne!(first[0].comment, first[1].comment);
        assert_eq!(first[0].comment, second[0].comment);
        assert_eq!(first[1].comment, second[1].comment);
    }

    #[test]
    fn build_wg_mangle_rules_honours_userspace_interface_name() {
        let rules = build_wg_mangle_rules(&MangleInputs {
            wg_interface: "wg-user",
            ipset_name: "nsp_cn",
            mark_cn: 0x100,
            mark_default: 0x101,
        });

        assert!(rules[0].spec.contains("-i wg-user"));
        assert!(rules[1].spec.contains("-i wg-user"));
    }

    #[test]
    fn build_wg_mangle_rules_uses_alternate_ipset_name() {
        let rules = build_wg_mangle_rules(&MangleInputs {
            wg_interface: "wg0",
            ipset_name: "nsp_cn_test",
            mark_cn: 0x100,
            mark_default: 0x101,
        });

        assert!(rules[0].spec.contains("--match-set nsp_cn_test dst"));
        assert!(!rules[1].spec.contains("--match-set"));
        assert!(rules[1].spec.contains("-m mark --mark 0x0"));
    }
}
