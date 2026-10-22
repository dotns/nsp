//! Unified iptables rule manager.
//!
//! `IptablesManager` is the trait every call-site depends on. `DefaultManager`
//! is the only production implementation: it persists rules in SQLite via
//! `IptablesRepo`, applies them to the kernel via an `IptablesBackend`, and
//! enforces the SSH-guard policy.

use std::sync::Arc;

use async_trait::async_trait;
use nsp_db::{IptablesRepo, IptablesRuleInsert, IptablesRuleRow, Pool};
use uuid::Uuid;

use crate::backend::{IptablesBackend, LiveRule};
use crate::error::{NetctlError, Result};
use crate::model::{ListFilter, ReconcileReport, RuleSpec, Source, StoredRule};
use crate::ssh_guard::SshGuard;

/// Options for a single `register` call.
#[derive(Debug, Clone, Default)]
pub struct RegisterOptions {
    /// When `true`, bypass the SSH-guard block. Only the API sets this.
    pub force: bool,
}

#[async_trait]
pub trait IptablesManager: Send + Sync {
    /// Persist and install a batch of rules from a single source. Returns
    /// the stored rows in insertion order.
    async fn register(
        &self,
        source: Source,
        rules: Vec<RuleSpec>,
        opts: RegisterOptions,
    ) -> Result<Vec<StoredRule>>;

    /// Install a control rule before another control rule in the same chain.
    /// With no successor, retain the existing append behavior.
    async fn register_control_before(
        &self,
        _spec: RuleSpec,
        _before: Option<&str>,
    ) -> Result<StoredRule> {
        Err(NetctlError::Backend("control insertion unsupported".into()))
    }

    /// Remove every rule owned by `source`. Returns the number of rules
    /// successfully dropped (both from DB and from the kernel).
    async fn remove_by_source(&self, source: Source) -> Result<usize>;

    /// Remove one rule by id. 403 when the owning source != `User`; used by
    /// the API's DELETE handler.
    async fn remove_user_rule(&self, id: &str) -> Result<()>;

    /// Remove one rule by id, but only when its owning source is
    /// `Control`. Used by the control-center poller's declarative
    /// reconciler when a previously-installed rule is no longer in
    /// the snapshot. Returns `Forbidden` when the rule is owned by a
    /// different source so a malformed snapshot can never reach into
    /// `User` / `WgDriver` rules.
    async fn remove_control_rule(&self, id: &str) -> Result<()>;

    /// Enumerate persisted rules.
    async fn list(&self, filter: ListFilter) -> Result<Vec<StoredRule>>;

    /// Dry-run validator. Shells `iptables -C` without touching persistent
    /// state. Also runs the SSH guard unless `force` is set.
    async fn verify(&self, spec: &RuleSpec, opts: RegisterOptions) -> Result<()>;

    /// Reconcile persisted rules with the live ruleset. Re-inserts any
    /// persisted rule that's missing, and prunes any `nsp:*` rule that no
    /// longer has a DB row.
    async fn reconcile(&self) -> Result<ReconcileReport>;
}

/// Tables a rule spec may target. nsp only ever writes `filter`, `nat`, and
/// `mangle`; `raw` is included as a benign extra. Restricting the set keeps
/// an untrusted spec from reaching unexpected tables.
const ALLOWED_TABLES: &[&str] = &["filter", "nat", "mangle", "raw"];

/// Built-in chains. nsp installs only into built-in chains, so custom user
/// chains are rejected rather than silently created/targeted.
const ALLOWED_CHAINS: &[&str] = &["INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING"];

/// Allowlist of option flags permitted inside a rule spec. Any token that
/// begins with `-` (other than a bare `!` negation) must appear here, so a
/// spec cannot smuggle a dangerous option such as `--modprobe` (which runs
/// an arbitrary program as root) or `--set-counters`, nor a command verb
/// like `-A`/`-D`/`-F`/`-X` (those are supplied by the backend, never the
/// spec). The set covers every flag nsp's own rules use plus common safe
/// match/target options for admin-authored rules.
const ALLOWED_FLAGS: &[&str] = &[
    "-p",
    "--protocol",
    "-s",
    "--source",
    "-d",
    "--destination",
    "-i",
    "--in-interface",
    "-o",
    "--out-interface",
    "-m",
    "--match",
    "-j",
    "--jump",
    "-g",
    "--goto",
    "--sport",
    "--source-port",
    "--sports",
    "--source-ports",
    "--dport",
    "--destination-port",
    "--dports",
    "--destination-ports",
    "--state",
    "--ctstate",
    "--tcp-flags",
    "--syn",
    "--icmp-type",
    "--icmpv6-type",
    "--match-set",
    "--mark",
    "--set-mark",
    "--set-xmark",
    "--and-mark",
    "--or-mark",
    "--comment",
    "--reject-with",
    "--to-ports",
    "--to-destination",
    "--to-source",
    "--limit",
    "--limit-burst",
    "--set-mss",
    "--dst-type",
];

pub struct DefaultManager {
    backend: Arc<dyn IptablesBackend>,
    pool: Pool,
    guard: SshGuard,
    mutation: tokio::sync::Mutex<()>,
}

impl DefaultManager {
    pub fn new(backend: Arc<dyn IptablesBackend>, pool: Pool) -> Self {
        Self {
            backend,
            pool,
            guard: SshGuard::default(),
            mutation: tokio::sync::Mutex::new(()),
        }
    }

    pub fn with_guard(mut self, guard: SshGuard) -> Self {
        self.guard = guard;
        self
    }

    fn repo(&self) -> IptablesRepo<'_> {
        IptablesRepo::new(&self.pool)
    }

    /// Validate + tokenize a rule. Comment metadata (`-m comment --comment
    /// nsp:<src>:<id>`) is appended by the caller — this only checks that
    /// the raw spec is shell-safe.
    fn validate_tokens(spec: &RuleSpec) -> Result<Vec<String>> {
        let table = spec.table.trim();
        let chain = spec.chain.trim();
        if table.is_empty() {
            return Err(NetctlError::Invalid("table is empty".into()));
        }
        if chain.is_empty() {
            return Err(NetctlError::Invalid("chain is empty".into()));
        }
        if spec.spec.trim().is_empty() {
            return Err(NetctlError::Invalid("spec is empty".into()));
        }
        if !ALLOWED_TABLES.contains(&table) {
            return Err(NetctlError::Invalid(format!(
                "table not allowed: {table} (allowed: {})",
                ALLOWED_TABLES.join(", ")
            )));
        }
        if !ALLOWED_CHAINS.contains(&chain) {
            return Err(NetctlError::Invalid(format!(
                "chain not allowed: {chain} (allowed: {})",
                ALLOWED_CHAINS.join(", ")
            )));
        }
        for tok in spec.spec.split_whitespace() {
            // Defence in depth: the backend execs argv directly (no shell),
            // but a spec must never carry a shell metacharacter regardless.
            if tok.contains(';') || tok.contains('|') || tok.contains('`') || tok.contains('$') {
                return Err(NetctlError::Invalid(format!(
                    "shell metacharacter in spec token: {tok}"
                )));
            }
            // Allowlist option flags. A bare `!` (match negation) is allowed;
            // any other token starting with `-` must be a known-safe flag, so
            // dangerous options such as `--modprobe=<prog>` cannot reach
            // iptables. Long options may carry an inline `=value`, so compare
            // only the flag portion.
            if tok.starts_with('-') && tok != "!" {
                let flag = tok.split('=').next().unwrap_or(tok);
                if !ALLOWED_FLAGS.contains(&flag) {
                    return Err(NetctlError::Invalid(format!(
                        "option not allowed in spec: {tok}"
                    )));
                }
            }
        }
        Ok(spec.spec.split_whitespace().map(str::to_owned).collect())
    }

    fn tokens_with_comment(spec_tokens: &[String], tag: &str) -> Vec<String> {
        let mut out = spec_tokens.to_vec();
        out.push("-m".to_owned());
        out.push("comment".to_owned());
        out.push("--comment".to_owned());
        out.push(tag.to_owned());
        out
    }

    async fn install_rule(&self, row: &StoredRule, spec_tokens: &[String]) -> Result<()> {
        let tag = row.comment_tag();
        let full = Self::tokens_with_comment(spec_tokens, &tag);
        self.backend.append(&row.table, &row.chain, &full).await
    }

    /// Shared implementation of the per-id deletion guarded by
    /// `expected_source`. Returns `Forbidden` when the row exists but
    /// is owned by another source, so handlers can never accidentally
    /// reach across source boundaries.
    async fn remove_one_by_id(&self, id: &str, expected_source: Source) -> Result<()> {
        let _mutation = self.mutation.lock().await;
        let row = self
            .repo()
            .get(id)
            .await?
            .ok_or_else(|| NetctlError::NotFound(id.to_owned()))?;
        let stored = row_to_stored(row)?;
        if stored.source != expected_source {
            return Err(NetctlError::Forbidden(format!(
                "rule {} is owned by {} and cannot be deleted as {}",
                stored.id,
                stored.source.as_tag(),
                expected_source.as_tag()
            )));
        }
        self.uninstall_rule(&stored).await?;
        if !self.repo().delete(&stored.id).await? {
            return Err(NetctlError::NotFound(stored.id));
        }
        Ok(())
    }

    async fn uninstall_rule(&self, row: &StoredRule) -> Result<()> {
        let spec_tokens: Vec<String> = row.spec.split_whitespace().map(str::to_owned).collect();
        let tag = row.comment_tag();
        let full = Self::tokens_with_comment(&spec_tokens, &tag);
        match self.backend.delete(&row.table, &row.chain, &full).await {
            Ok(()) => Ok(()),
            // Missing rule is not fatal for removal.
            Err(NetctlError::Rejected(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl IptablesManager for DefaultManager {
    #[tracing::instrument(skip(self, rules), fields(src = source.as_tag(), n = rules.len()))]
    async fn register(
        &self,
        source: Source,
        rules: Vec<RuleSpec>,
        opts: RegisterOptions,
    ) -> Result<Vec<StoredRule>> {
        let _mutation = self.mutation.lock().await;
        let mut out = Vec::with_capacity(rules.len());
        for spec in rules {
            let tokens = Self::validate_tokens(&spec)?;
            if source == Source::User && !opts.force {
                if let Some(reason) = self.guard.evaluate(&spec) {
                    return Err(NetctlError::SshGuard(reason));
                }
            }
            let id = Uuid::now_v7().to_string();
            let insert = IptablesRuleInsert {
                id: id.clone(),
                source: source.as_tag().to_owned(),
                priority: spec.priority,
                table: spec.table.clone(),
                chain: spec.chain.clone(),
                spec: spec.spec.clone(),
                comment: spec.comment.clone(),
            };
            let row = self.repo().insert(insert).await?;
            let stored = row_to_stored(row)?;
            // Install after persisting so a partial kernel insert still has a
            // DB record to reconcile against. If the kernel rejects the rule,
            // roll the row back.
            if let Err(e) = self.install_rule(&stored, &tokens).await {
                let _ = self.repo().delete(&stored.id).await;
                return Err(e);
            }
            out.push(stored);
        }
        Ok(out)
    }

    async fn register_control_before(
        &self,
        spec: RuleSpec,
        before: Option<&str>,
    ) -> Result<StoredRule> {
        let Some(before) = before else {
            return self
                .register(Source::Control, vec![spec], RegisterOptions { force: true })
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    NetctlError::Backend("control registration returned no row".into())
                });
        };
        let _mutation = self.mutation.lock().await;
        let tokens = Self::validate_tokens(&spec)?;
        let successor = row_to_stored(
            self.repo()
                .get(before)
                .await?
                .ok_or_else(|| NetctlError::NotFound(before.into()))?,
        )?;
        if successor.source != Source::Control
            || successor.table != spec.table
            || successor.chain != spec.chain
        {
            return Err(NetctlError::Forbidden(
                "successor must be a control rule in the same chain".into(),
            ));
        }
        let live = self.backend.list_all().await?;
        let tag = successor.comment_tag();
        let position = live
            .iter()
            .filter(|row| row.table == spec.table && row.chain == spec.chain)
            .position(|row| row.comment_tag.as_deref() == Some(tag.as_str()))
            .ok_or_else(|| NetctlError::NotFound(before.into()))?
            + 1;
        let row = self
            .repo()
            .insert(IptablesRuleInsert {
                id: Uuid::now_v7().to_string(),
                source: Source::Control.as_tag().into(),
                priority: spec.priority,
                table: spec.table,
                chain: spec.chain,
                spec: spec.spec,
                comment: spec.comment,
            })
            .await?;
        let stored = row_to_stored(row)?;
        let full = Self::tokens_with_comment(&tokens, &stored.comment_tag());
        if let Err(error) = self
            .backend
            .insert(&stored.table, &stored.chain, position, &full)
            .await
        {
            let _ = self.repo().delete(&stored.id).await;
            return Err(error);
        }
        Ok(stored)
    }

    #[tracing::instrument(skip(self), fields(src = source.as_tag()))]
    async fn remove_by_source(&self, source: Source) -> Result<usize> {
        let _mutation = self.mutation.lock().await;
        let rows = self
            .repo()
            .list(Some(source.as_tag()))
            .await?
            .into_iter()
            .map(row_to_stored)
            .collect::<Result<Vec<_>>>()?;
        let mut removed = 0;
        for row in rows {
            self.uninstall_rule(&row).await?;
            if self.repo().delete(&row.id).await? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    #[tracing::instrument(skip(self))]
    async fn remove_user_rule(&self, id: &str) -> Result<()> {
        self.remove_one_by_id(id, Source::User).await
    }

    #[tracing::instrument(skip(self))]
    async fn remove_control_rule(&self, id: &str) -> Result<()> {
        self.remove_one_by_id(id, Source::Control).await
    }

    async fn list(&self, filter: ListFilter) -> Result<Vec<StoredRule>> {
        let tag = filter.source.map(|s| s.as_tag());
        let rows = self.repo().list(tag).await?;
        rows.into_iter().map(row_to_stored).collect()
    }

    async fn verify(&self, spec: &RuleSpec, opts: RegisterOptions) -> Result<()> {
        let tokens = Self::validate_tokens(spec)?;
        if !opts.force {
            if let Some(reason) = self.guard.evaluate(spec) {
                return Err(NetctlError::SshGuard(reason));
            }
        }
        // Shell `iptables -C` and interpret the result. "Rule present" and
        // "rule absent but syntactically valid" are both successes here.
        match self.backend.check(&spec.table, &spec.chain, &tokens).await {
            Ok(_present) => Ok(()),
            Err(NetctlError::Rejected(msg)) => {
                if msg.to_lowercase().contains("no such")
                    || msg.to_lowercase().contains("does a matching rule exist")
                {
                    Ok(())
                } else {
                    Err(NetctlError::Rejected(msg))
                }
            }
            Err(e) => Err(e),
        }
    }

    #[tracing::instrument(skip(self))]
    async fn reconcile(&self) -> Result<ReconcileReport> {
        let _mutation = self.mutation.lock().await;
        let mut report = ReconcileReport::default();
        let persisted = self
            .repo()
            .list(None)
            .await?
            .into_iter()
            .map(row_to_stored)
            .collect::<Result<Vec<_>>>()?;
        let live = self.backend.list_all().await?;
        let managed = self
            .repo()
            .managed_rule_ids()
            .await?
            .into_iter()
            .map(|(stable_id, row_id)| (row_id, stable_id))
            .collect::<std::collections::BTreeMap<_, _>>();

        // 1. Re-insert missing rules.
        for row in &persisted {
            let tokens: Vec<String> = row.spec.split_whitespace().map(str::to_owned).collect();
            let tag = row.comment_tag();
            if live_contains(&live, row, &tag) {
                report.kept += 1;
                continue;
            }
            if managed.contains_key(&row.id) {
                continue;
            }
            self.install_rule(row, &tokens).await?;
            report.reinserted += 1;
        }
        // Managed control rules retain priority order around surviving rows.
        let mut ordered = persisted
            .iter()
            .filter(|row| managed.contains_key(&row.id))
            .collect::<Vec<_>>();
        ordered.sort_by_key(|row| (row.priority, &managed[&row.id]));
        let mut successors: std::collections::BTreeMap<(String, String), &StoredRule> =
            std::collections::BTreeMap::new();
        for row in ordered.into_iter().rev() {
            let chain = (row.table.clone(), row.chain.clone());
            let tag = row.comment_tag();
            if !live_contains(&live, row, &tag) {
                let tokens = row
                    .spec
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if let Some(successor) = successors.get(&chain) {
                    let current = self.backend.list_all().await?;
                    let next_tag = successor.comment_tag();
                    let position = current
                        .iter()
                        .filter(|entry| entry.table == row.table && entry.chain == row.chain)
                        .position(|entry| entry.comment_tag.as_deref() == Some(next_tag.as_str()))
                        .ok_or_else(|| NetctlError::NotFound(successor.id.clone()))?
                        + 1;
                    let full = Self::tokens_with_comment(&tokens, &tag);
                    self.backend
                        .insert(&row.table, &row.chain, position, &full)
                        .await?;
                } else {
                    self.install_rule(row, &tokens).await?;
                }
                report.reinserted += 1;
            }
            successors.insert(chain, row);
        }

        // 2. Prune stale nsp:* rules with no matching DB row.
        let known_tags: std::collections::HashSet<String> =
            persisted.iter().map(StoredRule::comment_tag).collect();
        for live_rule in &live {
            let Some(tag) = live_rule.comment_tag.as_ref() else {
                continue;
            };
            if !tag.starts_with("nsp:") || known_tags.contains(tag) {
                continue;
            }
            let spec_tokens: Vec<String> = live_rule
                .spec
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            if let Err(e) = self
                .backend
                .delete(&live_rule.table, &live_rule.chain, &spec_tokens)
                .await
            {
                tracing::warn!(target: "nsp::netctl", tag = %tag, error = %e, "failed to prune stale nsp rule");
                continue;
            }
            report.pruned += 1;
        }

        Ok(report)
    }
}

fn live_contains(live: &[LiveRule], row: &StoredRule, tag: &str) -> bool {
    live.iter().any(|r| {
        r.table == row.table && r.chain == row.chain && r.comment_tag.as_deref() == Some(tag)
    })
}

fn row_to_stored(row: IptablesRuleRow) -> Result<StoredRule> {
    let source = Source::from_tag(&row.source).ok_or_else(|| {
        NetctlError::Invalid(format!("unknown iptables rule source: {}", row.source))
    })?;
    Ok(StoredRule {
        id: row.id,
        source,
        priority: row.priority,
        table: row.table,
        chain: row.chain,
        spec: row.spec,
        comment: row.comment,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}
