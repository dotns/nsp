//! Durable managed control processing and correlated outcome delivery.

use anyhow::{anyhow, Context, Result};
use nsp_core::{
    config::{ControlConfig, ProxyConfig},
    crypto::DataKey,
    managed,
};
use nsp_db::{
    managed_control::{ManagedControlRepo, Outcome, OutcomeResult, PendingWork, WorkItem},
    Pool, SettingsRepo, UserSource, UsersRepo,
};
use nsp_netctl::{IptablesManager, ListFilter, Source};
use nsp_proxy_driver::ProxyDriver;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::WgDriver;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::task::JoinHandle;

mod events;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MIN_INTERVAL_SECS: u64 = 5;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum HostIssue {
    IptablesUnavailable,
    SsDisabled,
    WgDisabled,
    WgBackendFallback,
}

/// Only these fixed identifiers can leave the durable control boundary.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum OutcomeCode {
    InvalidUser,
    InvalidSettings,
    InvalidFirewall,
    StorageFailure,
    SsApplyFailure,
    ProxyApplyFailure,
    WgApplyFailure,
    TunnelReapFailure,
    RuntimeUnavailable,
    RuntimeApplyFailure,
    RuntimeRevertFailure,
}

/// Validate the envelope independently so a bad user gets its own outcome.
/// Business values are validated by the contract and their projectors.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ConfigEnvelope {
    kind: ConfigKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    users: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upsert: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delete: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settings: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    firewall: Option<Value>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum ConfigKind {
    Full,
    Delta,
    Reset,
    Noop,
}

impl ConfigEnvelope {
    fn parse(value: Value) -> Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| anyhow!("invalid config envelope"))?;
        if object.values().any(Value::is_null) {
            return Err(anyhow!("null config section"));
        }
        let envelope: Self = serde_json::from_value(value).context("invalid config envelope")?;
        let has_business = envelope.users.is_some()
            || envelope.upsert.is_some()
            || envelope.delete.is_some()
            || envelope.settings.is_some()
            || envelope.firewall.is_some();
        let valid = match envelope.kind {
            ConfigKind::Full => {
                envelope.cursor.is_some()
                    && envelope.users.is_some()
                    && envelope.settings.is_some()
                    && envelope.firewall.is_some()
                    && envelope.upsert.is_none()
                    && envelope.delete.is_none()
            }
            ConfigKind::Delta => {
                envelope.cursor.is_some() && envelope.users.is_none() && has_business
            }
            ConfigKind::Reset => envelope.cursor.is_none() && !has_business,
            ConfigKind::Noop => !has_business,
        };
        if !valid || envelope.cursor.as_ref().is_some_and(String::is_empty) {
            return Err(anyhow!("invalid config shape"));
        }
        let mut ids = BTreeSet::new();
        for user in envelope
            .users
            .iter()
            .chain(envelope.upsert.iter())
            .flatten()
        {
            let id = user
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or_else(|| anyhow!("missing user identity"))?;
            if !ids.insert(id.to_owned()) {
                return Err(anyhow!("duplicate user identity"));
            }
        }
        for id in envelope.delete.iter().flatten() {
            if id.is_empty() || !ids.insert(id.clone()) {
                return Err(anyhow!("ambiguous user identity"));
            }
        }
        Ok(envelope)
    }
}

/// Expanded deletions are sealed with the received response, never recomputed on replay.
#[derive(Serialize, Deserialize)]
struct ReceivedConfig {
    envelope: ConfigEnvelope,
    removals: Vec<String>,
}

pub struct ServiceSource {
    pub config: ProxyConfig,
    pub quic_pin: Option<String>,
}

pub struct Projectors {
    pub key: DataKey,
    pub users: crate::managed_users::ManagedUsers,
    pub policy: Arc<crate::managed_policy::ManagedPolicy>,
    pub proxy: Option<ProxyDriver>,
}

struct ControlClient {
    transport: Client,
    pool: Pool,
    source: ServiceSource,
    projectors: Projectors,
    iptables: Option<Arc<dyn IptablesManager>>,
    ss: Option<SsDriver>,
    wg: Option<WgDriver>,
}

impl ControlClient {
    /// The same construction seam is used by startup and the scripted-center tests.
    fn new(
        pool: Pool,
        source: ServiceSource,
        identity: crate::enroll::Identity,
        projectors: Projectors,
        iptables: Option<Arc<dyn IptablesManager>>,
        ss: Option<SsDriver>,
        wg: Option<WgDriver>,
    ) -> Result<Self> {
        if !source.config.control.enabled {
            return Err(anyhow!("control is disabled for an enrolled identity"));
        }
        let transport = build_client(&source.config.control, &identity)?;
        Ok(Self {
            transport,
            pool,
            source,
            projectors,
            iptables,
            ss,
            wg,
        })
    }

    fn repo(&self) -> ManagedControlRepo<'_> {
        ManagedControlRepo::new(&self.pool, &self.projectors.key)
    }

    async fn receive(&self, envelope: ConfigEnvelope) -> Result<()> {
        match envelope.kind {
            ConfigKind::Reset => return Ok(self.repo().reset().await?),
            ConfigKind::Noop => {
                let Some(cursor) = envelope.cursor.clone() else {
                    return Ok(());
                };
                let processed = self.repo().processed_cursor().await?;
                if processed.as_deref() == Some(cursor.as_str()) {
                    return Ok(());
                }
                // The center compares content only against a cursor the node sent.
                if processed.is_none() {
                    return Err(anyhow!("noop cursor without a processed cursor"));
                }
                // The content is unchanged at the center's current cursor: record it as
                // work without items so completing it advances the processed cursor.
                let received = ReceivedConfig {
                    envelope,
                    removals: vec![],
                };
                self.repo()
                    .receive(&cursor, "noop", &serde_json::to_vec(&received)?, &[])
                    .await?;
                return Ok(());
            }
            _ => {}
        }
        let mut removals = envelope.delete.clone().unwrap_or_default();
        if envelope.kind == ConfigKind::Full {
            let supplied: BTreeSet<&str> = envelope
                .users
                .as_ref()
                .expect("full users")
                .iter()
                .map(|user| user["id"].as_str().expect("validated identity"))
                .collect();
            let mut existing: BTreeSet<String> = UsersRepo::new(&self.pool)
                .list(Some(UserSource::Control))
                .await?
                .into_iter()
                .map(|user| user.id)
                .collect();
            let desired: Vec<(String,)> =
                sqlx::query_as("SELECT user_id FROM managed_desired_users")
                    .fetch_all(&self.pool)
                    .await?;
            existing.extend(desired.into_iter().map(|(id,)| id));
            existing.extend(
                self.repo()
                    .unresolved_failures()
                    .await?
                    .into_iter()
                    .filter_map(|failure| failure.user_id),
            );
            removals.extend(
                existing
                    .into_iter()
                    .filter(|id| !supplied.contains(id.as_str())),
            );
        }
        let received = ReceivedConfig { envelope, removals };
        let mut items = Vec::new();
        if received.envelope.settings.is_some() {
            items.push(WorkItem::new("settings", None, None));
        }
        if received.envelope.firewall.is_some() {
            items.push(WorkItem::new("firewall", None, None));
        }
        for user in received
            .envelope
            .users
            .iter()
            .chain(received.envelope.upsert.iter())
            .flatten()
        {
            items.push(WorkItem::new("user", user["id"].as_str(), None));
        }
        for id in &received.removals {
            items.push(WorkItem::new("user", Some(id), None));
        }
        self.repo()
            .receive(
                received.envelope.cursor.as_deref().expect("content cursor"),
                if received.envelope.kind == ConfigKind::Full {
                    "full"
                } else {
                    "delta"
                },
                &serde_json::to_vec(&received)?,
                &items,
            )
            .await?;
        Ok(())
    }

    async fn queue_outcome(&self, cursor: &str, item: &WorkItem, outcome: &Outcome) -> Result<()> {
        let mut value = outcome_value(item, outcome)?;
        // Reports carry identities and fixed codes, never the received business content.
        let payload = json!({"cursor": cursor, "outcomes": [value.take()]});
        self.repo()
            .enqueue_report(
                &serde_json::to_vec(&payload)?,
                chrono::Utc::now().timestamp(),
            )
            .await?;
        Ok(())
    }

    async fn apply_work(&self, work: PendingWork) -> Result<()> {
        let received: ReceivedConfig = serde_json::from_slice(&work.payload)?;
        // Release removed allocations before policy validation and new assignments.
        let mut items = work.items;
        let removals: BTreeSet<&str> = received.removals.iter().map(String::as_str).collect();
        items.sort_by_key(|item| {
            if item.section == "user"
                && item
                    .user_id
                    .as_deref()
                    .is_some_and(|id| removals.contains(id))
            {
                0
            } else if item.section == "settings" {
                1
            } else if item.section == "firewall" {
                2
            } else {
                3
            }
        });
        for item in items {
            let outcome = match item.section.as_str() {
                "settings" | "firewall" => {
                    let value = if item.section == "settings" {
                        received.envelope.settings.as_ref()
                    } else {
                        received.envelope.firewall.as_ref()
                    }
                    .context("missing policy work")?;
                    self.apply_policy(&item.section, value).await?
                }
                "user" => {
                    let id = item
                        .user_id
                        .as_deref()
                        .context("missing user work identity")?;
                    let value = received
                        .envelope
                        .users
                        .iter()
                        .chain(received.envelope.upsert.iter())
                        .flatten()
                        .find(|user| user["id"].as_str() == Some(id));
                    if let Some(value) = value {
                        match serde_json::from_value::<managed::RichUser>(value.clone()) {
                            Ok(user) => {
                                let outcomes = self
                                    .projectors
                                    .users
                                    .reconcile(id, Some(&user), &work.cursor)
                                    .await;
                                outcomes
                                    .iter()
                                    .find(|outcome| {
                                        outcome.section == crate::managed_users::Section::User
                                    })
                                    .context("missing user outcome")?
                                    .durable()
                            }
                            Err(_) => {
                                use sha2::{Digest, Sha256};
                                let digest =
                                    hex::encode(Sha256::digest(serde_json::to_vec(value)?));
                                Outcome::new(
                                    "rejected",
                                    Some(crate::managed_users::FailureCode::InvalidUser.as_str()),
                                    Some(&digest),
                                )
                            }
                        }
                    } else {
                        let outcomes = self
                            .projectors
                            .users
                            .reconcile(id, None, &work.cursor)
                            .await;
                        outcomes
                            .iter()
                            .find(|outcome| outcome.section == crate::managed_users::Section::User)
                            .context("missing removal outcome")?
                            .durable()
                    }
                }
                _ => return Err(anyhow!("unknown work section")),
            };
            self.queue_outcome(&work.cursor, &item, &outcome).await?;
            let sequence = self.repo().next_outcome_sequence().await?;
            self.repo()
                .record_progress(work.id, &item, &outcome, sequence)
                .await?;
        }
        self.repo().complete(work.id).await?;
        Ok(())
    }

    async fn apply_policy(&self, section: &str, value: &Value) -> Result<Outcome> {
        let outcome = match section {
            "settings" => self.projectors.policy.apply_settings(value).await,
            "firewall" => self.projectors.policy.apply_firewall(value).await,
            _ => return Err(anyhow!("unknown policy section")),
        };
        if outcome.result != crate::managed_policy::ResultKind::Rejected {
            self.repo().put_desired_policy(section, value).await?;
        }
        if section == "settings" && outcome.result == crate::managed_policy::ResultKind::Completed {
            let descriptor = self.descriptor().await?;
            let subnet = self.wg.as_ref().map(|wg| async {
                wg.subnet()
                    .await
                    .map(|subnet| subnet.to_string())
                    .unwrap_or_default()
            });
            let subnet = match subnet {
                Some(subnet) => subnet.await,
                None => String::new(),
            };
            let reserved = descriptor
                .get("wg_reserved_addresses")
                .map(|value| serde_json::from_value(value.clone()))
                .transpose()?
                .unwrap_or_default();
            self.projectors.users.set_addresses(subnet, reserved).await;
        }
        Ok(outcome.durable())
    }

    async fn resume(&self) -> Result<()> {
        for work in self.repo().incomplete().await? {
            self.apply_work(work).await?;
        }
        Ok(())
    }

    async fn retry_policies(&self) -> Result<()> {
        // Reset requires an unconditional pull before retries can acknowledge a cursor.
        let Some(cursor) = self.repo().processed_cursor().await? else {
            return Ok(());
        };
        for failure in self.repo().unresolved_failures().await? {
            if failure.result != OutcomeResult::RuntimeFailure
                || !matches!(failure.section.as_str(), "settings" | "firewall")
            {
                continue;
            }
            if let Some((value, _)) = self.repo().desired_policy(&failure.section).await? {
                let item = WorkItem::new(&failure.section, None, None);
                // Use durable work for retries so interruptions preserve the attempt.
                let envelope =
                    json!({"kind":"delta", "cursor":cursor, failure.section.clone():value});
                let received = ReceivedConfig {
                    envelope: ConfigEnvelope::parse(envelope)?,
                    removals: vec![],
                };
                self.repo()
                    .receive(
                        &cursor,
                        "delta",
                        &serde_json::to_vec(&received)?,
                        std::slice::from_ref(&item),
                    )
                    .await?;
                self.resume().await?;
            }
        }
        Ok(())
    }

    async fn config_loop(
        &self,
        interval: Duration,
        mut notifications: tokio::sync::watch::Receiver<events::Wake>,
    ) {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut generation = 0;
        let mut next_fetch = tokio::time::Instant::now();
        loop {
            let periodic = tokio::select! {
                _ = tick.tick() => true,
                changed = notifications.changed() => {
                    if changed.is_err() { return; }
                    false
                }
            };
            let wake = notifications.borrow_and_update().clone();
            let reconnect = wake.generation != generation;
            generation = wake.generation;
            let needed = match self.repo().processed_cursor().await {
                Ok(cursor) => wake.differs_from(cursor.as_deref()),
                Err(error) => {
                    tracing::warn!(%error, "managed cursor read failed");
                    true
                }
            };
            if !periodic && !reconnect && !needed {
                continue;
            }
            tokio::time::sleep_until(next_fetch).await;
            // Notifications preceding this fetch are covered by its authoritative response.
            // Notifications received during the fetch remain unread for the next iteration.
            generation = {
                // Hold the watch read guard while clearing: an announcement cannot
                // be added between clearing pending state and consuming its version.
                let wake = notifications.borrow_and_update();
                wake.clear_pending();
                wake.generation
            };
            if let Err(error) = async {
                self.resume().await?;
                self.retry_policies().await?;
                self.pull().await
            }
            .await
            {
                tracing::warn!(%error, "managed config processing failed");
            }
            next_fetch = tokio::time::Instant::now() + events::FETCH_SPACING;
        }
    }

    async fn pull(&self) -> Result<()> {
        self.resume().await?;
        let cursor = self.repo().processed_cursor().await?;
        let state = self.hashes().await?;
        let mut request = json!({"state":state});
        if let Some(cursor) = cursor {
            request["cursor"] = cursor.into();
        }
        let response = self
            .transport
            .http
            .post(self.transport.config_url())
            .json(&request)
            .send()
            .await?
            .error_for_status()?;
        let envelope = ConfigEnvelope::parse(response.json().await?)?;
        let adopts_cursor = envelope.kind == ConfigKind::Noop
            && envelope.cursor.is_some()
            && envelope.cursor.as_deref() != request["cursor"].as_str();
        self.receive(envelope).await?;
        self.resume().await?;
        // A no-op produces no outcome report, so tell the center the processed
        // cursor now instead of leaving it to the next periodic status.
        if adopts_cursor {
            if let Err(error) = self.status().await {
                tracing::warn!(%error, "managed status delivery failed");
            }
        }
        Ok(())
    }

    async fn hashes(&self) -> Result<Value> {
        let ids: Vec<(String,)> =
            sqlx::query_as("SELECT user_id FROM managed_desired_users ORDER BY user_id")
                .fetch_all(&self.pool)
                .await?;
        let mut users = Vec::new();
        for (id,) in ids {
            if let Some((value, _)) = self.repo().desired_user(&id).await? {
                users.push(value);
            }
        }
        let settings_hash = match self.repo().desired_policy("settings").await? {
            Some((_, hash)) => hash,
            None => {
                let settings = match SettingsRepo::new(&self.pool)
                    .effective_managed_policy()
                    .await?
                {
                    Some(policy) => serde_json::to_value(policy)?,
                    None => initial_settings(&self.source.config),
                };
                managed::hash_settings(&settings)?
            }
        };
        let firewall_hash = match self.repo().desired_policy("firewall").await? {
            Some((_, hash)) => hash,
            None => {
                let mut firewall = Vec::new();
                if let Some(manager) = &self.iptables {
                    let mappings = nsp_db::IptablesRepo::new(&self.pool)
                        .managed_rule_ids()
                        .await?;
                    for row in manager
                        .list(ListFilter {
                            source: Some(Source::Control),
                        })
                        .await?
                    {
                        let id = mappings
                            .iter()
                            .find(|(_, row_id)| row_id == &row.id)
                            .map(|(id, _)| id)
                            .context("unmapped managed firewall rule")?;
                        firewall.push(json!({"id":id,"priority":row.priority,"table":row.table,"chain":row.chain,"spec":row.spec,"comment":row.comment}));
                    }
                }
                managed::hash_firewall(&json!(firewall))?
            }
        };
        Ok(
            json!({"users_hash":managed::hash_users(&json!(users))?,"settings_hash":settings_hash,"firewall_hash":firewall_hash}),
        )
    }

    async fn descriptor(&self) -> Result<Value> {
        crate::descriptor::refresh(
            &self.pool,
            &self.source.config,
            self.ss.as_ref(),
            self.wg.as_ref(),
            self.source.quic_pin.as_deref(),
        )
        .await
    }

    async fn status(&self) -> Result<()> {
        let mut issues = Vec::new();
        if self.iptables.is_none() {
            issues.push(HostIssue::IptablesUnavailable);
        }
        if self.ss.is_none() {
            issues.push(HostIssue::SsDisabled);
        }
        match &self.wg {
            None => issues.push(HostIssue::WgDisabled),
            Some(wg) if wg.requested_backend_kind() != wg.backend_kind() => {
                issues.push(HostIssue::WgBackendFallback)
            }
            Some(_) => {}
        }
        let service = self.descriptor().await?;
        let failures = self
            .repo()
            .unresolved_failures()
            .await?
            .into_iter()
            .map(|failure| {
                let item = WorkItem::new(
                    &failure.section,
                    failure.user_id.as_deref(),
                    failure.rule_id.as_deref(),
                );
                let mut value = outcome_value(
                    &item,
                    &Outcome {
                        result: failure.result,
                        code: failure.code,
                        content_digest: failure.content_digest,
                    },
                )?;
                value["cursor"] = failure.cursor.into();
                Ok(value)
            })
            .collect::<Result<Vec<_>>>()?;
        let ss_running = match &self.ss {
            Some(ss) => ss.is_running().await,
            None => false,
        };
        let wg_running = match &self.wg {
            Some(wg) => wg.is_running().await,
            None => false,
        };
        let proxy_running = match &self.projectors.proxy {
            Some(proxy) => proxy.is_running().await,
            None => false,
        };
        let policy = SettingsRepo::new(&self.pool)
            .effective_managed_policy()
            .await?;
        let quic_running = policy
            .as_ref()
            .map_or(self.source.config.obfuscation.enabled, |policy| {
                *policy.quic().enabled()
            })
            && self.source.quic_pin.is_some();
        let mut body = json!({"service":service,"runtime":{"ss_running":ss_running,"wg_running":wg_running,"proxy_running":proxy_running,"quic_running":quic_running,"issues":issues,"managed_failures":failures}});
        if let Some(cursor) = self.repo().processed_cursor().await? {
            body["cursor"] = cursor.into();
        }
        let _: managed::StatusRequest = serde_json::from_value(body.clone())?;
        let response = self
            .transport
            .http
            .post(self.transport.status_url())
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        if response.status() != reqwest::StatusCode::NO_CONTENT {
            return Err(anyhow!("status was not accepted"));
        }
        Ok(())
    }

    async fn drain_reports(&self, now: i64) -> Result<()> {
        for report in self.repo().claim_due_reports(now, 32).await? {
            let mut payload: Value = serde_json::from_slice(&report.payload)?;
            for outcome in payload["outcomes"]
                .as_array_mut()
                .context("missing durable outcomes")?
            {
                if let Some(code) = outcome.get("code") {
                    let fixed: OutcomeCode = serde_json::from_value(code.clone())
                        .map_err(|_| anyhow!("unknown durable report code"))?;
                    outcome["code"] = serde_json::to_value(fixed)?;
                }
            }
            match self
                .transport
                .http
                .post(self.transport.report_url())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(report.payload.clone())
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
            {
                Ok(response) if response.status() == reqwest::StatusCode::NO_CONTENT => {
                    self.repo().mark_report_delivered(&report).await?
                }
                _ => {
                    self.repo().reschedule_report(&report, now).await?;
                }
            }
        }
        Ok(())
    }
}

fn outcome_value(item: &WorkItem, outcome: &Outcome) -> Result<Value> {
    let result = match outcome.result {
        OutcomeResult::Completed => "completed",
        OutcomeResult::Rejected => "rejected",
        OutcomeResult::RuntimeFailure => "runtime_failure",
    };
    let mut value = json!({"section":item.section,"result":result});
    for (key, field) in [
        ("user_id", &item.user_id),
        ("rule_id", &item.rule_id),
        ("content_digest", &outcome.content_digest),
    ] {
        if let Some(field) = field {
            value[key] = field.clone().into();
        }
    }
    if let Some(code) = &outcome.code {
        let fixed: OutcomeCode = serde_json::from_value(Value::String(code.clone()))
            .map_err(|_| anyhow!("unknown durable outcome code"))?;
        value["code"] = serde_json::to_value(fixed)?;
    }
    Ok(value)
}

fn initial_settings(config: &ProxyConfig) -> Value {
    json!({"domain":config.http.domain,"wg_subnet":if config.wireguard.subnet.is_empty() { None } else { Some(&config.wireguard.subnet) },
        "dns":{"enabled":config.dns.enabled,"primary_upstreams":config.dns.primary_upstreams.iter().map(|upstream| json!({"url":upstream.url,"tls_insecure":upstream.tls_insecure})).collect::<Vec<_>>(),"secondary_upstreams":config.dns.secondary_upstreams.iter().map(|upstream| json!({"url":upstream.url,"tls_insecure":upstream.tls_insecure})).collect::<Vec<_>>(),"query_timeout_ms":config.dns.query_timeout_ms},
        "split_tunnel":{"enabled":config.split_tunnel.enabled,"source":config.split_tunnel.source,"refresh_interval_secs":config.split_tunnel.refresh_interval_secs,"mark_outbound_proxies":config.split_tunnel.mark_outbound_proxies,"mark_cn":config.split_tunnel.mark_cn,"mark_default":config.split_tunnel.mark_default},
        "quic":{"enabled":config.obfuscation.enabled,"mode":config.obfuscation.mode,"max_conns":config.obfuscation.max_conns,"idle_timeout_secs":config.obfuscation.idle_timeout_secs,"max_streams_per_conn":config.obfuscation.max_streams_per_conn,"hello_rate_per_ip_per_min":config.obfuscation.hello_rate_per_ip_per_min,"hello_rate_global_per_min":config.obfuscation.hello_rate_global_per_min}})
}

pub fn spawn(
    pool: Pool,
    source: ServiceSource,
    identity: crate::enroll::Identity,
    projectors: Projectors,
    iptables: Option<Arc<dyn IptablesManager>>,
    ss: Option<SsDriver>,
    wg: Option<WgDriver>,
) -> Result<JoinHandle<()>> {
    let config_interval =
        Duration::from_secs(source.config.control.interval_secs.max(MIN_INTERVAL_SECS));
    let status_interval = Duration::from_secs(
        source
            .config
            .control
            .status_interval_secs
            .max(MIN_INTERVAL_SECS),
    );
    let client = ControlClient::new(pool, source, identity, projectors, iptables, ss, wg)?;
    Ok(tokio::spawn(async move {
        let (wakes, notifications) = tokio::sync::watch::channel(events::Wake::default());
        let config_loop = client.config_loop(config_interval, notifications);
        let events_loop = client.transport.events(wakes);
        let status_loop = async {
            let mut tick = tokio::time::interval(status_interval);
            loop {
                tick.tick().await;
                if let Err(error) = client.status().await {
                    tracing::warn!(%error, "managed status delivery failed");
                }
            }
        };
        let reports_loop = async {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if let Err(error) = client.drain_reports(chrono::Utc::now().timestamp()).await {
                    tracing::warn!(%error, "managed report delivery failed");
                }
            }
        };
        tokio::join!(config_loop, events_loop, status_loop, reports_loop);
    }))
}
struct Client {
    http: reqwest::Client,
    events_http: reqwest::Client,
    base_url: String,
    node_id: String,
}

fn build_client(cfg: &ControlConfig, identity: &crate::enroll::Identity) -> Result<Client> {
    // reqwest's `rustls-tls-...-no-provider` features expect the caller
    // to have installed a default rustls crypto provider before the
    // client builds its TLS config. `main.rs` does this once at startup
    // for the production path; calling here is idempotent and keeps
    // `build_client` self-contained for unit tests.
    crate::tls::install_default_crypto_provider();

    let url = crate::enroll::control_url(cfg)?;
    if url != identity.center_url {
        return Err(anyhow!(
            "enrolled center does not match configured control URL"
        ));
    }
    let node_id = identity.node_id.clone();

    let mut headers = HeaderMap::new();
    let mut auth = HeaderValue::try_from(format!("Bearer {}", identity.bearer))
        .map_err(|_| anyhow!("enrolled bearer contains invalid header bytes"))?;
    auth.set_sensitive(true);
    headers.insert(AUTHORIZATION, auth);
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        USER_AGENT,
        HeaderValue::try_from(format!("nsp/{VERSION} (control-poller)"))
            .unwrap_or_else(|_| HeaderValue::from_static("nsp/control-poller")),
    );

    let events_http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers.clone())
        .build()
        .context("build event client")?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers)
        .build()
        .context("build reqwest client")?;
    Ok(Client {
        http,
        events_http,
        base_url: url,
        node_id,
    })
}

impl Client {
    fn config_url(&self) -> String {
        format!("{}/api/v1/nodes/{}/config", self.base_url, self.node_id)
    }
    fn status_url(&self) -> String {
        format!("{}/api/v1/nodes/{}/status", self.base_url, self.node_id)
    }
    fn report_url(&self) -> String {
        format!("{}/api/v1/nodes/{}/report", self.base_url, self.node_id)
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn changed_cursor_survives_processed_duplicate_in_one_chunk() {
        let f = Fixture::new(vec![]).await;
        assert_eq!(f.center.state.configs.lock().unwrap().len(), 0);
        f.client().pull().await.unwrap();
        assert_eq!(f.center.state.configs.lock().unwrap().len(), 1);
        let _running = RunningControl(start_control(&f, 60));
        until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
        settled_count(&f).await;

        // A real single notification is the positive control for stream delivery.
        f.center.state.script.lock().unwrap().push(
            json!({"kind":"delta", "cursor":"already-processed", "upsert":[user("positive-control")]}),
        );
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"already-processed\"}\n\n",
        );
        processed(&f, "already-processed").await;
        assert!(f
            .client()
            .repo()
            .desired_user("positive-control")
            .await
            .unwrap()
            .is_some());
        let before = settled_count(&f).await;

        f.center.state.script.lock().unwrap().push(
            json!({"kind":"delta", "cursor":"pending-change", "upsert":[user("pending-user")]}),
        );
        // The equal announcement must be ignored without erasing the differing wake.
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"pending-change\"}\n\nevent: config_changed\ndata: {\"cursor\":\"already-processed\"}\n\n",
        );
        let delivered = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if f.client()
                    .repo()
                    .processed_cursor()
                    .await
                    .unwrap()
                    .as_deref()
                    == Some("pending-change")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let cursor = f.client().repo().processed_cursor().await.unwrap();
        let after = f.center.state.configs.lock().unwrap().len();
        assert!(
            delivered.is_ok(),
            "a processed duplicate erased the pending change: cursor={cursor:?}, fetches before={before}, after={after}",
        );
        assert!(f
            .client()
            .repo()
            .desired_user("pending-user")
            .await
            .unwrap()
            .is_some());
        assert_eq!(after, before + 1);
    }

    #[tokio::test]
    async fn inflight_change_survives_returned_cursor_duplicate_in_one_chunk() {
        use std::sync::atomic::Ordering::SeqCst;

        let f = Fixture::new(vec![
            json!({"kind":"delta", "cursor":"initially-processed", "upsert":[user("initial-control")]}),
        ])
        .await;
        f.client().pull().await.unwrap();
        assert_eq!(f.center.state.configs.lock().unwrap().len(), 1);
        assert_eq!(
            f.client()
                .repo()
                .processed_cursor()
                .await
                .unwrap()
                .as_deref(),
            Some("initially-processed")
        );

        let client = Arc::new(f.client());
        let (wakes, notifications) = tokio::sync::watch::channel(events::Wake::default());
        let mut witness = notifications.clone();
        let loop_client = client.clone();
        let _config = RunningControl(tokio::spawn(async move {
            loop_client
                .config_loop(Duration::from_secs(60), notifications)
                .await;
        }));
        let stream_client = client.clone();
        let _stream = RunningControl(tokio::spawn(async move {
            stream_client.transport.events(wakes).await;
        }));
        until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
        let before = settled_count(&f).await;

        f.center.state.script.lock().unwrap().push(
            json!({"kind":"delta", "cursor":"fetch-result", "upsert":[user("first-inflight")]}),
        );
        f.center.state.hold_config.store(true, SeqCst);
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"fetch-result\"}\n\n",
        );
        tokio::time::timeout(
            Duration::from_secs(4),
            f.center.state.config_entered.notified(),
        )
        .await
        .unwrap();
        assert_eq!(f.center.state.configs.lock().unwrap().len(), before + 1);

        f.center.state.script.lock().unwrap().push(
            json!({"kind":"delta", "cursor":"during-pending", "upsert":[user("second-inflight")]}),
        );
        let consumed = witness.borrow_and_update().announcements;
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"during-pending\"}\n\nevent: config_changed\ndata: {\"cursor\":\"fetch-result\"}\n\n",
        );
        // Observe actual stream consumption before releasing the authoritative response.
        until(async || {
            witness.has_changed().unwrap()
                && witness.borrow().announcements.wrapping_sub(consumed) == 2
        })
        .await;
        f.center.state.config_release.notify_one();
        processed(&f, "fetch-result").await;
        assert!(f
            .client()
            .repo()
            .desired_user("first-inflight")
            .await
            .unwrap()
            .is_some());
        let delivered = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if f.client()
                    .repo()
                    .processed_cursor()
                    .await
                    .unwrap()
                    .as_deref()
                    == Some("during-pending")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let cursor = f.client().repo().processed_cursor().await.unwrap();
        let after = f.center.state.configs.lock().unwrap().len();
        assert!(
            delivered.is_ok(),
            "an in-flight pending change was erased by a duplicate: cursor={cursor:?}, fetches before={before}, after={after}",
        );
        assert_eq!(after, before + 2);
        assert!(f
            .client()
            .repo()
            .desired_user("second-inflight")
            .await
            .unwrap()
            .is_some());
    }
    #[test]
    fn redirect_witness_initializes_tls_without_prior_test_execution() {
        node_sse_recovery_cross_origin_redirect_forwards_no_bearer();
    }
    #[tokio::test]
    async fn control_full_can_transfer_explicit_credential_from_omitted_identity() {
        let mut previous = user("z-previous");
        previous["ss"] = json!({"psk":B64.encode([37; 16])});
        let mut next = user("a-next");
        next["ss"] = previous["ss"].clone();
        let f = Fixture::new(vec![
            full("initial-owner", vec![previous]),
            full("replacement-owner", vec![next]),
        ])
        .await;
        let client = f.client();
        client.pull().await.unwrap();
        assert!(client
            .repo()
            .desired_user("z-previous")
            .await
            .unwrap()
            .is_some());
        client.pull().await.unwrap();
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("replacement-owner")
        );
        assert!(client
            .repo()
            .desired_user("z-previous")
            .await
            .unwrap()
            .is_none());
        assert!(client.repo().desired_user("a-next").await.unwrap().is_some(), "the valid final full set has one credential owner; an omitted old owner must not cause rejection of the new assignment");
    }

    #[tokio::test]
    async fn control_empty_full_resolves_failure_for_never_installed_identity() {
        let mut rejected = user("never-installed");
        rejected["ss"] = json!({"psk":"invalid-key"});
        let f = Fixture::new(vec![
            full("rejected", vec![rejected]),
            full("removed", vec![]),
        ])
        .await;
        let client = f.client();
        client.pull().await.unwrap();
        assert!(UsersRepo::new(&f.pool)
            .get("never-installed")
            .await
            .unwrap()
            .is_none());
        assert!(client
            .repo()
            .unresolved_failures()
            .await
            .unwrap()
            .iter()
            .any(|failure| failure.user_id.as_deref() == Some("never-installed")));
        client.pull().await.unwrap();
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("removed")
        );
        client.status().await.unwrap();
        let status = f
            .center
            .state
            .statuses
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert!(status["runtime"]["managed_failures"].as_array().unwrap().iter().all(|failure| failure["user_id"] != "never-installed"), "full replacement removed the rejected assignment, so its failure must be resolved by a completed deletion outcome");
    }

    #[tokio::test]
    async fn control_settings_digest_uses_accepted_intent_during_runtime_failure() {
        let mut settings = crate::managed_policy::tests::settings();
        settings["quic"]["enabled"] = true.into();
        let expected = managed::hash_settings(&settings).unwrap();
        let f = Fixture::new(vec![
            json!({"kind":"delta", "cursor":"settings-pending", "settings":settings}),
        ])
        .await;
        let client = f.client();
        client.pull().await.unwrap();
        assert!(client
            .repo()
            .unresolved_failures()
            .await
            .unwrap()
            .iter()
            .any(|failure| failure.section == "settings"
                && failure.result == OutcomeResult::RuntimeFailure));
        assert_eq!(
            client
                .repo()
                .desired_policy("settings")
                .await
                .unwrap()
                .unwrap()
                .1,
            expected
        );
        client.pull().await.unwrap();
        let request = f
            .center
            .state
            .configs
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(request["state"]["settings_hash"], expected, "the config digest describes persisted desired policy even while runtime convergence is pending");
    }

    #[tokio::test]
    async fn control_firewall_digest_uses_accepted_intent_without_available_manager() {
        let rules = json!([{"id":"accepted-rule", "priority":1, "table":"filter", "chain":"INPUT", "spec":"-p tcp --dport 18080 -j ACCEPT", "comment":null}]);
        let expected = managed::hash_firewall(&rules).unwrap();
        let f = Fixture::new(vec![
            json!({"kind":"delta", "cursor":"firewall-pending", "firewall":rules}),
        ])
        .await;
        let client = f.client();
        client.pull().await.unwrap();
        assert!(client
            .repo()
            .unresolved_failures()
            .await
            .unwrap()
            .iter()
            .any(|failure| failure.section == "firewall"
                && failure.result == OutcomeResult::RuntimeFailure));
        assert_eq!(
            client
                .repo()
                .desired_policy("firewall")
                .await
                .unwrap()
                .unwrap()
                .1,
            expected
        );
        client.pull().await.unwrap();
        let request = f
            .center
            .state
            .configs
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(
            request["state"]["firewall_hash"], expected,
            "firewall intent survives missing runtime support and must determine the config digest"
        );
    }

    #[tokio::test]
    async fn control_delivery_redirect_keeps_correlated_outcome_pending() {
        let f = Fixture::new(vec![]).await;
        let mut client = f.client();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        client.transport.base_url = format!("http://{}", listener.local_addr().unwrap());
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = attempts.clone();
        let response_status = Arc::new(Mutex::new(StatusCode::SERVICE_UNAVAILABLE));
        let response = response_status.clone();
        let bodies = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let captured = bodies.clone();
        let app = Router::new().route(
            "/api/v1/nodes/node-test/report",
            post(move |body: axum::body::Bytes| {
                let observed = observed.clone();
                let response = response.clone();
                let captured = captured.clone();
                async move {
                    captured.lock().unwrap().push(body.to_vec());
                    observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    *response.lock().unwrap()
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let now = chrono::Utc::now().timestamp();
        client.repo().enqueue_report(
        &serde_json::to_vec_pretty(&json!({"cursor":"delivery", "outcomes":[{"section":"user", "user_id":"alice", "result":"completed"}]})).unwrap(),
        now,
    ).await.unwrap();
        client.drain_reports(now).await.unwrap();
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        let unavailable = client
            .repo()
            .claim_due_reports(now + 120, 32)
            .await
            .unwrap();
        assert_eq!(
            unavailable.len(),
            1,
            "a genuine service failure preserves the queued report"
        );
        *response_status.lock().unwrap() = StatusCode::FOUND;
        client.drain_reports(now + 240).await.unwrap();
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
        let pending = client
            .repo()
            .claim_due_reports(now + 360, 32)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1, "a 302 response did not accept the report; its durable payload must remain available for retry");
        assert_eq!(pending[0].payload, unavailable[0].payload);
        let mut restarted = f.client();
        restarted.transport.base_url = client.transport.base_url.clone();
        *response_status.lock().unwrap() = StatusCode::OK;
        restarted.drain_reports(now + 480).await.unwrap();
        assert_eq!(
            restarted
                .repo()
                .claim_due_reports(now + 600, 32)
                .await
                .unwrap()
                .len(),
            1
        );
        *response_status.lock().unwrap() = StatusCode::NO_CONTENT;
        restarted.drain_reports(now + 720).await.unwrap();
        assert!(restarted
            .repo()
            .claim_due_reports(now + 840, 32)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            bodies.lock().unwrap().as_slice(),
            &[
                unavailable[0].payload.clone(),
                unavailable[0].payload.clone(),
                unavailable[0].payload.clone(),
                unavailable[0].payload.clone()
            ]
        );
        server.abort();
    }

    #[tokio::test]
    async fn control_hashes_preserve_initial_policy_before_accepted_intent() {
        let f = Fixture::new(vec![]).await;
        let client = f.client();
        assert!(client
            .repo()
            .desired_policy("settings")
            .await
            .unwrap()
            .is_none());
        assert!(client
            .repo()
            .desired_policy("firewall")
            .await
            .unwrap()
            .is_none());
        let hashes = client.hashes().await.unwrap();
        assert_eq!(
            hashes["settings_hash"],
            managed::hash_settings(&initial_settings(&client.source.config)).unwrap()
        );
        assert_eq!(
            hashes["firewall_hash"],
            managed::hash_firewall(&json!([])).unwrap()
        );
    }

    #[tokio::test]
    async fn control_full_resolves_only_omitted_user_failures() {
        let mut removed = user("removed-rejection");
        removed["ss"] = json!({"psk":"invalid"});
        let mut retained = user("retained-rejection");
        retained["ss"] = json!({"psk":"invalid"});
        let mut initial = full("failed", vec![removed, retained.clone()]);
        initial["settings"]["quic"]["enabled"] = true.into();
        let mut replacement = full("replaced", vec![retained]);
        replacement["settings"]["quic"]["enabled"] = true.into();
        let f = Fixture::new(vec![initial, replacement]).await;
        let client = f.client();
        client.pull().await.unwrap();
        client.pull().await.unwrap();
        let failures = client.repo().unresolved_failures().await.unwrap();
        assert!(failures
            .iter()
            .all(|failure| failure.user_id.as_deref() != Some("removed-rejection")));
        assert!(failures
            .iter()
            .any(|failure| failure.user_id.as_deref() == Some("retained-rejection")));
        assert!(failures.iter().any(|failure| failure.section == "settings"
            && failure.result == OutcomeResult::RuntimeFailure));
        let outcome: (String, String) = sqlx::query_as("SELECT result,cursor FROM managed_outcomes WHERE section='user' AND user_id='removed-rejection'")
            .fetch_one(&f.pool).await.unwrap();
        assert_eq!(outcome, ("completed".into(), "replaced".into()));
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("replaced")
        );
    }

    #[tokio::test]
    async fn control_status_requires_the_contract_acceptance_response() {
        let f = Fixture::new(vec![]).await;
        let mut client = f.client();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        client.transport.base_url = format!("http://{}", listener.local_addr().unwrap());
        let code = Arc::new(Mutex::new(StatusCode::FOUND));
        let response = code.clone();
        let app = Router::new().route(
            "/api/v1/nodes/node-test/status",
            post(move || {
                let response = response.clone();
                async move { *response.lock().unwrap() }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for rejected in [
            StatusCode::FOUND,
            StatusCode::OK,
            StatusCode::ACCEPTED,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            *code.lock().unwrap() = rejected;
            assert!(client.status().await.is_err());
        }
        *code.lock().unwrap() = StatusCode::NO_CONTENT;
        client.status().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn control_delta_releases_all_owned_grants_before_reassignment() {
        let f = Fixture::new(vec![]).await;
        f.runtime
            .projector
            .set_addresses("10.66.66.0/24".into(), vec!["10.66.66.1".parse().unwrap()])
            .await;
        let client = f.client();
        let mut previous = user("z-owner");
        previous["ss"] = json!({"psk":B64.encode([41;16]),"port":23001,"rate_kbps":0});
        previous["proxy"] = json!({"username":"transferred-login","password":"synthetic-password"});
        previous["wg_peers"] = json!([{"id":"transferred-peer","label":"client","public_key":B64.encode([43;32]),"psk":B64.encode([47;32]),"allowed_ip":"10.66.66.3","rate_kbps":0,"tunnel":{"psk":B64.encode([53;32])}}]);
        client
            .receive(
                ConfigEnvelope::parse(
                    json!({"kind":"delta","cursor":"owned","upsert":[previous.clone()]}),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        client.resume().await.unwrap();
        assert!(client
            .repo()
            .desired_user("z-owner")
            .await
            .unwrap()
            .is_some());
        let mut next = previous;
        next["id"] = "a-owner".into();
        next["name"] = "a-owner".into();
        client.receive(ConfigEnvelope::parse(json!({"kind":"delta","cursor":"transferred","upsert":[next],"delete":["z-owner"]})).unwrap()).await.unwrap();
        // A fresh client resumes the committed removal and assignment work.
        f.client().resume().await.unwrap();
        assert!(client
            .repo()
            .desired_user("z-owner")
            .await
            .unwrap()
            .is_none());
        assert!(client
            .repo()
            .desired_user("a-owner")
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("transferred")
        );
        let order: Vec<(String,)> = sqlx::query_as("SELECT user_id FROM managed_outcomes WHERE section='user' AND cursor='transferred' ORDER BY sequence")
            .fetch_all(&f.pool).await.unwrap();
        assert_eq!(order, vec![("z-owner".into(),), ("a-owner".into(),)]);
    }

    use super::*;
    use axum::{
        extract::State,
        http::{HeaderMap as AxumHeaders, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use nsp_core::crypto::MasterKey;
    use std::sync::Mutex;

    #[derive(Default)]
    struct CenterState {
        script: Mutex<Vec<Value>>,
        configs: Mutex<Vec<Value>>,
        statuses: Mutex<Vec<Value>>,
        reports: Mutex<Vec<Value>>,
        reject_report: std::sync::atomic::AtomicBool,
        reject_section: Mutex<Option<String>>,
        event_clients: Mutex<
            Vec<tokio::sync::mpsc::UnboundedSender<Result<axum::body::Bytes, std::io::Error>>>,
        >,
        event_status: Mutex<Option<StatusCode>>,
        event_redirect: Mutex<Option<String>>,
        connections: std::sync::atomic::AtomicUsize,
        hold_config: std::sync::atomic::AtomicBool,
        config_entered: tokio::sync::Notify,
        config_release: tokio::sync::Notify,
        active_configs: std::sync::atomic::AtomicUsize,
        overlapping_configs: std::sync::atomic::AtomicBool,
        processing_pool: Mutex<Option<Pool>>,
        fetch_times: Mutex<Vec<tokio::time::Instant>>,
    }
    struct Center {
        state: Arc<CenterState>,
        url: String,
        task: JoinHandle<()>,
    }
    impl Drop for Center {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    async fn config(
        State(state): State<Arc<CenterState>>,
        headers: AxumHeaders,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        assert_eq!(headers["authorization"], "Bearer synthetic-bearer");
        let _: managed::ConfigRequest = serde_json::from_value(body.clone()).unwrap();
        state.configs.lock().unwrap().push(body);
        state
            .fetch_times
            .lock()
            .unwrap()
            .push(tokio::time::Instant::now());
        let response = {
            let mut script = state.script.lock().unwrap();
            if script.is_empty() {
                json!({"kind":"noop"})
            } else {
                script.remove(0)
            }
        };
        let processing_pool = state.processing_pool.lock().unwrap().clone();
        if let Some(pool) = processing_pool {
            let (pending,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM managed_config_work WHERE completed=0")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            if pending != 0 {
                state
                    .overlapping_configs
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        if state
            .active_configs
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            != 0
        {
            state
                .overlapping_configs
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if state
            .hold_config
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            state.config_entered.notify_one();
            state.config_release.notified().await;
        }
        state
            .active_configs
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        Json(response)
    }
    async fn events(
        State(state): State<Arc<CenterState>>,
        headers: AxumHeaders,
    ) -> axum::response::Response {
        assert_eq!(headers["authorization"], "Bearer synthetic-bearer");
        state
            .connections
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(location) = state.event_redirect.lock().unwrap().clone() {
            return axum::response::Response::builder()
                .status(302)
                .header("location", location)
                .body(axum::body::Body::empty())
                .unwrap();
        }
        if let Some(status) = *state.event_status.lock().unwrap() {
            return axum::response::Response::builder()
                .status(status)
                .body(axum::body::Body::empty())
                .unwrap();
        }
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        state.event_clients.lock().unwrap().push(tx);
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|chunk| (chunk, rx))
        });
        axum::response::Response::builder()
            .header("content-type", "text/event-stream")
            .body(axum::body::Body::from_stream(stream))
            .unwrap()
    }

    async fn status(State(state): State<Arc<CenterState>>, Json(body): Json<Value>) -> StatusCode {
        let _: managed::StatusRequest = serde_json::from_value(body.clone()).unwrap();
        state.statuses.lock().unwrap().push(body);
        StatusCode::NO_CONTENT
    }
    async fn report(State(state): State<Arc<CenterState>>, Json(body): Json<Value>) -> StatusCode {
        let _: managed::ReportRequest = serde_json::from_value(body.clone()).unwrap();
        state.reports.lock().unwrap().push(body.clone());
        let selected = state
            .reject_section
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(|section| {
                body["outcomes"].as_array().unwrap().iter().any(|outcome| {
                    outcome["section"].as_str() == Some(section) && outcome["result"] != "completed"
                })
            });
        if selected
            && state
                .reject_report
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::NO_CONTENT
        }
    }
    impl Center {
        async fn new(script: Vec<Value>) -> Self {
            let state = Arc::new(CenterState {
                script: Mutex::new(script),
                ..Default::default()
            });
            let app = Router::new()
                .route("/api/v1/nodes/node-test/events", get(events))
                .route("/api/v1/nodes/node-test/config", post(config))
                .route("/api/v1/nodes/node-test/status", post(status))
                .route("/api/v1/nodes/node-test/report", post(report))
                .with_state(state.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            Self { state, url, task }
        }
    }
    struct Fixture {
        _dir: tempfile::TempDir,
        pool: Pool,
        master: Arc<MasterKey>,
        center: Center,
        runtime: crate::managed_users::ManagedRuntime,
        policy: Arc<crate::managed_policy::ManagedPolicy>,
    }
    impl Fixture {
        async fn new(script: Vec<Value>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pool = nsp_db::open(&dir.path().join("control.sqlite"))
                .await
                .unwrap();
            let master = Arc::new(MasterKey::generate());
            let center = Center::new(script).await;
            *center.state.processing_pool.lock().unwrap() = Some(pool.clone());
            let service = json!({"public_host":"127.0.0.1","capabilities":[]});
            let runtime = crate::managed_users::start(
                pool.clone(),
                master.clone(),
                None,
                None,
                None,
                &service,
            )
            .await
            .unwrap();
            let policy = crate::managed_policy::start(
                true,
                pool.clone(),
                ProxyConfig::default(),
                None,
                None,
                None,
                None,
                None,
                None,
                &service,
            )
            .unwrap()
            .unwrap()
            .projector;
            Self {
                _dir: dir,
                pool,
                master,
                center,
                runtime,
                policy,
            }
        }
        fn client(&self) -> ControlClient {
            let mut config = ProxyConfig::default();
            config.http.listen = "127.0.0.1:8443".parse().unwrap();
            config.control.enabled = true;
            config.control.allow_insecure_http = true;
            config.control.url = Some(self.center.url.clone());
            ControlClient::new(
                self.pool.clone(),
                ServiceSource {
                    config,
                    quic_pin: None,
                },
                crate::enroll::Identity {
                    node_id: "node-test".into(),
                    center_url: self.center.url.clone(),
                    bearer: "synthetic-bearer".into(),
                },
                Projectors {
                    key: self.master.data_key(),
                    users: self.runtime.projector.clone(),
                    policy: self.policy.clone(),
                    proxy: None,
                },
                None,
                None,
                None,
            )
            .unwrap()
        }
    }
    fn start_control(f: &Fixture, interval_secs: u64) -> JoinHandle<()> {
        let mut client = f.client();
        client.source.config.control.interval_secs = interval_secs;
        spawn(
            client.pool,
            client.source,
            crate::enroll::Identity {
                node_id: "node-test".into(),
                center_url: f.center.url.clone(),
                bearer: "synthetic-bearer".into(),
            },
            client.projectors,
            None,
            None,
            None,
        )
        .unwrap()
    }

    async fn until(mut predicate: impl AsyncFnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(4), async {
            while !predicate().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("condition was not reached");
    }

    fn send_frame(f: &Fixture, bytes: &[u8]) {
        let clients = f.center.state.event_clients.lock().unwrap();
        let sender = clients
            .iter()
            .rev()
            .find(|sender| !sender.is_closed())
            .expect("live stream");
        sender
            .send(Ok(axum::body::Bytes::copy_from_slice(bytes)))
            .unwrap();
    }

    async fn processed(f: &Fixture, cursor: &str) {
        until(async || {
            f.client()
                .repo()
                .processed_cursor()
                .await
                .unwrap()
                .as_deref()
                == Some(cursor)
        })
        .await;
    }

    struct RunningControl(JoinHandle<()>);
    impl Drop for RunningControl {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    #[tokio::test]
    async fn node_sse_delivery_fragmented_multiline_wakes_long_periodic_loop() {
        let f = Fixture::new(vec![]).await;
        // Calibrate the request counter through one independently invoked real pull.
        assert_eq!(f.center.state.configs.lock().unwrap().len(), 0);
        f.client().pull().await.unwrap();
        assert_eq!(f.center.state.configs.lock().unwrap().len(), 1);
        let _running = RunningControl(start_control(&f, 60));
        until(async || f.center.state.configs.lock().unwrap().len() >= 2).await;
        until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
        settled_count(&f).await;
        f.center
            .state
            .script
            .lock()
            .unwrap()
            .push(json!({"kind":"delta", "cursor":"fragmented", "upsert":[user("stream-user")]}));
        until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
        for chunk in [
            b": comment\r\neve".as_slice(),
            b"nt: config_changed\r\ndata: {\r\ndata: \"cursor\":\"fragmented\"}\r\n\r\n",
        ] {
            send_frame(&f, chunk);
        }
        processed(&f, "fragmented").await;
        assert!(f
            .client()
            .repo()
            .desired_user("stream-user")
            .await
            .unwrap()
            .is_some());
    }

    async fn settled_count(f: &Fixture) -> usize {
        tokio::time::sleep(Duration::from_millis(600)).await;
        let count = f.center.state.configs.lock().unwrap().len();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(f.center.state.configs.lock().unwrap().len(), count);
        count
    }

    #[tokio::test]
    async fn node_sse_delivery_equal_cursor_bursts_and_inflight_notification() {
        use std::sync::atomic::Ordering::SeqCst;
        let f = Fixture::new(vec![]).await;
        let anchor = tokio::time::Instant::now();
        let known = anchor + Duration::from_secs(1);
        assert_eq!(known.duration_since(anchor), Duration::from_secs(1));
        assert_eq!(known.duration_since(anchor), Duration::from_secs(1));
        assert_eq!(f.center.state.configs.lock().unwrap().len(), 0);
        f.client().pull().await.unwrap();
        assert_eq!(f.center.state.configs.lock().unwrap().len(), 1);
        let _running = RunningControl(start_control(&f, 60));
        until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
        f.center
            .state
            .script
            .lock()
            .unwrap()
            .push(json!({"kind":"delta","cursor":"same","upsert":[user("same-user")]}));
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"same\"}\n\n",
        );
        processed(&f, "same").await;
        let baseline = settled_count(&f).await;
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"same\"}\n\n",
        );
        assert_eq!(
            settled_count(&f).await,
            baseline,
            "equal processed cursor must not fetch"
        );
        f.center
            .state
            .script
            .lock()
            .unwrap()
            .push(json!({"kind":"delta","cursor":"burst-19","upsert":[user("burst-user")]}));
        let burst: String = (0..20)
            .map(|i| format!("event: config_changed\ndata: {{\"cursor\":\"burst-{i}\"}}\n\n"))
            .collect();
        send_frame(&f, burst.as_bytes());
        processed(&f, "burst-19").await;
        let after_burst = settled_count(&f).await;
        assert!(
            after_burst - baseline <= 2,
            "a burst must coalesce into at most two pulls"
        );
        f.center
            .state
            .script
            .lock()
            .unwrap()
            .push(json!({"kind":"delta","cursor":"inflight","upsert":[user("inflight-user")]}));
        f.center.state.hold_config.store(true, SeqCst);
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"inflight\"}\n\n",
        );
        tokio::time::timeout(
            Duration::from_secs(4),
            f.center.state.config_entered.notified(),
        )
        .await
        .unwrap();
        assert_eq!(
            f.center.state.configs.lock().unwrap().len(),
            after_burst + 1
        );
        f.center.state.script.lock().unwrap().push(
            json!({"kind":"delta","cursor":"during-fetch","upsert":[user("after-inflight")]}),
        );
        send_frame(&f, b"event: config_changed\ndata: {\"cursor\":\"during-fetch\"}\n\nevent: config_changed\ndata: {\"cursor\":\"during-fetch\"}\n\n");
        // Hold the response open while the stream delivers the notification.
        tokio::time::sleep(Duration::from_millis(50)).await;
        f.center.state.config_release.notify_one();
        processed(&f, "during-fetch").await;
        assert_eq!(
            settled_count(&f).await,
            after_burst + 2,
            "in-flight notification needs exactly one further fetch"
        );
        let times = f.center.state.fetch_times.lock().unwrap();
        for pair in times[baseline..].windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(250));
            assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(250));
        }
        assert!(
            !f.center.state.overlapping_configs.load(SeqCst),
            "no fetch may overlap another fetch or unfinished application"
        );
    }

    #[tokio::test]
    async fn node_sse_delivery_protocol_error_closes_without_applying_cursor() {
        use std::sync::atomic::Ordering::SeqCst;
        for invalid in [
            b"event: config_changed\ndata: {\"cursor\":\"bad\",\"extra\":1}\n\n".to_vec(),
            vec![b'x'; 4097],
        ] {
            let f = Fixture::new(vec![]).await;
            let _running = RunningControl(start_control(&f, 60));
            until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
            let baseline = settled_count(&f).await;
            f.center
                .state
                .script
                .lock()
                .unwrap()
                .push(json!({"kind":"delta", "cursor":"bad", "upsert":[user("not-announced")]}));
            *f.center.state.event_status.lock().unwrap() = Some(StatusCode::SERVICE_UNAVAILABLE);
            send_frame(&f, &invalid);
            until(async || {
                f.center
                    .state
                    .event_clients
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|sender| sender.is_closed())
            })
            .await;
            assert_eq!(f.client().repo().processed_cursor().await.unwrap(), None);
            until(async || f.center.state.connections.load(SeqCst) >= 2).await;
            assert_eq!(
                settled_count(&f).await,
                baseline,
                "a rejected frame must not wake a fetch"
            );
            assert_eq!(f.client().repo().processed_cursor().await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn node_sse_recovery_drop_reconnects_and_fetches_without_announcement() {
        use std::sync::atomic::Ordering::SeqCst;
        let f = Fixture::new(vec![
            json!({"kind":"delta","cursor":"known","upsert":[user("known-user") ]}),
        ])
        .await;
        let _running = RunningControl(start_control(&f, 60));
        until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
        processed(&f, "known").await;
        send_frame(
            &f,
            b"event: config_changed\ndata: {\"cursor\":\"known\"}\n\n",
        );
        settled_count(&f).await;
        f.center
            .state
            .script
            .lock()
            .unwrap()
            .push(json!({"kind":"delta","cursor":"missed","upsert":[user("missed-user")]}));
        f.center.state.event_clients.lock().unwrap().clear();
        processed(&f, "missed").await;
        assert!(f.center.state.connections.load(SeqCst) >= 2);
        assert!(f
            .client()
            .repo()
            .desired_user("missed-user")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn node_sse_recovery_periodic_pull_survives_stream_auth_failure() {
        use std::sync::atomic::Ordering::SeqCst;
        let f = Fixture::new(vec![]).await;
        // Persist an enrolled identity and compare every ownership-bearing column.
        sqlx::query("UPDATE managed_enrollment SET state='enrolled',node_id='node-test',center_url=?,sealed_bearer=? WHERE singleton=1")
            .bind(&f.center.url).bind(b"synthetic-sealed-identity".as_slice()).execute(&f.pool).await.unwrap();
        let identity: (String, String, String, Vec<u8>) = sqlx::query_as("SELECT state,node_id,center_url,sealed_bearer FROM managed_enrollment WHERE singleton=1").fetch_one(&f.pool).await.unwrap();
        assert_eq!(identity.0, "enrolled");
        *f.center.state.event_status.lock().unwrap() = Some(StatusCode::UNAUTHORIZED);
        let client = f.client();
        let (wakes, _) = tokio::sync::watch::channel(events::Wake::default());
        assert!(client
            .transport
            .read_events(&wakes)
            .await
            .unwrap_err()
            .to_string()
            .contains("authentication failure"));
        let _running = RunningControl(start_control(&f, 5));
        until(async || !f.center.state.configs.lock().unwrap().is_empty()).await;
        f.center
            .state
            .script
            .lock()
            .unwrap()
            .push(json!({"kind":"delta","cursor":"periodic","upsert":[user("periodic-user")]}));
        tokio::time::timeout(Duration::from_secs(8), async {
            while client.repo().processed_cursor().await.unwrap().as_deref() != Some("periodic") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(f.center.state.connections.load(SeqCst) >= 2);
        let after: (String, String, String, Vec<u8>) = sqlx::query_as("SELECT state,node_id,center_url,sealed_bearer FROM managed_enrollment WHERE singleton=1").fetch_one(&f.pool).await.unwrap();
        assert_eq!(
            after, identity,
            "authentication failure must preserve enrolled ownership and bearer"
        );
        assert!(client
            .repo()
            .desired_user("periodic-user")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn node_sse_recovery_cross_origin_redirect_forwards_no_bearer() {
        let f = Fixture::new(vec![]).await;
        let received = Arc::new(Mutex::new(Vec::<AxumHeaders>::new()));
        let witness = received.clone();
        let app = Router::new().route(
            "/target",
            get(move |headers: AxumHeaders| {
                let witness = witness.clone();
                async move {
                    witness.lock().unwrap().push(headers);
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/target", listener.local_addr().unwrap());
        let _server = RunningControl(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap()
        }));
        crate::tls::install_default_crypto_provider();
        // Calibrate the receiving endpoint by making one known unauthenticated request.
        reqwest::get(&location).await.unwrap();
        assert_eq!(received.lock().unwrap().len(), 1);
        assert!(!received.lock().unwrap()[0].contains_key("authorization"));
        received.lock().unwrap().clear();
        *f.center.state.event_redirect.lock().unwrap() = Some(location);
        let (wakes, _) = tokio::sync::watch::channel(events::Wake::default());
        assert!(f.client().transport.read_events(&wakes).await.is_err());
        assert!(
            received.lock().unwrap().is_empty(),
            "redirect target must never receive a request or bearer"
        );
    }

    fn user(id: &str) -> Value {
        json!({"id":id,"name":id,"note":null,"expires_at":null,"wg_peers":[]})
    }
    fn full(cursor: &str, users: Vec<Value>) -> Value {
        json!({"kind":"full","cursor":cursor,"users":users,"settings":crate::managed_policy::tests::settings(),"firewall":[]})
    }

    #[test]
    fn control_rejects_legacy_wire_response() {
        let old = json!({"cursor":"old","mode":"merge","users":[]});
        assert!(
            ConfigEnvelope::parse(old).is_err(),
            "legacy response must be rejected"
        );
    }
    #[test]
    fn control_strict_envelope_rejects_ambiguous_null_and_duplicate_identities() {
        for value in [
            json!({"kind":"reset","cursor":"x"}),
            json!({"kind":"noop","users":[]}),
            json!({"kind":"delta","cursor":"x"}),
            json!({"kind":"delta","cursor":"x","settings":null}),
            json!({"kind":"delta","cursor":"x","upsert":[user("a")],"delete":["a"]}),
            full("x", vec![user("a"), user("a")]),
        ] {
            assert!(ConfigEnvelope::parse(value).is_err());
        }
    }

    #[tokio::test]
    async fn control_noop_with_current_cursor_advances_processed_cursor() {
        let f = Fixture::new(vec![
            full("full", vec![user("kept")]),
            json!({"kind":"noop","cursor":"current"}),
            json!({"kind":"noop","cursor":"current"}),
            json!({"kind":"noop"}),
        ])
        .await;
        let client = f.client();
        client.pull().await.unwrap();
        let reports = client.repo().next_outcome_sequence().await.unwrap();

        // The center announces a new cursor for unchanged content.
        client.pull().await.unwrap();
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("current")
        );
        assert!(client.repo().incomplete().await.unwrap().is_empty());
        assert!(UsersRepo::new(&f.pool).get("kept").await.unwrap().is_some());
        // Nothing was applied, so no outcome sequence was consumed.
        assert_eq!(
            client.repo().next_outcome_sequence().await.unwrap(),
            reports + 1
        );
        // No outcome report follows, so a status tells the center at once.
        {
            let statuses = f.center.state.statuses.lock().unwrap();
            assert_eq!(statuses.len(), 1);
            assert_eq!(statuses[0]["cursor"], "current");
        }

        // The same cursor again and a bare no-op leave it in place.
        client.pull().await.unwrap();
        client.pull().await.unwrap();
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("current")
        );
        let configs = f.center.state.configs.lock().unwrap();
        assert_eq!(configs[1]["cursor"], "full");
        assert_eq!(configs[2]["cursor"], "current");
        assert_eq!(configs[3]["cursor"], "current");
    }

    #[tokio::test]
    async fn control_noop_cursor_without_processed_cursor_is_rejected() {
        let f = Fixture::new(vec![json!({"kind":"noop","cursor":"unexpected"})]).await;
        let client = f.client();

        assert!(client.pull().await.is_err());
        assert!(client.repo().processed_cursor().await.unwrap().is_none());
        assert!(client.repo().incomplete().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn control_receives_before_apply_and_advances_only_after_all_outcomes() {
        let f = Fixture::new(vec![]).await;
        let client = f.client();
        let cursor = "  opaque|\ncafé  ";
        client
            .receive(
                ConfigEnvelope::parse(full(cursor, vec![user("first"), user("last")])).unwrap(),
            )
            .await
            .unwrap();
        let work = client.repo().incomplete().await.unwrap();
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].items.len(), 4);
        assert!(UsersRepo::new(&f.pool)
            .get("first")
            .await
            .unwrap()
            .is_none());
        assert!(client.repo().processed_cursor().await.unwrap().is_none());
        assert!(client.repo().complete(work[0].id).await.is_err());
        client.resume().await.unwrap();
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some(cursor)
        );
        assert!(client.repo().incomplete().await.unwrap().is_empty());
        assert!(UsersRepo::new(&f.pool).get("last").await.unwrap().is_some());
        client.pull().await.unwrap();
        assert_eq!(f.center.state.configs.lock().unwrap()[0]["cursor"], cursor);
    }

    #[tokio::test]
    async fn control_restart_resumes_only_incomplete_items_and_outbox_retries() {
        let f = Fixture::new(vec![]).await;
        let client = f.client();
        client.receive(ConfigEnvelope::parse(json!({"kind":"delta","cursor":"restart","upsert":[user("finished"),user("unfinished")]})).unwrap()).await.unwrap();
        let work = client.repo().incomplete().await.unwrap().remove(0);
        let sequence = client.repo().next_outcome_sequence().await.unwrap();
        // A completed item whose runtime row is absent would be recreated if replayed.
        client
            .repo()
            .record_progress(
                work.id,
                &WorkItem::new("user", Some("finished"), None),
                &Outcome::new("completed", None, None),
                sequence,
            )
            .await
            .unwrap();
        drop(client);
        let restarted = f.client();
        restarted.pull().await.unwrap();
        assert!(UsersRepo::new(&f.pool)
            .get("finished")
            .await
            .unwrap()
            .is_none());
        assert!(UsersRepo::new(&f.pool)
            .get("unfinished")
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            f.center.state.configs.lock().unwrap()[0]["cursor"],
            "restart"
        );
        f.center
            .state
            .reject_report
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let now = chrono::Utc::now().timestamp();
        restarted.drain_reports(now).await.unwrap();
        let first = f.center.state.reports.lock().unwrap()[0].clone();
        drop(restarted);
        f.client().drain_reports(now + 30).await.unwrap();
        assert_eq!(
            *f.center.state.reports.lock().unwrap().last().unwrap(),
            first
        );
        assert!(f
            .client()
            .repo()
            .claim_due_reports(now + 90, 32)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn control_full_delta_failures_status_and_later_correction() {
        let mut bad = user("bad");
        bad["ss"] = json!({"psk":"synthetic_invalid"});
        let f = Fixture::new(vec![
            full("full", vec![user("before"), bad, user("after")]),
            json!({"kind":"delta","cursor":"delta","upsert":[user("bad")],"delete":["before"]}),
            json!({"kind":"reset"}),
            json!({"kind":"noop"}),
        ])
        .await;
        let client = f.client();
        client.pull().await.unwrap();
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("full")
        );
        assert!(UsersRepo::new(&f.pool)
            .get("after")
            .await
            .unwrap()
            .is_some());
        client.status().await.unwrap();
        let statuses = f.center.state.statuses.lock().unwrap().clone();
        let failures = statuses[0]["runtime"]["managed_failures"]
            .as_array()
            .unwrap();
        assert!(failures
            .iter()
            .any(|failure| failure["user_id"] == "bad" && failure["code"] == "invalid_user"));
        drop(statuses);
        client.pull().await.unwrap();
        assert!(UsersRepo::new(&f.pool)
            .get("before")
            .await
            .unwrap()
            .is_none());
        client.status().await.unwrap();
        assert!(
            !f.center.state.statuses.lock().unwrap()[1]["runtime"]["managed_failures"]
                .as_array()
                .unwrap()
                .iter()
                .any(|failure| failure["user_id"] == "bad")
        );
        client.pull().await.unwrap();
        assert!(client.repo().processed_cursor().await.unwrap().is_none());
        client.pull().await.unwrap();
        assert!(f.center.state.configs.lock().unwrap()[3]
            .get("cursor")
            .is_none());
    }

    #[tokio::test]
    async fn control_status_preserves_live_quic_before_first_policy() {
        let f = Fixture::new(vec![]).await;
        nsp_db::ManagedEnrollmentRepo::new(&f.pool)
            .transition(
                nsp_db::ManagedEnrollmentState::None,
                nsp_db::ManagedEnrollmentState::Pending,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let mut client = f.client();
        client.source.config.obfuscation.enabled = true;
        client.source.quic_pin = Some("ab".repeat(32));
        let before: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM managed_desired_policy")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        client.status().await.unwrap();
        let body = f.center.state.statuses.lock().unwrap()[0].clone();
        assert!(
            body["service"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("quic")),
            "status must retain the live gateway before the first policy"
        );
        assert_eq!(body["runtime"]["quic_running"], true);
        assert_eq!(body["service"]["quic_cert_pin"], "ab".repeat(32));
        let after: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM managed_desired_policy")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(before, after, "status must not write policy state");
        let mut policy = crate::managed_policy::tests::settings();
        policy["domain"] = "node.example.invalid".into();
        let policy: managed::ManagedSettings = serde_json::from_value(policy).unwrap();
        nsp_db::SettingsRepo::new(&f.pool)
            .save_effective_managed_policy(
                &policy,
                &client.source.config.dns,
                &client.source.config.split_tunnel,
            )
            .await
            .unwrap();
        client.status().await.unwrap();
        let body = f.center.state.statuses.lock().unwrap()[1].clone();
        assert!(
            !body["service"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("quic")),
            "a committed disable must refresh the descriptor"
        );
        assert_eq!(body["runtime"]["quic_running"], false);
    }

    #[tokio::test]
    async fn control_policy_failure_does_not_block_unconditional_pull_after_reset() {
        let mut snapshot = full("policy-failure", vec![]);
        snapshot["settings"]["dns"]["enabled"] = true.into();
        snapshot["settings"]["dns"]["primary_upstreams"] =
            json!([{"url":"udp://1.1.1.1:53","tls_insecure":false}]);
        let f = Fixture::new(vec![
            snapshot,
            json!({"kind":"reset"}),
            json!({"kind":"noop"}),
        ])
        .await;
        let client = f.client();
        client.pull().await.unwrap();
        assert!(client
            .repo()
            .unresolved_failures()
            .await
            .unwrap()
            .iter()
            .any(|failure| failure.section == "settings"
                && failure.result == OutcomeResult::RuntimeFailure));
        client.retry_policies().await.unwrap();
        client.pull().await.unwrap();
        assert!(client.repo().processed_cursor().await.unwrap().is_none());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_config_work")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        client
            .retry_policies()
            .await
            .expect("policy retry must allow the unconditional pull after reset");
        client.pull().await.unwrap();
        assert!(f
            .center
            .state
            .configs
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .get("cursor")
            .is_none());
        assert!(client.repo().processed_cursor().await.unwrap().is_none());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM managed_config_work")
                .fetch_one(&f.pool)
                .await
                .unwrap(),
            count
        );
        assert!(
            !client
                .repo()
                .unresolved_failures()
                .await
                .unwrap()
                .is_empty(),
            "reset retains convergence failures until corrected"
        );
    }

    #[tokio::test]
    async fn control_fixed_codes_survive_untrusted_credentials_retry_and_restart() {
        for credential in [
            "fake_secret_one",
            "runtime_unavailable",
            "valid_machine_grammar",
        ] {
            let f = Fixture::new(vec![]).await;
            let client = f.client();
            let mut bad = user("bad");
            bad["note"] = credential.into();
            bad["ss"] = json!({"psk":credential});
            client
                .receive(
                    ConfigEnvelope::parse(json!({"kind":"delta","cursor":"fixed","upsert":[bad]}))
                        .unwrap(),
                )
                .await
                .unwrap();
            drop(client);
            f.client().resume().await.unwrap();
            f.client().status().await.unwrap();
            let value = f.center.state.statuses.lock().unwrap()[0].clone();
            assert_eq!(
                value["runtime"]["managed_failures"][0]["code"],
                "invalid_user"
            );
            f.center
                .state
                .reject_report
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let now = chrono::Utc::now().timestamp();
            f.client().drain_reports(now).await.unwrap();
            f.client().drain_reports(now + 30).await.unwrap();
            let reports = f.center.state.reports.lock().unwrap();
            assert_eq!(reports[0], reports[1]);
            assert_eq!(reports[1]["outcomes"][0]["code"], "invalid_user");
            assert!(!serde_json::to_string(&reports[1])
                .unwrap()
                .contains(credential));
        }
    }
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use nsp_netctl::{DefaultManager, IptablesBackend, LiveRule, NetctlError};
    use nsp_wg_driver::{
        backend::{BackendBringUp, BackendPeer, BackendPeerStats, ResolvedBackend, WgBackend},
        BackendKind, WgConfig,
    };
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::sync::RwLock;
    #[derive(Debug, Default)]
    struct Backend {
        peers: RwLock<Vec<BackendPeer>>,
        failed: AtomicBool,
        diagnostic: Mutex<String>,
    }
    #[async_trait::async_trait]
    impl WgBackend for Backend {
        fn kind(&self) -> BackendKind {
            BackendKind::Userspace
        }
        async fn up(&self, params: BackendBringUp) -> nsp_wg_driver::Result<()> {
            *self.peers.write().await = params.initial_peers;
            Ok(())
        }
        async fn down(&self) -> nsp_wg_driver::Result<()> {
            self.peers.write().await.clear();
            Ok(())
        }
        async fn is_running(&self) -> bool {
            true
        }
        async fn add_or_update_peer(&self, peer: BackendPeer) -> nsp_wg_driver::Result<()> {
            let mut peers = self.peers.write().await;
            peers.retain(|old| old.public_key != peer.public_key);
            peers.push(peer);
            Ok(())
        }
        async fn remove_peer(&self, public_key: &[u8; 32]) -> nsp_wg_driver::Result<()> {
            if self.failed.load(Ordering::SeqCst) {
                return Err(nsp_wg_driver::WgError::Invalid(
                    self.diagnostic.lock().unwrap().clone(),
                ));
            }
            self.peers
                .write()
                .await
                .retain(|peer| &peer.public_key != public_key);
            Ok(())
        }
        async fn list_peer_stats(&self) -> nsp_wg_driver::Result<Vec<BackendPeerStats>> {
            Ok(self
                .peers
                .read()
                .await
                .iter()
                .map(|peer| BackendPeerStats {
                    public_key: peer.public_key,
                    allowed_ip: Some(peer.allowed_ip),
                    preshared_key: peer.preshared_key,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    last_handshake: None,
                })
                .collect())
        }
        fn availability(&self) -> nsp_wg_driver::backend::BackendAvailability {
            nsp_wg_driver::backend::BackendAvailability::ok()
        }
    }
    fn wg_config() -> WgConfig {
        WgConfig {
            interface: "wg-managed-test".into(),
            listen_port: 51820,
            subnet: Some("10.66.66.0/24".parse().unwrap()),
            endpoint_host: Some("example.test".into()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        }
    }
    fn reserve_port() -> u16 {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
    #[derive(Default)]
    struct CountingBackend {
        calls: AtomicUsize,
        failure: std::sync::Mutex<Option<String>>,
        rules: std::sync::Mutex<Vec<LiveRule>>,
    }
    #[async_trait::async_trait]
    impl IptablesBackend for CountingBackend {
        async fn check(&self, _: &str, _: &str, _: &[String]) -> nsp_netctl::Result<bool> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }
        async fn append(
            &self,
            table: &str,
            chain: &str,
            spec: &[String],
        ) -> nsp_netctl::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(text) = self.failure.lock().unwrap().take() {
                return Err(NetctlError::Backend(text));
            }
            self.rules.lock().unwrap().push(LiveRule {
                table: table.into(),
                chain: chain.into(),
                spec: spec.join(" "),
                comment_tag: spec.last().cloned(),
            });
            Ok(())
        }
        async fn insert(
            &self,
            table: &str,
            chain: &str,
            position: usize,
            spec: &[String],
        ) -> nsp_netctl::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(text) = self.failure.lock().unwrap().take() {
                return Err(NetctlError::Backend(text));
            }
            let mut rules = self.rules.lock().unwrap();
            let indices = rules
                .iter()
                .enumerate()
                .filter(|(_, row)| row.table == table && row.chain == chain)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            if position == 0 || position > indices.len() + 1 {
                return Err(nsp_netctl::NetctlError::Invalid(
                    "invalid rule position".into(),
                ));
            }
            let index = indices.get(position - 1).copied().unwrap_or(rules.len());
            rules.insert(
                index,
                LiveRule {
                    table: table.into(),
                    chain: chain.into(),
                    spec: spec.join(" "),
                    comment_tag: spec.last().cloned(),
                },
            );
            Ok(())
        }
        async fn delete(
            &self,
            table: &str,
            chain: &str,
            spec: &[String],
        ) -> nsp_netctl::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.rules.lock().unwrap().retain(|row| {
                row.table != table || row.chain != chain || row.spec != spec.join(" ")
            });
            Ok(())
        }
        async fn list_all(&self) -> nsp_netctl::Result<Vec<LiveRule>> {
            Ok(self.rules.lock().unwrap().clone())
        }
    }
    #[tokio::test]
    async fn control_full_removes_allocations_before_narrowing_subnet() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("subnet.sqlite"))
            .await
            .unwrap();
        let master = Arc::new(MasterKey::generate());
        let backend = Arc::new(Backend::default());
        let wg = WgDriver::with_backend(
            wg_config(),
            pool.clone(),
            master.clone(),
            backend.clone(),
            ResolvedBackend {
                requested: BackendKind::Userspace,
                effective: BackendKind::Userspace,
            },
        );
        wg.spawn_real().await.unwrap();
        let mut config = ProxyConfig::default();
        config.http.listen = "127.0.0.1:8443".parse().unwrap();
        config.wireguard.enabled = true;
        config.wireguard.subnet = "10.66.66.0/24".into();
        config.control.enabled = true;
        config.control.allow_insecure_http = true;
        let service = crate::descriptor::build(&config, None, Some(&wg), None)
            .await
            .unwrap();
        let users = crate::managed_users::start(
            pool.clone(),
            master.clone(),
            None,
            None,
            Some(wg.clone()),
            &service,
        )
        .await
        .unwrap();
        let manager: Arc<dyn IptablesManager> = Arc::new(DefaultManager::new(
            Arc::new(CountingBackend::default()),
            pool.clone(),
        ));
        let policy = crate::managed_policy::start(
            true,
            pool.clone(),
            config.clone(),
            None,
            None,
            Some(wg.clone()),
            None,
            None,
            Some(manager.clone()),
            &service,
        )
        .unwrap()
        .unwrap();
        let mut old = user("old-allocation");
        old["wg_peers"] = json!([{"id":"old-peer","label":"outside narrowed subnet","public_key":B64.encode([19;32]),"psk":B64.encode([23;32]),"allowed_ip":"10.66.66.200","rate_kbps":0}]);
        let mut next = user("new-allocation");
        next["wg_peers"] = json!([{"id":"new-peer","label":"inside narrowed subnet","public_key":B64.encode([29;32]),"psk":B64.encode([31;32]),"allowed_ip":"10.66.66.3","rate_kbps":0}]);
        let mut initial = full("wide", vec![old]);
        initial["settings"]["wg_subnet"] = "10.66.66.0/24".into();
        let mut narrowed = full("narrowed", vec![next]);
        narrowed["settings"]["wg_subnet"] = "10.66.66.0/29".into();
        let mut rejected = full("removed-with-rejected-settings", vec![]);
        rejected["settings"]["wg_subnet"] = "invalid-subnet".into();
        let center = Center::new(vec![initial, narrowed, rejected]).await;
        config.control.url = Some(center.url.clone());
        let client = ControlClient::new(
            pool.clone(),
            ServiceSource {
                config,
                quic_pin: None,
            },
            crate::enroll::Identity {
                node_id: "node-test".into(),
                center_url: center.url.clone(),
                bearer: "synthetic-bearer".into(),
            },
            Projectors {
                key: master.data_key(),
                users: users.projector.clone(),
                policy: policy.projector.clone(),
                proxy: None,
            },
            Some(manager),
            None,
            Some(wg.clone()),
        )
        .unwrap();
        client.pull().await.unwrap();
        assert!(client
            .repo()
            .desired_user("old-allocation")
            .await
            .unwrap()
            .is_some());
        assert_eq!(backend.peers.read().await.len(), 1);
        assert_eq!(wg.subnet().await.unwrap().to_string(), "10.66.66.0/24");
        client.pull().await.unwrap();
        assert_eq!(
            wg.subnet().await.unwrap().to_string(),
            "10.66.66.0/29",
            "full replacement must release omitted allocations before settings validation"
        );
        assert!(client
            .repo()
            .desired_user("old-allocation")
            .await
            .unwrap()
            .is_none());
        assert!(client
            .repo()
            .desired_user("new-allocation")
            .await
            .unwrap()
            .is_some());
        assert_eq!(backend.peers.read().await[0].public_key, [29; 32]);
        let outcomes: Vec<(String, String, String)> = sqlx::query_as("SELECT section,user_id,result FROM managed_outcomes WHERE cursor='narrowed' AND (section IN ('settings','firewall') OR section='user') ORDER BY sequence")
            .fetch_all(&pool).await.unwrap();
        assert_eq!(
            outcomes
                .iter()
                .map(|row| (row.0.as_str(), row.1.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("user", "old-allocation"),
                ("settings", ""),
                ("firewall", ""),
                ("user", "new-allocation")
            ]
        );
        assert!(
            outcomes.iter().all(|row| row.2 == "completed"),
            "{outcomes:?}"
        );
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("narrowed")
        );
        client.pull().await.unwrap();
        assert!(client
            .repo()
            .desired_user("new-allocation")
            .await
            .unwrap()
            .is_none());
        assert!(backend.peers.read().await.is_empty());
        assert_eq!(wg.subnet().await.unwrap().to_string(), "10.66.66.0/29");
        let outcomes: Vec<(String,String,String)> = sqlx::query_as("SELECT section,user_id,result FROM managed_outcomes WHERE cursor='removed-with-rejected-settings' AND section IN ('user','settings','firewall') ORDER BY sequence")
            .fetch_all(&pool).await.unwrap();
        assert_eq!(
            outcomes,
            vec![
                ("user".into(), "new-allocation".into(), "completed".into()),
                ("settings".into(), "".into(), "rejected".into()),
                ("firewall".into(), "".into(), "completed".into())
            ]
        );
        assert_eq!(
            client.repo().processed_cursor().await.unwrap().as_deref(),
            Some("removed-with-rejected-settings")
        );
        wg.stop().await.unwrap();
    }

    #[tokio::test]
    async fn control_production_construction_projects_real_drivers_and_fixed_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("production.sqlite"))
            .await
            .unwrap();
        let master = Arc::new(MasterKey::generate());
        let center = Center::new(vec![]).await;
        let port = reserve_port();
        let ss = SsDriver::new(
            nsp_ss_driver::SsDriverConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
                "127.0.0.1".into(),
                1,
            ),
            pool.clone(),
            master.clone(),
        );
        let mut proxy_config = nsp_proxy_driver::ProxyDriverConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            0,
            "127.0.0.1".into(),
            1,
        );
        proxy_config.allow_loopback_destinations = true;
        let proxy = ProxyDriver::new(proxy_config, pool.clone(), master.clone());
        let backend = Arc::new(Backend::default());
        let wg = WgDriver::with_backend(
            wg_config(),
            pool.clone(),
            master.clone(),
            backend.clone(),
            ResolvedBackend {
                requested: BackendKind::Userspace,
                effective: BackendKind::Userspace,
            },
        );
        wg.spawn_real().await.unwrap();
        ss.start().await.unwrap();
        proxy.start().await.unwrap();
        let mut cfg = ProxyConfig::default();
        cfg.http.listen = "127.0.0.1:8443".parse().unwrap();
        cfg.http.domain = Some("127.0.0.1".into());
        cfg.shadowsocks.enabled = true;
        cfg.shadowsocks.port = port;
        cfg.wireguard.enabled = true;
        cfg.wireguard.subnet = "10.66.66.0/24".into();
        cfg.proxy.enabled = true;
        cfg.control.enabled = true;
        cfg.control.allow_insecure_http = true;
        cfg.control.url = Some(center.url.clone());
        let service = crate::descriptor::build(&cfg, Some(&ss), Some(&wg), None)
            .await
            .unwrap();
        let users = crate::managed_users::start(
            pool.clone(),
            master.clone(),
            Some(ss.clone()),
            Some(proxy.clone()),
            Some(wg.clone()),
            &service,
        )
        .await
        .unwrap();
        let firewall_backend = Arc::new(CountingBackend::default());
        let manager: Arc<dyn IptablesManager> =
            Arc::new(DefaultManager::new(firewall_backend.clone(), pool.clone()));
        let dns = dns_driver::DnsDriver::spawn(&cfg.dns, None).await.unwrap();
        let split = Arc::new(nsp_split_driver::SplitDriver::new(
            cfg.split_tunnel.clone(),
            manager.clone(),
            pool.clone(),
            None,
            dir.path().join("split/cn-ipv4.cidr"),
        ));
        let policy = crate::managed_policy::start(
            true,
            pool.clone(),
            cfg.clone(),
            Some(dns.clone()),
            Some(split.clone()),
            Some(wg.clone()),
            Some(ss.clone()),
            Some(proxy.clone()),
            Some(manager.clone()),
            &service,
        )
        .unwrap()
        .unwrap();
        let construct = || {
            ControlClient::new(
                pool.clone(),
                ServiceSource {
                    config: cfg.clone(),
                    quic_pin: None,
                },
                crate::enroll::Identity {
                    node_id: "node-test".into(),
                    center_url: center.url.clone(),
                    bearer: "synthetic-bearer".into(),
                },
                Projectors {
                    key: master.data_key(),
                    users: users.projector.clone(),
                    policy: policy.projector.clone(),
                    proxy: Some(proxy.clone()),
                },
                Some(manager.clone()),
                Some(ss.clone()),
                Some(wg.clone()),
            )
            .unwrap()
        };
        let mut settings = crate::managed_policy::tests::settings();
        settings["domain"] = "127.0.0.1".into();
        settings["wg_subnet"] = "10.66.66.0/24".into();
        settings["dns"]["query_timeout_ms"] = 1234.into();
        settings["split_tunnel"]["mark_cn"] = 512.into();
        let rules = json!([{"id":"center-rule","priority":10,"table":"filter","chain":"INPUT","spec":"-p tcp --dport 18080 -j ACCEPT","comment":null}]);
        for (index, diagnostic) in ["synthetic_password", "invalid_firewall", "ss_apply_failure"]
            .iter()
            .enumerate()
        {
            let mut rich = user("live");
            rich["ss"] = json!({"psk":B64.encode([17+index as u8;16])});
            rich["proxy"] = json!({"username":"live","password":diagnostic});
            rich["wg_peers"] = json!([{"id":"live-peer","label":diagnostic,"public_key":B64.encode([19;32]),"psk":B64.encode([23;32]),"allowed_ip":"10.66.66.3","rate_kbps":0}]);
            let mut changed = rules.clone();
            changed[0]["spec"] = format!("-p tcp --dport {} -j ACCEPT", 18080 + index).into();
            *firewall_backend.failure.lock().unwrap() = Some(diagnostic.to_string());
            center.state.script.lock().unwrap().push(json!({"kind":"full","cursor":format!("production-{index}"),"users":[rich],"settings":settings,"firewall":changed}));
            let client = construct();
            client.pull().await.unwrap();
            assert_eq!(dns.effective_config().await.query_timeout_ms, Some(1234));
            assert_eq!(split.status_snapshot().config.mark_cn, 512);
            let (target, echo_task) = echo().await;
            let mut ss_connection = ss.connect_acceptance_client("live", target).await.unwrap();
            ss_connection.write_all(b"projected").await.unwrap();
            let mut bytes = [0; 9];
            tokio::time::timeout(Duration::from_secs(2), ss_connection.read_exact(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes, b"projected");
            let mut proxy_connection = socks(proxy.socks5_port().await, "live", diagnostic, target)
                .await
                .unwrap();
            proxy_connection.write_all(b"projected").await.unwrap();
            tokio::time::timeout(
                Duration::from_secs(2),
                proxy_connection.read_exact(&mut bytes),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&bytes, b"projected");
            echo_task.abort();
            assert_eq!(
                backend.peers.read().await[0].allowed_ip.to_string(),
                "10.66.66.3"
            );
            client.status().await.unwrap();
            let status = center
                .state
                .statuses
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .clone();
            assert_eq!(
                status["runtime"]["managed_failures"][0]["code"],
                "runtime_apply_failure"
            );
            *center.state.reject_section.lock().unwrap() = Some("firewall".into());
            center.state.reject_report.store(true, Ordering::SeqCst);
            let now = chrono::Utc::now().timestamp();
            client.drain_reports(now).await.unwrap();
            drop(client);
            construct().drain_reports(now + 30).await.unwrap();
            let reports = center.state.reports.lock().unwrap().clone();
            let failed = reports
                .iter()
                .filter(|report| {
                    report["outcomes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|outcome| {
                            outcome["section"] == "firewall"
                                && outcome["code"] == "runtime_apply_failure"
                        })
                })
                .collect::<Vec<_>>();
            let current = failed
                .iter()
                .filter(|report| report["cursor"] == format!("production-{index}"))
                .collect::<Vec<_>>();
            assert_eq!(current.len(), 2);
            assert_eq!(current[0], current[1]);
            for report in failed {
                assert!(!serde_json::to_string(report).unwrap().contains(diagnostic));
            }
            drop(reports);
            construct().retry_policies().await.unwrap();
            assert!(construct()
                .repo()
                .unresolved_failures()
                .await
                .unwrap()
                .is_empty());
            assert_eq!(
                manager
                    .list(ListFilter {
                        source: Some(Source::Control)
                    })
                    .await
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                pool.connect_options().get_filename(),
                dir.path().join("production.sqlite")
            );
        }
        ss.stop().await.unwrap();
        proxy.stop().await.unwrap();
        wg.stop().await.unwrap();
    }
    use std::net::SocketAddr;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    async fn echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut bytes = [0; 128];
                    loop {
                        let n = stream.read(&mut bytes).await.unwrap_or(0);
                        if n == 0 || stream.write_all(&bytes[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, task)
    }
    async fn socks(
        port: u16,
        user: &str,
        password: &str,
        target: SocketAddr,
    ) -> std::io::Result<TcpStream> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        stream.write_all(&[5, 1, 2]).await?;
        let mut head = [0; 2];
        stream.read_exact(&mut head).await?;
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await?;
        stream.read_exact(&mut head).await?;
        if head != [1, 0] {
            return Err(std::io::Error::other("auth rejected"));
        }
        let IpAddr::V4(ip) = target.ip() else {
            panic!("IPv4 echo")
        };
        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&ip.octets());
        req.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&req).await?;
        let mut response = [0; 10];
        stream.read_exact(&mut response).await?;
        if response[1] != 0 {
            return Err(std::io::Error::other("connect rejected"));
        }
        Ok(stream)
    }
}
