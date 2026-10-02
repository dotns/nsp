//! Pure managed-control wire contract and canonical section hashes.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt, net::IpAddr};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub path: String,
    pub reason: String,
}
impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.reason)
    }
}
impl std::error::Error for ValidationError {}
type Result<T> = std::result::Result<T, ValidationError>;
fn err(path: &str, reason: &str) -> ValidationError {
    ValidationError {
        path: path.into(),
        reason: reason.into(),
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RawSecret")]
pub struct Secret(String);
#[derive(Deserialize)]
#[serde(transparent)]
struct RawSecret(String);
impl TryFrom<RawSecret> for Secret {
    type Error = ValidationError;
    fn try_from(raw: RawSecret) -> Result<Self> {
        Self::try_from(raw.0)
    }
}
impl TryFrom<String> for Secret {
    type Error = ValidationError;
    fn try_from(value: String) -> Result<Self> {
        if value.is_empty() {
            Err(err("secret", "expected nonempty string"))
        } else {
            Ok(Self(value))
        }
    }
}
impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

macro_rules! managed_wire_type {
    ($name:ident, $raw:ident, $raw_name:literal, $validator:ident {
        $( $(#[$attribute:meta])* $field:ident: $field_type:ty ),* $(,)?
    }) => {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[serde(try_from = $raw_name)]
        pub struct $name {
            $( $(#[$attribute])* $field: $field_type, )*
        }
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct $raw(Value);
        impl TryFrom<$raw> for $name {
            type Error = ValidationError;
            fn try_from(raw: $raw) -> Result<Self> {
                let value = raw.0;
                $validator(&value, "")?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields {
                    $( $field: $field_type, )*
                }
                let fields: Fields = serde_json::from_value(value)
                    .map_err(|error| err(stringify!($name), &error.to_string()))?;
                Ok(Self { $( $field: fields.$field, )* })
            }
        }
        impl TryFrom<Value> for $name {
            type Error = ValidationError;
            fn try_from(value: Value) -> Result<Self> {
                Self::try_from($raw(value))
            }
        }
        impl $name {
            $( pub fn $field(&self) -> &$field_type { &self.$field } )*
        }
    };
}

managed_wire_type!(Descriptor, RawDescriptor, "RawDescriptor", descriptor {
    public_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ss_shared_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ss_dedicated_port_start: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ss_dedicated_port_end: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socks5_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_connect_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_reserved_addresses: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ss_identity_key: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_cert_pin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_profile: Option<QuicProfile>,
    capabilities: Vec<String>,
});
managed_wire_type!(
    QuicProfile,
    RawQuicProfile,
    "RawQuicProfile",
    validate_quic_profile {
        alpn: String,
        server_name: String,
    }
);
managed_wire_type!(
    RegistrationRequest,
    RawRegistrationRequest,
    "RawRegistrationRequest",
    registration_request {
        service: Descriptor,
    }
);
managed_wire_type!(
    RegistrationResponse,
    RawRegistrationResponse,
    "RawRegistrationResponse",
    registration_response {
        node_id: String,
        bearer: Secret,
    }
);
managed_wire_type!(
    ErrorResponse,
    RawErrorResponse,
    "RawErrorResponse",
    error_response {
        code: String,
        message: String,
    }
);
managed_wire_type!(ConfigRequest, RawConfigRequest, "RawConfigRequest", config_request {
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    state: SectionHashes,
});
managed_wire_type!(
    SectionHashes,
    RawSectionHashes,
    "RawSectionHashes",
    validate_section_hashes {
        users_hash: String,
        settings_hash: String,
        firewall_hash: String,
    }
);
managed_wire_type!(ConfigResponse, RawConfigResponse, "RawConfigResponse", config_response {
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    users: Option<Vec<RichUser>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upsert: Option<Vec<RichUser>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delete: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settings: Option<ManagedSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    firewall: Option<Vec<FirewallRule>>,
});
managed_wire_type!(RichUser, RawRichUser, "RawRichUser", rich_user {
    id: String,
    name: String,
    note: Option<String>,
    expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ss: Option<SsGrant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy: Option<ProxyGrant>,
    wg_peers: Vec<WgPeer>,
});
managed_wire_type!(SsGrant, RawSsGrant, "RawSsGrant", validate_ss_grant {
    psk: Secret,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_kbps: Option<u64>,
});
managed_wire_type!(
    ProxyGrant,
    RawProxyGrant,
    "RawProxyGrant",
    validate_proxy_grant {
        username: String,
        password: Secret,
    }
);
managed_wire_type!(WgPeer, RawWgPeer, "RawWgPeer", validate_wg_peer {
    id: String,
    label: String,
    public_key: String,
    psk: Option<Secret>,
    allowed_ip: String,
    rate_kbps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel: Option<TunnelGrant>,
});
managed_wire_type!(
    TunnelGrant,
    RawTunnelGrant,
    "RawTunnelGrant",
    validate_tunnel_grant { psk: Secret }
);
managed_wire_type!(ManagedSettings, RawManagedSettings, "RawManagedSettings", settings {
    domain: Option<String>,
    wg_subnet: Option<String>,
    dns: DnsPolicy,
    split_tunnel: SplitPolicy,
    quic: QuicPolicy,
});
managed_wire_type!(DnsPolicy, RawDnsPolicy, "RawDnsPolicy", validate_dns_policy {
    enabled: bool,
    primary_upstreams: Vec<Upstream>,
    secondary_upstreams: Vec<Upstream>,
    query_timeout_ms: Option<u64>,
});
managed_wire_type!(
    Upstream,
    RawUpstream,
    "RawUpstream",
    validate_upstream {
        url: String,
        tls_insecure: bool,
    }
);
managed_wire_type!(SplitPolicy, RawSplitPolicy, "RawSplitPolicy", validate_split_policy {
    enabled: Option<bool>,
    source: Option<String>,
    refresh_interval_secs: Option<u64>,
    mark_outbound_proxies: Option<bool>,
    mark_cn: Option<u32>,
    mark_default: Option<u32>,
});
managed_wire_type!(
    QuicPolicy,
    RawQuicPolicy,
    "RawQuicPolicy",
    validate_quic_policy {
        enabled: bool,
        mode: String,
        max_conns: u32,
        idle_timeout_secs: u32,
        max_streams_per_conn: u32,
        hello_rate_per_ip_per_min: u32,
        hello_rate_global_per_min: u32,
    }
);
managed_wire_type!(FirewallRule, RawFirewallRule, "RawFirewallRule", validate_firewall_rule {
    id: String,
    priority: i64,
    table: String,
    chain: String,
    spec: String,
    comment: Option<String>,
});
managed_wire_type!(StatusRequest, RawStatusRequest, "RawStatusRequest", status_request {
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    service: Descriptor,
    runtime: Runtime,
});
managed_wire_type!(Runtime, RawRuntime, "RawRuntime", validate_runtime {
    ss_running: bool,
    wg_running: bool,
    proxy_running: bool,
    quic_running: bool,
    issues: Vec<String>,
    managed_failures: Vec<ManagedFailure>,
});
managed_wire_type!(ManagedFailure, RawManagedFailure, "RawManagedFailure", validate_managed_failure {
    section: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<String>,
    result: String,
    code: String,
    cursor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_digest: Option<String>,
});
managed_wire_type!(ReportRequest, RawReportRequest, "RawReportRequest", report_request {
    cursor: String,
    outcomes: Vec<Outcome>,
});
managed_wire_type!(Outcome, RawOutcome, "RawOutcome", validate_outcome {
    section: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<String>,
    result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
});
managed_wire_type!(
    EventData,
    RawEventData,
    "RawEventData",
    event { cursor: String }
);
#[derive(Debug)]
pub enum Message {
    RegistrationRequest(RegistrationRequest),
    RegistrationResponse(RegistrationResponse),
    Error(ErrorResponse),
    ConfigRequest(ConfigRequest),
    ConfigResponse(ConfigResponse),
    StatusRequest(StatusRequest),
    ReportRequest(ReportRequest),
    Event(EventData),
    Users(Vec<RichUser>),
    Settings(ManagedSettings),
    Firewall(Vec<FirewallRule>),
}

fn decode<T: for<'de> Deserialize<'de>>(value: Value, path: &str) -> Result<T> {
    serde_json::from_value(value).map_err(|e| err(path, &e.to_string()))
}
pub fn parse_message(kind: &str, value: Value) -> Result<Message> {
    match kind {
        "registration_request" => {
            registration_request(&value, "")?;
            Ok(Message::RegistrationRequest(decode(value, "service")?))
        }
        "registration_response" => {
            registration_response(&value, "")?;
            Ok(Message::RegistrationResponse(decode(value, "bearer")?))
        }
        "error" => {
            error_response(&value, "")?;
            Ok(Message::Error(decode(value, "code")?))
        }
        "config_request" => {
            config_request(&value, "")?;
            Ok(Message::ConfigRequest(decode(value, "state")?))
        }
        "config_response" => {
            config_response(&value, "")?;
            Ok(Message::ConfigResponse(decode(value, "kind")?))
        }
        "status_request" => {
            status_request(&value, "")?;
            Ok(Message::StatusRequest(decode(value, "runtime")?))
        }
        "report_request" => {
            report_request(&value, "")?;
            Ok(Message::ReportRequest(decode(value, "outcomes")?))
        }
        "event" => {
            event(&value, "")?;
            Ok(Message::Event(decode(value, "cursor")?))
        }
        "hash_users" => {
            users(&value, "")?;
            Ok(Message::Users(decode(value, "users")?))
        }
        "hash_settings" => {
            settings(&value, "")?;
            Ok(Message::Settings(decode(value, "settings")?))
        }
        "hash_firewall" => {
            firewall(&value, "")?;
            Ok(Message::Firewall(decode(value, "firewall")?))
        }
        _ => Err(err("message", "unknown message")),
    }
}
fn path(base: &str, key: &str) -> String {
    if base.is_empty() {
        key.into()
    } else {
        format!("{base}.{key}")
    }
}
fn object<'a>(
    v: &'a Value,
    p: &str,
    allowed: &[&str],
    required: &[&str],
) -> Result<&'a serde_json::Map<String, Value>> {
    let m = v.as_object().ok_or_else(|| err(p, "expected object"))?;
    for k in m.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(err(&path(p, k), "unknown field"));
        }
    }
    for k in required {
        if !m.contains_key(*k) {
            return Err(err(&path(p, k), "missing field"));
        }
    }
    Ok(m)
}
fn field<'a>(m: &'a serde_json::Map<String, Value>, k: &str, p: &str) -> Result<&'a Value> {
    m.get(k).ok_or_else(|| err(&path(p, k), "missing field"))
}
fn string<'a>(v: &'a Value, p: &str) -> Result<&'a str> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err(p, "expected nonempty string"))
}
fn cursor(v: &Value, p: &str) -> Result<()> {
    v.as_str()
        .map(|_| ())
        .ok_or_else(|| err(p, "expected string"))
}
fn bool_field(v: &Value, p: &str) -> Result<()> {
    v.as_bool()
        .map(|_| ())
        .ok_or_else(|| err(p, "expected boolean"))
}
fn unsigned(v: &Value, p: &str) -> Result<u64> {
    v.as_u64()
        .ok_or_else(|| err(p, "expected unsigned integer"))
}
fn uint32(v: &Value, p: &str) -> Result<u64> {
    let n = unsigned(v, p)?;
    if n > u32::MAX as u64 {
        Err(err(p, "outside uint32 range"))
    } else {
        Ok(n)
    }
}
fn port(v: &Value, p: &str) -> Result<()> {
    if (1..=65535).contains(&unsigned(v, p)?) {
        Ok(())
    } else {
        Err(err(p, "outside port range"))
    }
}
fn signed(v: &Value, p: &str) -> Result<()> {
    v.as_i64()
        .map(|_| ())
        .ok_or_else(|| err(p, "expected signed integer"))
}
fn digest(v: &Value, p: &str) -> Result<()> {
    let s = string(v, p)?;
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(err(p, "invalid digest"))
    }
}
fn key32(v: &Value, p: &str) -> Result<()> {
    let s = string(v, p)?;
    let decoded = STANDARD.decode(s).map_err(|_| err(p, "invalid key32"))?;
    if decoded.len() == 32 && STANDARD.encode(&decoded) == s {
        Ok(())
    } else {
        Err(err(p, "invalid key32"))
    }
}
fn key16(v: &Value, p: &str) -> Result<()> {
    let s = string(v, p)?;
    let decoded = STANDARD.decode(s).map_err(|_| err(p, "invalid key16"))?;
    if decoded.len() == 16 && STANDARD.encode(&decoded) == s {
        Ok(())
    } else {
        Err(err(p, "invalid key16"))
    }
}
fn code(v: &Value, p: &str) -> Result<()> {
    let s = v.as_str().ok_or_else(|| err(p, "invalid machine code"))?;
    if s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(())
    } else {
        Err(err(p, "invalid machine code"))
    }
}
fn ip_addr(v: &Value, p: &str) -> Result<()> {
    string(v, p)?
        .parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| err(p, "expected IP address"))
}
fn cidr(v: &Value, p: &str) -> Result<()> {
    let s = string(v, p)?;
    let (address, bits) = s.split_once('/').ok_or_else(|| err(p, "expected CIDR"))?;
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| err(p, "expected CIDR"))?;
    let max_prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if bits.parse::<u8>().is_ok_and(|n| n <= max_prefix) {
        Ok(())
    } else {
        Err(err(p, "invalid CIDR prefix"))
    }
}
fn nullable(v: &Value, p: &str, f: fn(&Value, &str) -> Result<()>) -> Result<()> {
    if v.is_null() {
        Ok(())
    } else {
        f(v, p)
    }
}
fn positive_string(v: &Value, p: &str) -> Result<()> {
    string(v, p).map(|_| ())
}
fn unsigned_unit(v: &Value, p: &str) -> Result<()> {
    unsigned(v, p).map(|_| ())
}
fn uint32_unit(v: &Value, p: &str) -> Result<()> {
    uint32(v, p).map(|_| ())
}
fn array<'a>(v: &'a Value, p: &str) -> Result<&'a Vec<Value>> {
    v.as_array().ok_or_else(|| err(p, "expected array"))
}
fn unique_objects(items: &[Value], p: &str, key: &str) -> Result<()> {
    let mut ids = BTreeSet::new();
    for (i, v) in items.iter().enumerate() {
        let q = format!("{p}[{i}].{key}");
        let id = string(&v[key], &q)?;
        if !ids.insert(id) {
            return Err(err(&q, "duplicate identity"));
        }
    }
    Ok(())
}
fn unique_strings(items: &[Value], p: &str) -> Result<()> {
    let mut ids = BTreeSet::new();
    for (i, v) in items.iter().enumerate() {
        let q = format!("{p}[{i}]");
        let id = string(v, &q)?;
        if !ids.insert(id) {
            return Err(err(&q, "duplicate identity"));
        }
    }
    Ok(())
}
fn validate_quic_profile(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["alpn", "server_name"], &["alpn", "server_name"])?;
    for k in ["alpn", "server_name"] {
        string(field(m, k, p)?, &path(p, k))?;
    }
    Ok(())
}
fn validate_section_hashes(v: &Value, p: &str) -> Result<()> {
    let keys = ["users_hash", "settings_hash", "firewall_hash"];
    let m = object(v, p, &keys, &keys)?;
    for k in keys {
        digest(field(m, k, p)?, &path(p, k))?;
    }
    Ok(())
}
fn validate_ss_grant(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["psk", "port", "rate_kbps"], &["psk"])?;
    key16(field(m, "psk", p)?, &path(p, "psk"))?;
    if let Some(value) = m.get("port") {
        port(value, &path(p, "port"))?;
    }
    if let Some(value) = m.get("rate_kbps") {
        if unsigned(value, &path(p, "rate_kbps"))? > 0 && !m.contains_key("port") {
            return Err(err(&path(p, "port"), "required for positive rate"));
        }
    }
    Ok(())
}
fn validate_proxy_grant(v: &Value, p: &str) -> Result<()> {
    let keys = ["username", "password"];
    let m = object(v, p, &keys, &keys)?;
    for k in keys {
        string(field(m, k, p)?, &path(p, k))?;
    }
    Ok(())
}
fn validate_tunnel_grant(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["psk"], &["psk"])?;
    key32(field(m, "psk", p)?, &path(p, "psk"))
}
fn validate_wg_peer(v: &Value, p: &str) -> Result<()> {
    let keys = [
        "id",
        "label",
        "public_key",
        "psk",
        "allowed_ip",
        "rate_kbps",
        "tunnel",
    ];
    let m = object(
        v,
        p,
        &keys,
        &[
            "id",
            "label",
            "public_key",
            "psk",
            "allowed_ip",
            "rate_kbps",
        ],
    )?;
    for k in ["id", "label"] {
        string(field(m, k, p)?, &path(p, k))?;
    }
    key32(field(m, "public_key", p)?, &path(p, "public_key"))?;
    nullable(field(m, "psk", p)?, &path(p, "psk"), key32)?;
    ip_addr(field(m, "allowed_ip", p)?, &path(p, "allowed_ip"))?;
    unsigned(field(m, "rate_kbps", p)?, &path(p, "rate_kbps"))?;
    if let Some(tunnel) = m.get("tunnel") {
        validate_tunnel_grant(tunnel, &path(p, "tunnel"))?;
    }
    Ok(())
}
fn validate_upstream(v: &Value, p: &str) -> Result<()> {
    let keys = ["url", "tls_insecure"];
    let m = object(v, p, &keys, &keys)?;
    string(field(m, "url", p)?, &path(p, "url"))?;
    bool_field(field(m, "tls_insecure", p)?, &path(p, "tls_insecure"))
}
fn validate_dns_policy(v: &Value, p: &str) -> Result<()> {
    let keys = [
        "enabled",
        "primary_upstreams",
        "secondary_upstreams",
        "query_timeout_ms",
    ];
    let m = object(v, p, &keys, &keys)?;
    bool_field(field(m, "enabled", p)?, &path(p, "enabled"))?;
    for k in ["primary_upstreams", "secondary_upstreams"] {
        let q = path(p, k);
        for (i, item) in array(field(m, k, p)?, &q)?.iter().enumerate() {
            validate_upstream(item, &format!("{q}[{i}]"))?;
        }
    }
    nullable(
        field(m, "query_timeout_ms", p)?,
        &path(p, "query_timeout_ms"),
        unsigned_unit,
    )
}
fn validate_split_policy(v: &Value, p: &str) -> Result<()> {
    let keys = [
        "enabled",
        "source",
        "refresh_interval_secs",
        "mark_outbound_proxies",
        "mark_cn",
        "mark_default",
    ];
    let m = object(v, p, &keys, &keys)?;
    for k in ["enabled", "mark_outbound_proxies"] {
        nullable(field(m, k, p)?, &path(p, k), bool_field)?;
    }
    let source = field(m, "source", p)?;
    nullable(source, &path(p, "source"), positive_string)?;
    if let Some(source) = source.as_str() {
        if source != "auto"
            && (source == "file://" || source.contains("://") && !source.starts_with("file://"))
        {
            return Err(err(&path(p, "source"), "invalid source"));
        }
    }
    let refresh = field(m, "refresh_interval_secs", p)?;
    nullable(refresh, &path(p, "refresh_interval_secs"), unsigned_unit)?;
    if let Some(n) = refresh.as_u64() {
        if !(60..=31_536_000).contains(&n) {
            return Err(err(
                &path(p, "refresh_interval_secs"),
                "outside refresh range",
            ));
        }
    }
    for k in ["mark_cn", "mark_default"] {
        let value = field(m, k, p)?;
        nullable(value, &path(p, k), uint32_unit)?;
        if value.as_u64() == Some(0) {
            return Err(err(&path(p, k), "zero mark"));
        }
    }
    if m["mark_cn"].as_u64().unwrap_or(256) == m["mark_default"].as_u64().unwrap_or(257) {
        return Err(err(&path(p, "mark_default"), "marks must differ"));
    }
    Ok(())
}
fn validate_quic_policy(v: &Value, p: &str) -> Result<()> {
    let keys = [
        "enabled",
        "mode",
        "max_conns",
        "idle_timeout_secs",
        "max_streams_per_conn",
        "hello_rate_per_ip_per_min",
        "hello_rate_global_per_min",
    ];
    let m = object(v, p, &keys, &keys)?;
    bool_field(field(m, "enabled", p)?, &path(p, "enabled"))?;
    let mode = string(field(m, "mode", p)?, &path(p, "mode"))?;
    if !["auto", "datagram", "stream"].contains(&mode) {
        return Err(err(&path(p, "mode"), "invalid mode"));
    }
    for k in [
        "max_conns",
        "idle_timeout_secs",
        "max_streams_per_conn",
        "hello_rate_per_ip_per_min",
        "hello_rate_global_per_min",
    ] {
        let n = uint32(field(m, k, p)?, &path(p, k))?;
        if m["enabled"] == true && n == 0 && k != "hello_rate_global_per_min" {
            return Err(err(&path(p, k), "zero limit"));
        }
    }
    if m["enabled"] == true
        && m["hello_rate_global_per_min"].as_u64() < m["hello_rate_per_ip_per_min"].as_u64()
    {
        return Err(err(
            &path(p, "hello_rate_global_per_min"),
            "below per-IP limit",
        ));
    }
    Ok(())
}
fn validate_firewall_rule(v: &Value, p: &str) -> Result<()> {
    let keys = ["id", "priority", "table", "chain", "spec", "comment"];
    let m = object(v, p, &keys, &keys)?;
    for k in ["id", "table", "chain", "spec"] {
        string(field(m, k, p)?, &path(p, k))?;
    }
    signed(field(m, "priority", p)?, &path(p, "priority"))?;
    nullable(
        field(m, "comment", p)?,
        &path(p, "comment"),
        positive_string,
    )
}
fn validate_outcome(v: &Value, p: &str) -> Result<()> {
    object(
        v,
        p,
        &[
            "section",
            "user_id",
            "rule_id",
            "result",
            "content_digest",
            "code",
        ],
        &["section", "result"],
    )?;
    outcome_identity(v, p, false).map(|_| ())
}
fn validate_managed_failure(v: &Value, p: &str) -> Result<()> {
    object(
        v,
        p,
        &[
            "section",
            "user_id",
            "rule_id",
            "result",
            "code",
            "cursor",
            "content_digest",
        ],
        &["section", "result", "code", "cursor"],
    )?;
    outcome_identity(v, p, true).map(|_| ())
}
fn validate_runtime(v: &Value, p: &str) -> Result<()> {
    let keys = [
        "ss_running",
        "wg_running",
        "proxy_running",
        "quic_running",
        "issues",
        "managed_failures",
    ];
    let m = object(v, p, &keys, &keys)?;
    for k in ["ss_running", "wg_running", "proxy_running", "quic_running"] {
        bool_field(field(m, k, p)?, &path(p, k))?;
    }
    let q = path(p, "issues");
    for (i, item) in array(field(m, "issues", p)?, &q)?.iter().enumerate() {
        code(item, &format!("{q}[{i}]"))?;
    }
    outcomes(
        field(m, "managed_failures", p)?,
        &path(p, "managed_failures"),
        true,
    )
}

fn descriptor(v: &Value, p: &str) -> Result<()> {
    let fields = [
        "public_host",
        "ss_shared_port",
        "ss_dedicated_port_start",
        "ss_dedicated_port_end",
        "wg_port",
        "socks5_port",
        "http_connect_port",
        "quic_port",
        "wg_public_key",
        "wg_reserved_addresses",
        "ss_identity_key",
        "quic_cert_pin",
        "quic_profile",
        "capabilities",
    ];
    let m = object(v, p, &fields, &["public_host", "capabilities"])?;
    string(field(m, "public_host", p)?, &path(p, "public_host"))?;
    for k in [
        "ss_shared_port",
        "ss_dedicated_port_start",
        "ss_dedicated_port_end",
        "wg_port",
        "socks5_port",
        "http_connect_port",
        "quic_port",
    ] {
        if let Some(x) = m.get(k) {
            port(x, &path(p, k))?;
        }
    }
    if let Some(x) = m.get("wg_public_key") {
        key32(x, &path(p, "wg_public_key"))?;
    }
    if let Some(x) = m.get("ss_identity_key") {
        key16(x, &path(p, "ss_identity_key"))?;
    }
    if let Some(x) = m.get("quic_cert_pin") {
        digest(x, &path(p, "quic_cert_pin"))?;
    }
    if let Some(x) = m.get("wg_reserved_addresses") {
        let q = path(p, "wg_reserved_addresses");
        for (i, a) in array(x, &q)?.iter().enumerate() {
            ip_addr(a, &format!("{q}[{i}]"))?;
        }
        unique_strings(array(x, &q)?, &q)?;
    }
    if let Some(x) = m.get("quic_profile") {
        let q = path(p, "quic_profile");
        let o = object(x, &q, &["alpn", "server_name"], &["alpn", "server_name"])?;
        for k in ["alpn", "server_name"] {
            string(field(o, k, &q)?, &path(&q, k))?;
        }
    }
    let q = path(p, "capabilities");
    let caps = array(field(m, "capabilities", p)?, &q)?;
    unique_strings(caps, &q)?;
    let mut prev = "";
    for (i, c) in caps.iter().enumerate() {
        let s = string(c, &format!("{q}[{i}]"))?;
        if !["ss", "wg", "socks5", "http_connect", "quic"].contains(&s) || s <= prev {
            return Err(err(&format!("{q}[{i}]"), "unknown or unsorted capability"));
        }
        prev = s;
    }
    for (cap, group) in [
        (
            "ss",
            &[
                "ss_shared_port",
                "ss_dedicated_port_start",
                "ss_dedicated_port_end",
                "ss_identity_key",
            ][..],
        ),
        (
            "wg",
            &["wg_port", "wg_public_key", "wg_reserved_addresses"][..],
        ),
        ("socks5", &["socks5_port"][..]),
        ("http_connect", &["http_connect_port"][..]),
        ("quic", &["quic_port", "quic_cert_pin", "quic_profile"][..]),
    ] {
        let advertised = caps.iter().any(|x| x.as_str() == Some(cap));
        for k in group {
            if m.contains_key(*k) != advertised {
                return Err(err(&path(p, k), "capability and field presence disagree"));
            }
        }
    }
    if m.get("ss_dedicated_port_start").and_then(Value::as_u64)
        > m.get("ss_dedicated_port_end").and_then(Value::as_u64)
    {
        return Err(err(
            &path(p, "ss_dedicated_port_end"),
            "reversed port range",
        ));
    }
    Ok(())
}
fn registration_request(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["service"], &["service"])?;
    descriptor(field(m, "service", p)?, &path(p, "service"))
}
fn registration_response(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["node_id", "bearer"], &["node_id", "bearer"])?;
    let id_path = path(p, "node_id");
    let id = string(field(m, "node_id", p)?, &id_path)?;
    if id.len() > 64
        || !id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(err(&id_path, "invalid node identifier"));
    }
    string(field(m, "bearer", p)?, &path(p, "bearer"))?;
    Ok(())
}
fn error_response(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["code", "message"], &["code", "message"])?;
    let c = string(field(m, "code", p)?, &path(p, "code"))?;
    if ![
        "bootstrap_expired",
        "bootstrap_consumed",
        "bootstrap_unknown",
        "node_not_empty",
        "unauthorized",
    ]
    .contains(&c)
    {
        return Err(err(&path(p, "code"), "unknown error code"));
    }
    string(field(m, "message", p)?, &path(p, "message"))?;
    Ok(())
}
fn config_request(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["cursor", "state"], &["state"])?;
    if let Some(c) = m.get("cursor") {
        cursor(c, &path(p, "cursor"))?;
    }
    let q = path(p, "state");
    let s = object(
        field(m, "state", p)?,
        &q,
        &["users_hash", "settings_hash", "firewall_hash"],
        &["users_hash", "settings_hash", "firewall_hash"],
    )?;
    for k in ["users_hash", "settings_hash", "firewall_hash"] {
        digest(field(s, k, &q)?, &path(&q, k))?;
    }
    Ok(())
}
fn rich_user(v: &Value, p: &str) -> Result<()> {
    let m = object(
        v,
        p,
        &[
            "id",
            "name",
            "note",
            "expires_at",
            "ss",
            "proxy",
            "wg_peers",
        ],
        &["id", "name", "note", "expires_at", "wg_peers"],
    )?;
    for k in ["id", "name"] {
        string(field(m, k, p)?, &path(p, k))?;
    }
    nullable(field(m, "note", p)?, &path(p, "note"), positive_string)?;
    nullable(
        field(m, "expires_at", p)?,
        &path(p, "expires_at"),
        unsigned_unit,
    )?;
    if let Some(ss) = m.get("ss") {
        let q = path(p, "ss");
        let x = object(ss, &q, &["psk", "port", "rate_kbps"], &["psk"])?;
        key16(field(x, "psk", &q)?, &path(&q, "psk"))?;
        if let Some(v) = x.get("port") {
            port(v, &path(&q, "port"))?;
        }
        if let Some(v) = x.get("rate_kbps") {
            if unsigned(v, &path(&q, "rate_kbps"))? > 0 && !x.contains_key("port") {
                return Err(err(&path(&q, "port"), "required for positive rate"));
            }
        }
    }
    if let Some(proxy) = m.get("proxy") {
        let q = path(p, "proxy");
        let x = object(
            proxy,
            &q,
            &["username", "password"],
            &["username", "password"],
        )?;
        for k in ["username", "password"] {
            string(field(x, k, &q)?, &path(&q, k))?;
        }
    }
    let q = path(p, "wg_peers");
    let peers = array(field(m, "wg_peers", p)?, &q)?;
    for (i, peer) in peers.iter().enumerate() {
        let b = format!("{q}[{i}]");
        let x = object(
            peer,
            &b,
            &[
                "id",
                "label",
                "public_key",
                "psk",
                "allowed_ip",
                "rate_kbps",
                "tunnel",
            ],
            &[
                "id",
                "label",
                "public_key",
                "psk",
                "allowed_ip",
                "rate_kbps",
            ],
        )?;
        for k in ["id", "label"] {
            string(field(x, k, &b)?, &path(&b, k))?;
        }
        key32(field(x, "public_key", &b)?, &path(&b, "public_key"))?;
        nullable(field(x, "psk", &b)?, &path(&b, "psk"), key32)?;
        ip_addr(field(x, "allowed_ip", &b)?, &path(&b, "allowed_ip"))?;
        unsigned(field(x, "rate_kbps", &b)?, &path(&b, "rate_kbps"))?;
        if let Some(t) = x.get("tunnel") {
            let r = path(&b, "tunnel");
            let y = object(t, &r, &["psk"], &["psk"])?;
            key32(field(y, "psk", &r)?, &path(&r, "psk"))?;
        }
    }
    unique_objects(peers, &q, "id")?;
    Ok(())
}
fn users(v: &Value, p: &str) -> Result<()> {
    let items = array(v, p)?;
    for (i, item) in items.iter().enumerate() {
        rich_user(item, &format!("{p}[{i}]"))?;
    }
    unique_objects(items, p, "id")
}
fn settings(v: &Value, p: &str) -> Result<()> {
    let m = object(
        v,
        p,
        &["domain", "wg_subnet", "dns", "split_tunnel", "quic"],
        &["domain", "wg_subnet", "dns", "split_tunnel", "quic"],
    )?;
    nullable(field(m, "domain", p)?, &path(p, "domain"), positive_string)?;
    nullable(field(m, "wg_subnet", p)?, &path(p, "wg_subnet"), cidr)?;
    let q = path(p, "dns");
    let d = object(
        field(m, "dns", p)?,
        &q,
        &[
            "enabled",
            "primary_upstreams",
            "secondary_upstreams",
            "query_timeout_ms",
        ],
        &[
            "enabled",
            "primary_upstreams",
            "secondary_upstreams",
            "query_timeout_ms",
        ],
    )?;
    bool_field(field(d, "enabled", &q)?, &path(&q, "enabled"))?;
    for k in ["primary_upstreams", "secondary_upstreams"] {
        let a = path(&q, k);
        for (i, item) in array(field(d, k, &q)?, &a)?.iter().enumerate() {
            let b = format!("{a}[{i}]");
            let u = object(item, &b, &["url", "tls_insecure"], &["url", "tls_insecure"])?;
            string(field(u, "url", &b)?, &path(&b, "url"))?;
            bool_field(field(u, "tls_insecure", &b)?, &path(&b, "tls_insecure"))?;
        }
    }
    nullable(
        field(d, "query_timeout_ms", &q)?,
        &path(&q, "query_timeout_ms"),
        unsigned_unit,
    )?;
    let q = path(p, "split_tunnel");
    let s = object(
        field(m, "split_tunnel", p)?,
        &q,
        &[
            "enabled",
            "source",
            "refresh_interval_secs",
            "mark_outbound_proxies",
            "mark_cn",
            "mark_default",
        ],
        &[
            "enabled",
            "source",
            "refresh_interval_secs",
            "mark_outbound_proxies",
            "mark_cn",
            "mark_default",
        ],
    )?;
    for k in ["enabled", "mark_outbound_proxies"] {
        nullable(field(s, k, &q)?, &path(&q, k), bool_field)?;
    }
    if let Some(source) = field(s, "source", &q)?.as_str() {
        if source != "auto"
            && (source == "file://" || source.contains("://") && !source.starts_with("file://"))
        {
            return Err(err(&path(&q, "source"), "invalid source"));
        }
    }
    nullable(
        field(s, "source", &q)?,
        &path(&q, "source"),
        positive_string,
    )?;
    let refresh = field(s, "refresh_interval_secs", &q)?;
    nullable(refresh, &path(&q, "refresh_interval_secs"), unsigned_unit)?;
    if let Some(n) = refresh.as_u64() {
        if !(60..=31_536_000).contains(&n) {
            return Err(err(
                &path(&q, "refresh_interval_secs"),
                "outside refresh range",
            ));
        }
    }
    for k in ["mark_cn", "mark_default"] {
        let v = field(s, k, &q)?;
        nullable(v, &path(&q, k), uint32_unit)?;
        if v.as_u64() == Some(0) {
            return Err(err(&path(&q, k), "zero mark"));
        }
    }
    let cn = s["mark_cn"].as_u64().unwrap_or(256);
    let default = s["mark_default"].as_u64().unwrap_or(257);
    if cn == default {
        return Err(err(&path(&q, "mark_default"), "marks must differ"));
    }
    let q = path(p, "quic");
    let t = object(
        field(m, "quic", p)?,
        &q,
        &[
            "enabled",
            "mode",
            "max_conns",
            "idle_timeout_secs",
            "max_streams_per_conn",
            "hello_rate_per_ip_per_min",
            "hello_rate_global_per_min",
        ],
        &[
            "enabled",
            "mode",
            "max_conns",
            "idle_timeout_secs",
            "max_streams_per_conn",
            "hello_rate_per_ip_per_min",
            "hello_rate_global_per_min",
        ],
    )?;
    bool_field(field(t, "enabled", &q)?, &path(&q, "enabled"))?;
    let mode = string(field(t, "mode", &q)?, &path(&q, "mode"))?;
    if !["auto", "datagram", "stream"].contains(&mode) {
        return Err(err(&path(&q, "mode"), "invalid mode"));
    }
    for k in [
        "max_conns",
        "idle_timeout_secs",
        "max_streams_per_conn",
        "hello_rate_per_ip_per_min",
        "hello_rate_global_per_min",
    ] {
        let n = uint32(field(t, k, &q)?, &path(&q, k))?;
        if t["enabled"] == true && n == 0 && k != "hello_rate_global_per_min" {
            return Err(err(&path(&q, k), "zero limit"));
        }
    }
    if t["enabled"] == true
        && t["hello_rate_global_per_min"].as_u64() < t["hello_rate_per_ip_per_min"].as_u64()
    {
        return Err(err(
            &path(&q, "hello_rate_global_per_min"),
            "below per-IP limit",
        ));
    }
    Ok(())
}
fn firewall(v: &Value, p: &str) -> Result<()> {
    let items = array(v, p)?;
    for (i, item) in items.iter().enumerate() {
        let q = format!("{p}[{i}]");
        let m = object(
            item,
            &q,
            &["id", "priority", "table", "chain", "spec", "comment"],
            &["id", "priority", "table", "chain", "spec", "comment"],
        )?;
        for k in ["id", "table", "chain", "spec"] {
            string(field(m, k, &q)?, &path(&q, k))?;
        }
        signed(field(m, "priority", &q)?, &path(&q, "priority"))?;
        nullable(
            field(m, "comment", &q)?,
            &path(&q, "comment"),
            positive_string,
        )?;
    }
    unique_objects(items, p, "id")
}
fn config_response(v: &Value, p: &str) -> Result<()> {
    let m = object(
        v,
        p,
        &[
            "kind", "cursor", "users", "upsert", "delete", "settings", "firewall",
        ],
        &["kind"],
    )?;
    let kind = string(field(m, "kind", p)?, &path(p, "kind"))?;
    match kind {
        "full" => {
            for k in ["cursor", "users", "settings", "firewall"] {
                field(m, k, p)?;
            }
            for k in ["upsert", "delete"] {
                if m.contains_key(k) {
                    return Err(err(&path(p, k), "ambiguous full response"));
                }
            }
        }
        "delta" => {
            field(m, "cursor", p)?;
            if m.contains_key("users") {
                return Err(err(&path(p, "users"), "ambiguous delta response"));
            }
            if !["upsert", "delete", "settings", "firewall"]
                .iter()
                .any(|k| m.contains_key(*k))
            {
                return Err(err(&path(p, "kind"), "empty delta"));
            }
        }
        "reset" => {
            if m.len() != 1 {
                return Err(err(
                    &path(p, m.keys().find(|k| k.as_str() != "kind").unwrap()),
                    "reset carries content",
                ));
            }
        }
        "noop" => {
            if m.keys().any(|k| k != "kind" && k != "cursor") {
                return Err(err(
                    &path(
                        p,
                        m.keys()
                            .find(|k| k.as_str() != "kind" && k.as_str() != "cursor")
                            .unwrap(),
                    ),
                    "noop carries content",
                ));
            }
        }
        _ => return Err(err(&path(p, "kind"), "unknown kind")),
    }
    if let Some(x) = m.get("cursor") {
        cursor(x, &path(p, "cursor"))?;
    }
    for k in ["users", "upsert"] {
        if let Some(x) = m.get(k) {
            users(x, &path(p, k))?;
        }
    }
    if let Some(x) = m.get("delete") {
        let q = path(p, "delete");
        unique_strings(array(x, &q)?, &q)?;
        if let Some(up) = m.get("upsert") {
            for (i, u) in array(up, &path(p, "upsert"))?.iter().enumerate() {
                if array(x, &q)?.contains(&u["id"]) {
                    return Err(err(
                        &format!("{}[{i}].id", path(p, "upsert")),
                        "also deleted",
                    ));
                }
            }
        }
    }
    if let Some(x) = m.get("settings") {
        settings(x, &path(p, "settings"))?;
    }
    if let Some(x) = m.get("firewall") {
        firewall(x, &path(p, "firewall"))?;
    }
    Ok(())
}
fn outcome_identity(v: &Value, p: &str, failure: bool) -> Result<(String, Option<String>)> {
    let section = string(&v["section"], &path(p, "section"))?;
    let user = v
        .get("user_id")
        .map(|x| string(x, &path(p, "user_id")))
        .transpose()?;
    let rule = v
        .get("rule_id")
        .map(|x| string(x, &path(p, "rule_id")))
        .transpose()?;
    match section {
        "settings" => {
            if user.is_some() {
                return Err(err(&path(p, "user_id"), "identity is not allowed"));
            }
            if rule.is_some() {
                return Err(err(&path(p, "rule_id"), "identity is not allowed"));
            }
        }
        "firewall" => {
            if user.is_some() {
                return Err(err(&path(p, "user_id"), "identity is not allowed"));
            }
        }
        "user" | "ss" | "proxy" | "wg" | "tunnel" => {
            if user.is_none() {
                return Err(err(&path(p, "user_id"), "identity is required"));
            }
            if rule.is_some() {
                return Err(err(&path(p, "rule_id"), "identity is not allowed"));
            }
        }
        _ => return Err(err(&path(p, "section"), "invalid section")),
    }
    let result = string(&v["result"], &path(p, "result"))?;
    let permitted = if failure {
        &["rejected", "runtime_failure"][..]
    } else {
        &["completed", "rejected", "runtime_failure"][..]
    };
    if !permitted.contains(&result) {
        return Err(err(&path(p, "result"), "invalid result"));
    }
    if v.get("content_digest").is_some() != (result == "rejected") {
        return Err(err(&path(p, "content_digest"), "digest presence mismatch"));
    }
    if let Some(d) = v.get("content_digest") {
        digest(d, &path(p, "content_digest"))?;
    }
    if v.get("code").is_some() != (failure || result != "completed") {
        return Err(err(&path(p, "code"), "code presence mismatch"));
    }
    if let Some(c) = v.get("code") {
        code(c, &path(p, "code"))?;
    }
    if failure {
        cursor(&v["cursor"], &path(p, "cursor"))?;
    }
    Ok((section.into(), user.or(rule).map(str::to_owned)))
}
fn outcomes(v: &Value, p: &str, failure: bool) -> Result<()> {
    let items = array(v, p)?;
    let mut seen = BTreeSet::new();
    for (i, item) in items.iter().enumerate() {
        let q = format!("{p}[{i}]");
        let allowed = if failure {
            &[
                "section",
                "user_id",
                "rule_id",
                "result",
                "code",
                "cursor",
                "content_digest",
            ][..]
        } else {
            &[
                "section",
                "user_id",
                "rule_id",
                "result",
                "code",
                "content_digest",
            ][..]
        };
        let required = if failure {
            &["section", "result", "code", "cursor"][..]
        } else {
            &["section", "result"][..]
        };
        object(item, &q, allowed, required)?;
        let id = outcome_identity(item, &q, failure)?;
        if !seen.insert(id) {
            return Err(err(&path(&q, "section"), "duplicate outcome identity"));
        }
    }
    Ok(())
}
fn status_request(v: &Value, p: &str) -> Result<()> {
    let m = object(
        v,
        p,
        &["cursor", "service", "runtime"],
        &["service", "runtime"],
    )?;
    if let Some(x) = m.get("cursor") {
        cursor(x, &path(p, "cursor"))?;
    }
    descriptor(field(m, "service", p)?, &path(p, "service"))?;
    let q = path(p, "runtime");
    let r = object(
        field(m, "runtime", p)?,
        &q,
        &[
            "ss_running",
            "wg_running",
            "proxy_running",
            "quic_running",
            "issues",
            "managed_failures",
        ],
        &[
            "ss_running",
            "wg_running",
            "proxy_running",
            "quic_running",
            "issues",
            "managed_failures",
        ],
    )?;
    for k in ["ss_running", "wg_running", "proxy_running", "quic_running"] {
        bool_field(field(r, k, &q)?, &path(&q, k))?;
    }
    let a = path(&q, "issues");
    for (i, item) in array(field(r, "issues", &q)?, &a)?.iter().enumerate() {
        code(item, &format!("{a}[{i}]"))?;
    }
    outcomes(
        field(r, "managed_failures", &q)?,
        &path(&q, "managed_failures"),
        true,
    )
}
fn report_request(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["cursor", "outcomes"], &["cursor", "outcomes"])?;
    cursor(field(m, "cursor", p)?, &path(p, "cursor"))?;
    outcomes(field(m, "outcomes", p)?, &path(p, "outcomes"), false)
}
fn event(v: &Value, p: &str) -> Result<()> {
    let m = object(v, p, &["cursor"], &["cursor"])?;
    cursor(field(m, "cursor", p)?, &path(p, "cursor"))?;
    const FRAME_OVERHEAD: usize = b"event: config_changed\ndata: \n\n".len();
    let data = serde_json::to_string(v).expect("JSON value serialization cannot fail");
    if FRAME_OVERHEAD + data.len() > 4096 {
        return Err(err(&path(p, "cursor"), "event frame exceeds 4096 bytes"));
    }
    Ok(())
}

fn length(n: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&(n as u64).to_be_bytes());
}
fn encode_string(s: &str, out: &mut Vec<u8>) {
    out.push(b's');
    length(s.len(), out);
    out.extend_from_slice(s.as_bytes());
}
fn encode(v: &Value, field: &str, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.push(b'n'),
        Value::Bool(x) => out.push(if *x { b't' } else { b'f' }),
        Value::Number(n) => {
            if field == "priority" {
                out.push(b'i');
                out.extend_from_slice(&n.as_i64().unwrap().to_be_bytes());
            } else {
                out.push(b'u');
                out.extend_from_slice(&n.as_u64().unwrap().to_be_bytes());
            }
        }
        Value::String(s) => encode_string(s, out),
        Value::Array(a) => {
            out.push(b'a');
            length(a.len(), out);
            for x in a {
                encode(x, "", out);
            }
        }
        Value::Object(m) => {
            out.push(b'o');
            length(m.len(), out);
            let mut keys: Vec<_> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            for k in keys {
                encode_string(k, out);
                encode(&m[k], k, out);
            }
        }
    }
}
fn hash(section: &str, mut value: Value) -> String {
    if section == "users" {
        let a = value.as_array_mut().unwrap();
        a.sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));
        for user in a {
            user["wg_peers"]
                .as_array_mut()
                .unwrap()
                .sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));
        }
    } else if section == "firewall" {
        value
            .as_array_mut()
            .unwrap()
            .sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));
    }
    let mut bytes = Vec::new();
    encode_string(section, &mut bytes);
    encode(&value, "", &mut bytes);
    format!("{:x}", Sha256::digest(bytes))
}
pub fn hash_users(value: &Value) -> Result<String> {
    users(value, "users")?;
    Ok(hash("users", value.clone()))
}
pub fn hash_settings(value: &Value) -> Result<String> {
    settings(value, "settings")?;
    Ok(hash("settings", value.clone()))
}
pub fn hash_firewall(value: &Value) -> Result<String> {
    firewall(value, "firewall")?;
    Ok(hash("firewall", value.clone()))
}
