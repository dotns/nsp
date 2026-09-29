use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use serde_json::Value;
use sha2::{Digest, Sha256};

const DOC: &str = include_str!("../../../docs/control-center.md");
const API_ROUTER: &str = include_str!("../../api/src/lib.rs");

#[derive(Clone)]
struct Field {
    kind: String,
    presence: String,
}

type Schema = BTreeMap<String, Field>;

fn tables() -> BTreeMap<String, Schema> {
    let mut result: BTreeMap<String, Schema> = BTreeMap::new();
    let mut section = String::new();
    for line in DOC.lines() {
        if let Some(heading) = line.strip_prefix("### ") {
            section = heading.trim().to_owned();
        }
        if !line.starts_with("| `") {
            continue;
        }
        let cells: Vec<_> = line.split('|').map(str::trim).collect();
        if cells.len() < 5 {
            continue;
        }
        let name = cells[1].trim_matches('`');
        if name.is_empty() {
            continue;
        }
        let old = result.entry(section.clone()).or_default().insert(
            name.to_owned(),
            Field {
                kind: cells[2].to_owned(),
                presence: cells[3].to_owned(),
            },
        );
        assert!(old.is_none(), "duplicate field {section}.{name}");
    }
    result
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/control-center/fixtures")
}

fn schema<'a>(all: &'a BTreeMap<String, Schema>, section: &str) -> &'a Schema {
    all.get(section)
        .unwrap_or_else(|| panic!("missing field table {section}"))
}

fn valid_key(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 44 {
        return false;
    }
    let tail = match b[42] {
        b'A'..=b'Z' => b[42] - b'A',
        b'a'..=b'z' => b[42] - b'a' + 26,
        b'0'..=b'9' => b[42] - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return false,
    };
    b[43] == b'='
        && tail & 0b11 == 0
        && b[..43]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
}

fn valid_key16(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 24 {
        return false;
    }
    let tail = match b[21] {
        b'A'..=b'Z' => b[21] - b'A',
        b'a'..=b'z' => b[21] - b'a' + 26,
        b'0'..=b'9' => b[21] - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return false,
    };
    b[22..] == *b"=="
        && tail & 0b1111 == 0
        && b[..22]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
}

fn kind_ok(kind: &str, value: &Value) -> bool {
    match kind {
        "object" | "descriptor" => value.is_object(),
        "string" | "enum" => value.as_str().is_some_and(|s| !s.is_empty()),
        "node_id" => value.as_str().is_some_and(safe_node_id),
        "code" => value.as_str().is_some_and(safe_code),
        "ip" => value
            .as_str()
            .is_some_and(|s| s.parse::<Ipv4Addr>().is_ok()),
        "cidr" => value.as_str().is_some_and(|s| {
            s.split_once('/').is_some_and(|(ip, bits)| {
                ip.parse::<Ipv4Addr>().is_ok() && bits.parse::<u8>().is_ok_and(|n| n <= 32)
            })
        }),
        "key32" => value.as_str().is_some_and(valid_key),
        "key16" => value.as_str().is_some_and(valid_key16),
        "digest" => value.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }),
        "port" => value.as_u64().is_some_and(|n| (1..=65535).contains(&n)),
        "uint" => value.as_u64().is_some(),
        "uint32" => value.as_u64().is_some_and(|n| n <= u64::from(u32::MAX)),
        "int" => value.as_i64().is_some(),
        "bool" => value.is_boolean(),
        x if x.starts_with("array<") => value.is_array(),
        _ => false,
    }
}

fn safe_code(code: &str) -> bool {
    code.len() <= 64
        && code.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn safe_node_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[test]
fn shadowsocks_wire_fields_require_key16() {
    let all = tables();
    assert_eq!(
        schema(&all, "Registration request")["service.ss_identity_key"].kind,
        "key16"
    );
    assert_eq!(schema(&all, "Rich user")["ss.psk"].kind, "key16");
    let key16_fields: Vec<_> = all
        .values()
        .flat_map(|section| section.values())
        .filter(|field| field.kind == "key16")
        .collect();
    assert_eq!(key16_fields.len(), 2);
    for field in [
        "wg_peers[].public_key",
        "wg_peers[].psk",
        "wg_peers[].tunnel.psk",
    ] {
        assert_eq!(schema(&all, "Rich user")[field].kind, "key32");
    }
    assert!(kind_ok("key16", &Value::from("RkFLRUZBS0VGQUtFRkFLRQ==")));
    assert!(!kind_ok(
        "key16",
        &Value::from("RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0U=")
    ));
}

fn check_object(
    value: &Value,
    fields: &Schema,
    prefix: &str,
    seen: &mut BTreeSet<String>,
) -> Result<(), String> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("{prefix} is not an object"))?;
    for (key, item) in map {
        let path = if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        };
        let field = fields
            .get(&path)
            .ok_or_else(|| format!("unknown field {path}"))?;
        seen.insert(path.clone());
        if item.is_null() {
            if field.presence != "nullable" {
                return Err(format!("null field {path}"));
            }
            continue;
        }
        if !kind_ok(&field.kind, item) {
            return Err(format!("wrong type {path}"));
        }
        if item.is_object() {
            check_object(item, fields, &path, seen)?;
        }
        if let Some(items) = item.as_array() {
            if field.kind == "array<string>" && items.iter().any(|x| !kind_ok("string", x)) {
                return Err(format!("invalid string in {path}"));
            }
            if field.kind == "array<code>" && items.iter().any(|x| !kind_ok("code", x)) {
                return Err(format!("invalid code in {path}"));
            }
            if field.kind == "array<ip>" && items.iter().any(|x| !kind_ok("ip", x)) {
                return Err(format!("invalid address in {path}"));
            }
            let object_elements = matches!(
                field.kind.as_str(),
                "array<user>"
                    | "array<peer>"
                    | "array<rule>"
                    | "array<outcome>"
                    | "array<managed_failure>"
                    | "array<upstream>"
            );
            for element in items {
                if object_elements {
                    check_object(element, fields, &format!("{path}[]"), seen)?;
                }
            }
        }
    }
    for (path, field) in fields {
        if !path.starts_with(prefix) || path == prefix {
            continue;
        }
        let rest = if prefix.is_empty() {
            path.as_str()
        } else {
            &path[prefix.len() + 1..]
        };
        if !rest.contains('.')
            && (field.presence == "required"
                || field.presence == "required in grant"
                || field.presence == "nullable")
            && !map.contains_key(rest)
        {
            return Err(format!("missing field {path}"));
        }
    }
    Ok(())
}

fn combine(parent: &Schema, child: &Schema, key: &str) -> Schema {
    let mut out = parent.clone();
    for (path, field) in child {
        out.insert(
            if key.is_empty() {
                path.clone()
            } else {
                format!("{key}.{path}")
            },
            field.clone(),
        );
    }
    out
}

fn response_schema(all: &BTreeMap<String, Schema>) -> Schema {
    let response = schema(all, "Config response");
    let users = schema(all, "Rich user");
    let settings = schema(all, "Managed settings");
    let firewall = schema(all, "Firewall rule");
    let mut out = response.clone();
    for base in ["users[]", "upsert[]"] {
        out = combine(&out, users, base);
    }
    out = combine(&out, settings, "settings");
    combine(&out, firewall, "firewall[]")
}

fn validate(
    message: &str,
    body: &Value,
    all: &BTreeMap<String, Schema>,
    seen: &mut BTreeSet<String>,
) -> Result<(), String> {
    let (name, fields) = match message {
        "registration_request" => (
            "Registration request",
            schema(all, "Registration request").clone(),
        ),
        "registration_response" => (
            "Registration response",
            schema(all, "Registration response").clone(),
        ),
        "error" => ("Error", schema(all, "Error").clone()),
        "config_request" => ("Config request", schema(all, "Config request").clone()),
        "config_response" => ("Config response", response_schema(all)),
        "status_request" => (
            "Status request",
            combine(
                schema(all, "Status request"),
                schema(all, "Registration request"),
                "",
            ),
        ),
        "report_request" => ("Report request", schema(all, "Report request").clone()),
        "event" => ("Event stream", schema(all, "Event stream").clone()),
        "hash_users" => ("Rich user", schema(all, "Rich user").clone()),
        "hash_settings" => ("Managed settings", schema(all, "Managed settings").clone()),
        "hash_firewall" => ("Firewall rule", schema(all, "Firewall rule").clone()),
        other => return Err(format!("unknown message {other}")),
    };
    let mut observed = BTreeSet::new();
    if message == "hash_users" || message == "hash_firewall" {
        let values = body.as_array().ok_or("hash body is not an array")?;
        for item in values {
            check_object(item, &fields, "", &mut observed)?;
        }
    } else {
        check_object(body, &fields, "", &mut observed)?;
    }
    if message == "config_response" {
        let kind = body["kind"].as_str().ok_or("missing response kind")?;
        match kind {
            "full" => {
                for key in ["cursor", "users", "settings", "firewall"] {
                    if body.get(key).is_none() {
                        return Err(format!("full lacks {key}"));
                    }
                }
                if body.get("upsert").is_some() || body.get("delete").is_some() {
                    return Err("ambiguous full response".into());
                }
            }
            "delta" => {
                if body.get("cursor").is_none()
                    || (body.get("upsert").is_none()
                        && body.get("delete").is_none()
                        && body.get("settings").is_none()
                        && body.get("firewall").is_none())
                {
                    return Err("empty delta".into());
                }
                if body.get("users").is_some() {
                    return Err("ambiguous delta".into());
                }
            }
            "noop" => {
                if body
                    .as_object()
                    .is_some_and(|m| m.keys().any(|x| x != "kind" && x != "cursor"))
                {
                    return Err("no-op content".into());
                }
            }
            "reset" => {
                if body.as_object().is_some_and(|m| m.len() != 1) {
                    return Err("reset content".into());
                }
            }
            _ => return Err("invalid response kind".into()),
        }
        for group in ["users", "upsert"] {
            if let Some(users) = body.get(group).and_then(Value::as_array) {
                unique(users, "id")?;
                for user in users {
                    check_ss_rate(user)?;
                    unique(user["wg_peers"].as_array().ok_or("missing peers")?, "id")?;
                    for peer in user["wg_peers"].as_array().unwrap() {
                        if !valid_key(peer["public_key"].as_str().unwrap_or("")) {
                            return Err("malformed peer key".into());
                        }
                    }
                }
            }
        }
        if let Some(deleted) = body.get("delete").and_then(Value::as_array) {
            unique_strings(deleted, "deleted user")?;
            if let Some(upserts) = body.get("upsert").and_then(Value::as_array) {
                let deleted_ids: BTreeSet<_> =
                    deleted.iter().map(|id| id.as_str().unwrap()).collect();
                if upserts
                    .iter()
                    .any(|user| deleted_ids.contains(user["id"].as_str().unwrap()))
                {
                    return Err("user both upserted and deleted".into());
                }
            }
        }
        if let Some(rules) = body.get("firewall").and_then(Value::as_array) {
            unique(rules, "id")?;
        }
        if let Some(subnet) = body["settings"]["wg_subnet"].as_str() {
            let mut addresses = BTreeSet::new();
            for group in ["users", "upsert"] {
                if let Some(users) = body.get(group).and_then(Value::as_array) {
                    for user in users {
                        for peer in user["wg_peers"].as_array().unwrap() {
                            let ip = peer["allowed_ip"].as_str().unwrap();
                            if !inside_slice(ip, subnet) || !addresses.insert(ip) {
                                return Err(
                                    "peer address outside or duplicated in node slice".into()
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    if message == "hash_users" {
        let users = body.as_array().unwrap();
        unique(users, "id")?;
        for user in users {
            check_ss_rate(user)?;
            unique(user["wg_peers"].as_array().ok_or("missing peers")?, "id")?;
        }
    }
    if message == "hash_firewall" {
        unique(body.as_array().unwrap(), "id")?;
    }
    if message == "hash_settings"
        || (message == "config_response" && body.get("settings").is_some())
    {
        let settings = if message == "hash_settings" {
            body
        } else {
            &body["settings"]
        };
        if !["auto", "datagram", "stream"]
            .contains(&settings["quic"]["mode"].as_str().unwrap_or(""))
        {
            return Err("invalid QUIC mode".into());
        }
        if let Some(source) = settings["split_tunnel"]["source"].as_str() {
            if source.is_empty()
                || (source != "auto"
                    && (source == "file://"
                        || (source.contains("://") && !source.starts_with("file://"))))
            {
                return Err("invalid split tunnel source".into());
            }
        }
        let split = &settings["split_tunnel"];
        let mark_cn = split["mark_cn"].as_u64().unwrap_or(256);
        let mark_default = split["mark_default"].as_u64().unwrap_or(257);
        if mark_cn == 0 || mark_default == 0 || mark_cn == mark_default {
            return Err("invalid split tunnel marks".into());
        }
        let refresh = split["refresh_interval_secs"].as_u64().unwrap_or(86_400);
        if !(60..=86_400 * 365).contains(&refresh) {
            return Err("invalid split tunnel refresh interval".into());
        }
        let quic = &settings["quic"];
        if quic["enabled"] == true {
            for field in [
                "max_conns",
                "idle_timeout_secs",
                "max_streams_per_conn",
                "hello_rate_per_ip_per_min",
            ] {
                if quic[field].as_u64() == Some(0) {
                    return Err(format!("invalid QUIC {field}"));
                }
            }
            if quic["hello_rate_global_per_min"].as_u64()
                < quic["hello_rate_per_ip_per_min"].as_u64()
            {
                return Err("invalid QUIC global Hello limit".into());
            }
        }
    }
    if message == "status_request" || message == "registration_request" {
        let svc = &body["service"];
        if svc.get("ss_dedicated_port_start").is_some()
            && svc["ss_dedicated_port_start"].as_u64() > svc["ss_dedicated_port_end"].as_u64()
        {
            return Err("reversed SS port range".into());
        }
        if let Some(addresses) = svc["wg_reserved_addresses"].as_array() {
            unique_strings(addresses, "reserved address")?;
        }
        let capabilities: Vec<_> = svc["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        if capabilities.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err("capabilities must be sorted and unique".into());
        }
        for (capability, fields) in [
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
            let advertised = capabilities.contains(&capability);
            if fields
                .iter()
                .any(|field| svc.get(*field).is_some() != advertised)
            {
                return Err(format!(
                    "incomplete or unadvertised {capability} descriptor"
                ));
            }
        }
        if capabilities
            .iter()
            .any(|cap| !["ss", "wg", "socks5", "http_connect", "quic"].contains(cap))
        {
            return Err("unknown capability".into());
        }
    }
    if message == "error"
        && ![
            "bootstrap_expired",
            "bootstrap_consumed",
            "bootstrap_unknown",
            "node_not_empty",
            "unauthorized",
        ]
        .contains(&body["code"].as_str().unwrap_or(""))
    {
        return Err("unknown error code".into());
    }
    if message == "report_request" {
        let mut reported = BTreeSet::new();
        for outcome in body["outcomes"].as_array().ok_or("missing outcomes")? {
            let section = outcome["section"].as_str().ok_or("missing section")?;
            let user = outcome.get("user_id").and_then(Value::as_str);
            let rule = outcome.get("rule_id").and_then(Value::as_str);
            match section {
                "settings" if user.is_none() && rule.is_none() => (),
                "firewall" if user.is_none() => (),
                "user" | "ss" | "proxy" | "wg" | "tunnel" if user.is_some() && rule.is_none() => (),
                _ => return Err("invalid report identity".into()),
            }
            let identity = (section, user.or(rule));
            if !reported.insert(identity) {
                return Err("duplicate section outcome".into());
            }
            let result = outcome["result"].as_str().unwrap_or("");
            if !["completed", "rejected", "runtime_failure"].contains(&result) {
                return Err("invalid outcome".into());
            }
            if (result == "rejected") != outcome.get("content_digest").is_some() {
                return Err("rejected digest mismatch".into());
            }
            if (result != "completed") != outcome.get("code").is_some() {
                return Err("outcome code mismatch".into());
            }
        }
    }
    if message == "status_request" {
        let mut identities = BTreeSet::new();
        for failure in body["runtime"]["managed_failures"]
            .as_array()
            .ok_or("missing managed failures")?
        {
            let section = failure["section"].as_str().ok_or("missing section")?;
            let user = failure.get("user_id").and_then(Value::as_str);
            let rule = failure.get("rule_id").and_then(Value::as_str);
            match section {
                "settings" if user.is_none() && rule.is_none() => (),
                "firewall" if user.is_none() => (),
                "user" | "ss" | "proxy" | "wg" | "tunnel" if user.is_some() && rule.is_none() => (),
                _ => return Err("invalid managed failure identity".into()),
            }
            if !identities.insert((section, user.or(rule))) {
                return Err("duplicate managed failure".into());
            }
            let result = failure["result"].as_str().unwrap_or("");
            if !["rejected", "runtime_failure"].contains(&result) {
                return Err("invalid managed failure result".into());
            }
            if (result == "rejected") != failure.get("content_digest").is_some() {
                return Err("managed failure digest mismatch".into());
            }
        }
    }
    let _ = name;
    seen.extend(observed);
    Ok(())
}

fn unique(items: &[Value], key: &str) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    for item in items {
        let id = item[key].as_str().ok_or("missing identity")?;
        if !ids.insert(id) {
            return Err(format!("duplicate {key}: {id}"));
        }
    }
    Ok(())
}

fn check_ss_rate(user: &Value) -> Result<(), String> {
    let ss = &user["ss"];
    if ss.is_object()
        && ss["rate_kbps"].as_u64().is_some_and(|rate| rate > 0)
        && ss.get("port").is_none()
    {
        return Err("positive SS rate requires a dedicated port".into());
    }
    Ok(())
}

fn unique_strings(items: &[Value], label: &str) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    for item in items {
        let id = item.as_str().ok_or("expected identity string")?;
        if !ids.insert(id) {
            return Err(format!("duplicate {label}: {id}"));
        }
    }
    Ok(())
}

fn inside_slice(ip: &str, cidr: &str) -> bool {
    let Some((network, bits)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(network), Ok(bits)) = (
        ip.parse::<Ipv4Addr>(),
        network.parse::<Ipv4Addr>(),
        bits.parse::<u32>(),
    ) else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    u32::from(ip) & mask == u32::from(network) & mask
}

fn length(n: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&(n as u64).to_be_bytes());
}
fn encode_string(s: &str, out: &mut Vec<u8>) {
    out.push(b's');
    length(s.len(), out);
    out.extend_from_slice(s.as_bytes());
}

fn encode(v: &Value, fields: &Schema, path: &str, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.push(b'n'),
        Value::Bool(v) => out.push(if *v { b't' } else { b'f' }),
        Value::Number(n) => match fields.get(path).map(|field| field.kind.as_str()) {
            Some("int") => {
                out.push(b'i');
                out.extend_from_slice(&n.as_i64().expect("signed field range").to_be_bytes());
            }
            Some("uint" | "uint32" | "port") => {
                out.push(b'u');
                out.extend_from_slice(&n.as_u64().expect("unsigned field range").to_be_bytes());
            }
            kind => panic!("missing integer encoding for {path}: {kind:?}"),
        },
        Value::String(s) => encode_string(s, out),
        Value::Array(a) => {
            out.push(b'a');
            length(a.len(), out);
            let element_path = if path.is_empty() {
                String::new()
            } else {
                format!("{path}[]")
            };
            for item in a {
                encode(item, fields, &element_path, out);
            }
        }
        Value::Object(m) => {
            out.push(b'o');
            length(m.len(), out);
            let mut keys: Vec<_> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            for key in keys {
                encode_string(key, out);
                let field_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                encode(&m[key], fields, &field_path, out);
            }
        }
    }
}

fn digest(section: &str, value: &Value) -> String {
    let mut sorted = value.clone();
    if section == "users" {
        let users = sorted.as_array_mut().unwrap();
        users.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        for user in users {
            user["wg_peers"]
                .as_array_mut()
                .unwrap()
                .sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        }
    }
    if section == "firewall" {
        sorted
            .as_array_mut()
            .unwrap()
            .sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    }
    let all = tables();
    let section_schema = match section {
        "users" => schema(&all, "Rich user"),
        "settings" => schema(&all, "Managed settings"),
        "firewall" => schema(&all, "Firewall rule"),
        _ => panic!("unknown hash section: {section}"),
    };
    let mut bytes = Vec::new();
    encode_string(section, &mut bytes);
    encode(&sorted, section_schema, "", &mut bytes);
    format!("{:x}", Sha256::digest(bytes))
}

fn source_routes(path: &Path, prefix: &str) -> BTreeSet<(String, String)> {
    let source = fs::read_to_string(path).unwrap();
    let mut routes = BTreeSet::new();
    let mut rest = source.as_str();
    while let Some(start) = rest.find(".route(") {
        rest = &rest[start + 7..];
        let Some(open) = rest.find('"') else { break };
        let tail = &rest[open + 1..];
        let Some(end) = tail.find('"') else { break };
        let route = &tail[..end];
        let mut depth = 1usize;
        let mut size = 0;
        for (i, c) in rest.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        size = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        if size == 0 {
            break;
        }
        let expr = &rest[end + open + 2..size];
        for (method, needle) in [
            ("GET", "get("),
            ("POST", "post("),
            ("PUT", "put("),
            ("PATCH", "patch("),
            ("DELETE", "delete("),
        ] {
            if expr.contains(needle) {
                routes.insert((method.to_owned(), format!("{prefix}{route}")));
            }
        }
        rest = &rest[size + 1..];
    }
    routes
}

fn check_routes() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../api/src");
    let mut actual = BTreeSet::new();
    let sources = [
        ("users.rs", "/api/users"),
        ("ss.rs", ""),
        ("wg.rs", ""),
        ("proxy.rs", "/api/protocol/proxy"),
        ("settings.rs", ""),
        ("dns.rs", ""),
        ("split_tunnel.rs", ""),
        ("obfuscation.rs", ""),
        ("iptables.rs", "/api/iptables"),
        ("routes.rs", ""),
        ("audit.rs", ""),
        ("asset.rs", ""),
    ];
    let router_body = API_ROUTER
        .split("pub fn router(state: Arc<AppState>) -> Router {")
        .nth(1)
        .expect("top-level API router")
        .split(".layer(")
        .next()
        .unwrap();
    let mut mounted = BTreeSet::new();
    for (index, _) in router_body.match_indices("::") {
        let left = router_body[..index]
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap();
        let right = router_body[index + 2..]
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap();
        if right.ends_with("router") {
            mounted.insert(format!("{left}::{right}"));
        }
    }
    let expected_mounts: BTreeSet<String> = [
        "routes::public_router",
        "routes::api_router",
        "audit::protected_router",
        "asset::protected_router",
        "dns::protected_router",
        "settings::protected_router",
        "obfuscation::protected_router",
        "ss::protected_admin_router",
        "wg::protected_admin_router",
        "split_tunnel::protected_router",
        "ss::protected_router",
        "wg::protected_router",
        "proxy::protected_router",
        "users::protected_router",
        "iptables::protected_router",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(mounted, expected_mounts, "top-level API mounts changed");
    let source_modules: BTreeSet<_> = sources
        .iter()
        .map(|(file, _)| file.trim_end_matches(".rs"))
        .collect();
    let mounted_modules: BTreeSet<_> = mounted
        .iter()
        .map(|name| name.split_once("::").unwrap().0)
        .collect();
    assert_eq!(
        source_modules, mounted_modules,
        "mounted router lacks route source"
    );
    for (file, prefix) in sources {
        for (method, path) in source_routes(&base.join(file), prefix) {
            if file == "ss.rs" && path.starts_with('/') && !path.starts_with("/api/") {
                actual.insert((method, format!("/api/protocol/ss{path}")));
            } else if file == "wg.rs" && !path.starts_with("/api/") {
                actual.insert((method, format!("/api/protocol/wg{path}")));
            } else {
                actual.insert((method, path));
            }
        }
    }
    let part = DOC
        .split("## Local API mutation classification")
        .nth(1)
        .expect("route table missing");
    let part = part.split("## Removed configuration").next().unwrap();
    let mut documented = BTreeMap::new();
    for line in part.lines() {
        let cells: Vec<_> = line.split('|').map(str::trim).collect();
        if cells.len() >= 5 && ["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&cells[1]) {
            assert!(["business", "host", "auth", "read"].contains(&cells[3]));
            assert!(
                documented
                    .insert(
                        (cells[1].to_owned(), cells[2].to_owned()),
                        cells[3].to_owned()
                    )
                    .is_none(),
                "duplicate route {line}"
            );
        }
    }
    assert_eq!(
        documented.keys().cloned().collect::<BTreeSet<_>>(),
        actual,
        "route table differs from source"
    );
}

fn record_coverage(
    message: &str,
    paths: &BTreeSet<String>,
    coverage: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let primary = match message {
        "registration_request" => "Registration request",
        "registration_response" => "Registration response",
        "error" => "Error",
        "config_request" => "Config request",
        "config_response" => "Config response",
        "status_request" => "Status request",
        "report_request" => "Report request",
        "event" => "Event stream",
        "hash_users" => "Rich user",
        "hash_settings" => "Managed settings",
        "hash_firewall" => "Firewall rule",
        _ => unreachable!(),
    };
    for path in paths {
        coverage
            .entry(primary.to_owned())
            .or_default()
            .insert(path.clone());
        if message == "status_request" && path.starts_with("service.") {
            coverage
                .entry("Registration request".into())
                .or_default()
                .insert(path.clone());
        }
        if message == "config_response" {
            for (prefix, section) in [
                ("users[].", "Rich user"),
                ("upsert[].", "Rich user"),
                ("settings.", "Managed settings"),
                ("firewall[].", "Firewall rule"),
            ] {
                if let Some(field) = path.strip_prefix(prefix) {
                    coverage
                        .entry(section.into())
                        .or_default()
                        .insert(field.into());
                }
            }
        }
    }
}

#[test]
fn status_managed_failures_require_unique_failure_outcomes() {
    let all = tables();
    for (name, expected) in [
        ("status-managed-failures", None),
        ("status-managed-firewall-failure", None),
        (
            "invalid-status-managed-failures-credential",
            Some("wrong type runtime.managed_failures[].code"),
        ),
        (
            "invalid-status-managed-failures-duplicate",
            Some("duplicate managed failure"),
        ),
        (
            "invalid-status-managed-failures-completed",
            Some("invalid managed failure result"),
        ),
        (
            "invalid-status-managed-failures-settings-identity",
            Some("invalid managed failure identity"),
        ),
        (
            "invalid-status-managed-failures-rejected-digest",
            Some("managed failure digest mismatch"),
        ),
    ] {
        let fixture: Value =
            serde_json::from_str(&fs::read_to_string(root().join(format!("{name}.json"))).unwrap())
                .unwrap();
        let result = validate(
            "status_request",
            &fixture["body"],
            &all,
            &mut BTreeSet::new(),
        );
        assert_eq!(result.err().as_deref(), expected, "{name}");
    }

    let valid: Value = serde_json::from_str(
        &fs::read_to_string(root().join("status-managed-failures.json")).unwrap(),
    )
    .unwrap();
    let invalid: Value = serde_json::from_str(
        &fs::read_to_string(root().join("invalid-status-managed-failures-credential.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        valid["body"]["runtime"]["managed_failures"][0]["code"],
        "invalid_policy"
    );
    assert_eq!(
        invalid["body"]["runtime"]["managed_failures"][0]["code"],
        valid["headers"]["Authorization"]
    );
    let mut restored = invalid["body"].clone();
    restored["runtime"]["managed_failures"][0]["code"] =
        valid["body"]["runtime"]["managed_failures"][0]["code"].clone();
    assert_eq!(restored, valid["body"]);
    assert!(validate("status_request", &restored, &all, &mut BTreeSet::new()).is_ok());
}

#[test]
fn node_machine_codes_reject_credentials_and_messages() {
    let all = tables();
    assert!(DOC.contains(
        "Producers select node-sent codes from closed enums of fixed strings defined in source."
    ));
    assert!(DOC.contains(
        "They never build a code from credentials, request content, user text, or diagnostics."
    ));
    assert!(DOC.contains("Receivers validate the grammar only; grammatical validity is not evidence that a payload is credential-free."));
    for (invalid_name, valid_name, pointer, expected) in [
        (
            "invalid-report-code-credential",
            "report",
            "/outcomes/1/code",
            "wrong type outcomes[].code",
        ),
        (
            "invalid-report-code-message",
            "report",
            "/outcomes/1/code",
            "wrong type outcomes[].code",
        ),
        (
            "invalid-status-managed-failures-credential",
            "status-managed-failures",
            "/runtime/managed_failures/0/code",
            "wrong type runtime.managed_failures[].code",
        ),
        (
            "invalid-status-managed-failures-message",
            "status-managed-failures",
            "/runtime/managed_failures/0/code",
            "wrong type runtime.managed_failures[].code",
        ),
        (
            "invalid-status-issue-code-credential",
            "status-issue-code",
            "/runtime/issues/0",
            "invalid code in runtime.issues",
        ),
        (
            "invalid-status-issue-code-message",
            "status-issue-code",
            "/runtime/issues/0",
            "invalid code in runtime.issues",
        ),
    ] {
        let read = |name: &str| -> Value {
            serde_json::from_str(&fs::read_to_string(root().join(format!("{name}.json"))).unwrap())
                .unwrap()
        };
        let valid = read(valid_name);
        let invalid = read(invalid_name);
        let message = valid["message"].as_str().unwrap();
        assert_eq!(valid["valid"], true);
        assert_eq!(invalid["valid"], false);
        assert_eq!(invalid["message"], valid["message"]);
        assert!(validate(message, &valid["body"], &all, &mut BTreeSet::new()).is_ok());

        let invalid_code = invalid["body"].pointer(pointer).unwrap();
        if invalid_name.ends_with("credential") {
            assert_eq!(invalid_code, &valid["headers"]["Authorization"]);
        } else {
            assert_eq!(invalid_code, "driver failed to apply");
        }
        let mut restored = invalid["body"].clone();
        *restored.pointer_mut(pointer).unwrap() = valid["body"].pointer(pointer).unwrap().clone();
        assert_eq!(restored, valid["body"]);
        assert_eq!(
            validate(message, &invalid["body"], &all, &mut BTreeSet::new())
                .err()
                .as_deref(),
            Some(expected),
            "{invalid_name}"
        );
    }

    let report: Value =
        serde_json::from_str(&fs::read_to_string(root().join("report.json")).unwrap()).unwrap();
    for (code, valid) in [
        ("a".to_owned(), true),
        ("a".repeat(64), true),
        ("a".repeat(65), false),
        ("A".to_owned(), false),
        ("bad-code".to_owned(), false),
    ] {
        let mut body = report["body"].clone();
        body["outcomes"][1]["code"] = Value::String(code.clone());
        assert_eq!(
            validate("report_request", &body, &all, &mut BTreeSet::new()).is_ok(),
            valid,
            "code {code}"
        );
    }
}

#[test]
fn node_machine_code_boundary_fixtures() {
    let all = tables();
    for (base_name, fixture_prefix, pointer, expected_error) in [
        (
            "status-managed-failures",
            "status-managed-failures-code",
            "/runtime/managed_failures/0/code",
            "wrong type runtime.managed_failures[].code",
        ),
        (
            "status-issue-code",
            "status-issue-code",
            "/runtime/issues/0",
            "invalid code in runtime.issues",
        ),
        (
            "report",
            "report-code",
            "/outcomes/1/code",
            "wrong type outcomes[].code",
        ),
    ] {
        let read = |name: &str| -> Value {
            serde_json::from_str(&fs::read_to_string(root().join(format!("{name}.json"))).unwrap())
                .unwrap()
        };
        let base = read(base_name);
        let message = base["message"].as_str().unwrap();
        assert!(validate(message, &base["body"], &all, &mut BTreeSet::new()).is_ok());

        for (variant, expected_code) in [
            ("one", "a".to_owned()),
            ("max", "a".repeat(64)),
            ("unknown", "future_policy_code".to_owned()),
        ] {
            let name = format!("{fixture_prefix}-{variant}");
            let fixture = read(&name);
            assert_eq!(fixture["valid"], true, "{name}");
            assert_eq!(
                fixture["body"].pointer(pointer),
                Some(&Value::String(expected_code))
            );
            let mut restored = fixture["body"].clone();
            *restored.pointer_mut(pointer).unwrap() =
                base["body"].pointer(pointer).unwrap().clone();
            assert_eq!(restored, base["body"], "{name}");
            assert!(
                validate(message, &fixture["body"], &all, &mut BTreeSet::new()).is_ok(),
                "{name}"
            );
        }

        for (variant, expected_code) in [
            (
                "base64",
                "RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0U=".to_owned(),
            ),
            ("empty", String::new()),
            ("long", "a".repeat(65)),
        ] {
            let name = format!("invalid-{fixture_prefix}-{variant}");
            let fixture = read(&name);
            assert_eq!(fixture["valid"], false, "{name}");
            assert_eq!(
                fixture["body"].pointer(pointer),
                Some(&Value::String(expected_code))
            );
            let mut restored = fixture["body"].clone();
            *restored.pointer_mut(pointer).unwrap() =
                base["body"].pointer(pointer).unwrap().clone();
            assert_eq!(restored, base["body"], "{name}");
            assert_eq!(
                validate(message, &fixture["body"], &all, &mut BTreeSet::new())
                    .err()
                    .as_deref(),
                Some(expected_error),
                "{name}"
            );
        }
    }
}

#[test]
fn managed_contract_vectors() {
    let all = tables();
    let mut coverage: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut fixtures = BTreeMap::new();
    for entry in fs::read_dir(root()).expect("golden fixture directory must exist") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let fixture: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let message = fixture["message"].as_str().unwrap();
        let body = &fixture["body"];
        let mut observed = BTreeSet::new();
        let result = validate(message, body, &all, &mut observed);
        assert_eq!(
            result.is_ok(),
            fixture["valid"].as_bool().unwrap(),
            "{}: {result:?}",
            path.display()
        );
        if result.is_ok() {
            record_coverage(message, &observed, &mut coverage);
        }
        if message == "registration_request" && fixture["valid"] == true {
            assert!(fixture["headers"]["X-NSP-Bootstrap-Token"]
                .as_str()
                .is_some_and(|s| s.starts_with("FAKE-")));
            assert!(body.get("bootstrap_token").is_none());
        }
        if message == "registration_response" && fixture["valid"] == true {
            assert_eq!(fixture["headers"]["Cache-Control"], "no-store");
        }
        if [
            "config_request",
            "status_request",
            "report_request",
            "event",
        ]
        .contains(&message)
            && fixture["valid"] == true
        {
            assert_eq!(
                fixture["headers"]["Authorization"],
                "Bearer FAKE-BEARER-DO-NOT-USE"
            );
        }
        if message == "error" && fixture["valid"] == true {
            let expected = match body["code"].as_str().unwrap() {
                "bootstrap_expired" => 410,
                "bootstrap_unknown" | "unauthorized" => 401,
                _ => 409,
            };
            assert_eq!(fixture["status"], expected);
        }
        if message == "event" && fixture["valid"] == true {
            let frame = fixture["frame"].as_str().expect("event frame");
            assert!(
                frame.len() <= 4096
                    && frame.starts_with("event: config_changed\ndata: ")
                    && frame.ends_with("\n\n")
            );
            let data = frame
                .strip_prefix("event: config_changed\ndata: ")
                .unwrap()
                .strip_suffix("\n\n")
                .unwrap();
            assert_eq!(serde_json::from_str::<Value>(data).unwrap(), *body);
        }
        if let Some(expected) = fixture["expected_digest"].as_str() {
            let section = message.strip_prefix("hash_").unwrap();
            assert_eq!(digest(section, body), expected, "{}", path.display());
        }
        fixtures.insert(
            path.file_stem().unwrap().to_str().unwrap().to_owned(),
            fixture,
        );
    }
    assert!(fixtures.len() >= 20);
    for (field, vector) in [
        ("users_hash", "hash-users"),
        ("settings_hash", "hash-settings"),
        ("firewall_hash", "hash-firewall"),
    ] {
        assert_eq!(
            fixtures["config-request"]["body"]["state"][field], fixtures[vector]["expected_digest"],
            "config request {field} differs from its golden vector"
        );
    }
    for (section, fields) in &all {
        if section == "Local API mutation classification" {
            continue;
        }
        for field in fields.keys() {
            let covered = coverage
                .get(section)
                .is_some_and(|paths| paths.contains(field));
            assert!(covered, "uncovered field {section}.{field}");
        }
    }
    let settings = &fixtures["hash-settings"]["body"];
    for field in schema(&all, "Managed settings")
        .iter()
        .filter(|(_, f)| f.presence == "nullable")
        .map(|(k, _)| k)
    {
        let mut missing = settings.clone();
        let parts: Vec<_> = field.split('.').collect();
        let mut at = &mut missing;
        for p in &parts[..parts.len() - 1] {
            at = &mut at[*p];
        }
        at.as_object_mut().unwrap().remove(parts[parts.len() - 1]);
        assert!(
            validate("hash_settings", &missing, &all, &mut BTreeSet::new()).is_err(),
            "nullable absence {field}"
        );
        assert!(fixtures.contains_key(&format!("settings-{}-null", field.replace('.', "-"))));
        assert!(fixtures.contains_key(&format!("settings-{}-value", field.replace('.', "-"))));
        assert!(fixtures.contains_key(&format!(
            "invalid-settings-{}-absent",
            field.replace('.', "-")
        )));
    }
    for (section, name) in [
        ("users", "hash-users"),
        ("settings", "hash-settings"),
        ("firewall", "hash-firewall"),
    ] {
        let body = &fixtures[name]["body"];
        let before = digest(section, body);
        let mut variants = Vec::new();
        mutate_leaves(body, &mut variants);
        assert!(!variants.is_empty());
        for variant in variants {
            assert_ne!(
                digest(section, &variant),
                before,
                "{section} leaf mutation did not change hash"
            );
        }
    }
    let firewall = &fixtures["hash-firewall"];
    assert_eq!(firewall["body"][0]["priority"], 10);
    assert_eq!(
        digest("firewall", &firewall["body"]),
        firewall["expected_digest"]
    );
    let mut users = fixtures["hash-users"]["body"].clone();
    users.as_array_mut().unwrap().reverse();
    users[0]["wg_peers"].as_array_mut().unwrap().reverse();
    assert_eq!(
        digest("users", &users),
        fixtures["hash-users"]["expected_digest"]
    );
    for grant in ["ss", "proxy"] {
        let mut changed = fixtures["hash-users"]["body"].clone();
        changed[1].as_object_mut().unwrap().remove(grant);
        assert_ne!(
            digest("users", &changed),
            fixtures["hash-users"]["expected_digest"],
            "removed {grant}"
        );
    }
    let mut changed = fixtures["hash-users"]["body"].clone();
    changed[1]["wg_peers"][1]
        .as_object_mut()
        .unwrap()
        .remove("tunnel");
    assert_ne!(
        digest("users", &changed),
        fixtures["hash-users"]["expected_digest"],
        "removed tunnel grant"
    );
    for field in ["port", "rate_kbps"] {
        let mut changed = fixtures["hash-users"]["body"].clone();
        changed[1]["ss"].as_object_mut().unwrap().remove(field);
        assert_ne!(
            digest("users", &changed),
            fixtures["hash-users"]["expected_digest"],
            "removed optional SS {field}"
        );
    }
    let mut host_changed = fixtures["hash-settings"].clone();
    host_changed["host"]["public_host"] = Value::String("different.invalid".into());
    host_changed["host"]["ss_shared_port"] = Value::from(4444);
    assert_eq!(
        digest("settings", &host_changed["body"]),
        host_changed["expected_digest"]
    );
    for (group, fields) in [
        ("dns", &["port", "primary_bind", "secondary_bind"][..]),
        ("split_tunnel", &["interface_cn", "interface_default"][..]),
    ] {
        for field in fields {
            let mut invalid = settings.clone();
            invalid[group][*field] = Value::String("host-local".into());
            assert!(validate("hash_settings", &invalid, &all, &mut BTreeSet::new()).is_err());
        }
    }
    for capability in ["ss", "wg", "socks5", "http_connect", "quic"] {
        for prefix in ["descriptor", "invalid-descriptor"] {
            assert!(fixtures
                .keys()
                .any(|name| name.starts_with(&format!("{prefix}-{capability}"))));
        }
    }
    assert!(fixtures["descriptor-without-proxy-quic"]["valid"] == true);
    for section in ["settings", "firewall", "user"] {
        assert!(fixtures[&format!("report-{section}")]["valid"] == true);
        assert!(fixtures[&format!("invalid-report-{section}-identity")]["valid"] == false);
    }
    assert!(fixtures["invalid-ss-rate-without-port"]["valid"] == false);
    check_routes();
    let removed = DOC.split("## Removed configuration").nth(1).unwrap();
    let current = DOC.split("## Removed configuration").next().unwrap();
    for text in [
        "NSP_CONTROL_NODE_ID",
        "NSP_CONTROL_TOKEN",
        "NSP_CONTROL_CONFLICT_POLICY",
        "conflict policy",
        "merge/replace mode",
    ] {
        assert!(removed.contains(text), "removed list lacks {text}");
        assert!(!current.contains(text), "superseded term remains: {text}");
    }
    assert!(current.contains("NSP_CONTROL_BOOTSTRAP_TOKEN"));
    assert!(current.contains("control.bootstrap_token"));
    assert!(current.contains("Cache-Control: no-store"));
    assert!(DOC.contains("firewall digest covers every rule field"));
}

#[test]
fn registration_response_node_id_uses_path_safe_grammar() {
    let all = tables();
    for id in ["node-001.eu_west", "A", &"a".repeat(64)] {
        let body = serde_json::json!({"node_id": id, "bearer": "FAKE-BEARER-DO-NOT-USE"});
        assert!(
            validate("registration_response", &body, &all, &mut BTreeSet::new()).is_ok(),
            "{id}"
        );
    }
    for name in [
        "invalid-register-node-dot.json",
        "invalid-register-node-dotdot.json",
        "invalid-register-node-slash.json",
        "invalid-register-node-space.json",
        "invalid-register-node-empty.json",
        "invalid-register-node-long.json",
    ] {
        let path = root().join(name);
        let fixture: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let error = validate(
            "registration_response",
            &fixture["body"],
            &all,
            &mut BTreeSet::new(),
        )
        .expect_err(name);
        assert!(error.contains("node_id"), "{name}: {error}");
    }
}

fn mutate_leaves(value: &Value, output: &mut Vec<Value>) {
    fn paths(value: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        match value {
            Value::Object(m) => {
                for (key, v) in m {
                    path.push(key.clone());
                    paths(v, path, out);
                    path.pop();
                }
            }
            Value::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    path.push(i.to_string());
                    paths(v, path, out);
                    path.pop();
                }
            }
            _ => out.push(path.clone()),
        }
    }
    let mut all_paths = Vec::new();
    paths(value, &mut Vec::new(), &mut all_paths);
    for path in all_paths {
        let mut variant = value.clone();
        let mut at = &mut variant;
        for p in &path {
            at = if at.is_array() {
                &mut at[p.parse::<usize>().unwrap()]
            } else {
                &mut at[p]
            };
        }
        *at = match at {
            Value::Null => Value::String("changed".into()),
            Value::Bool(b) => Value::Bool(!*b),
            Value::Number(n) => Value::from(n.as_i64().unwrap() + 1),
            Value::String(s) => Value::String(format!("{s}x")),
            _ => unreachable!(),
        };
        output.push(variant);
    }
}

#[test]
fn managed_policy_and_descriptor_requirements() {
    let all = tables();
    let settings = schema(&all, "Managed settings");
    for field in [
        "dns.primary_upstreams",
        "dns.primary_upstreams[].url",
        "dns.primary_upstreams[].tls_insecure",
        "dns.secondary_upstreams",
        "dns.secondary_upstreams[].url",
        "dns.secondary_upstreams[].tls_insecure",
        "dns.query_timeout_ms",
        "split_tunnel.mark_outbound_proxies",
        "split_tunnel.mark_cn",
        "split_tunnel.mark_default",
    ] {
        assert!(
            settings.contains_key(field),
            "missing managed field {field}"
        );
    }
    assert!(!settings.contains_key("dns.upstreams"));
    assert!(!settings.contains_key("dns.timeout_secs"));
    assert!(!settings.contains_key("split_tunnel.mark"));
    assert!(DOC.contains("NSP_CONTROL_BOOTSTRAP_TOKEN"));
    assert!(DOC.contains("control.bootstrap_token"));
    assert!(DOC.contains("Cache-Control: no-store"));
}

#[test]
fn managed_settings_reject_invalid_split_tunnel_policy_values() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../docs/control-center/fixtures/hash-settings.json"
    ))
    .unwrap();
    let mut accepted = Vec::new();
    for (name, field, value) in [
        ("zero China mark", "mark_cn", Value::from(0)),
        ("zero default mark", "mark_default", Value::from(0)),
        ("equal marks", "mark_cn", Value::from(257)),
        ("equal default mark", "mark_default", Value::from(256)),
        (
            "mark wider than u32",
            "mark_cn",
            Value::from(u64::from(u32::MAX) + 1),
        ),
        (
            "default mark wider than u32",
            "mark_default",
            Value::from(u64::from(u32::MAX) + 1),
        ),
        ("zero refresh", "refresh_interval_secs", Value::from(0)),
        (
            "refresh below minimum",
            "refresh_interval_secs",
            Value::from(59),
        ),
        (
            "refresh above maximum",
            "refresh_interval_secs",
            Value::from(86_400_u64 * 365 + 1),
        ),
    ] {
        let mut settings = fixture["body"].clone();
        settings["split_tunnel"][field] = value;
        if validate("hash_settings", &settings, &tables(), &mut BTreeSet::new()).is_ok() {
            accepted.push(name);
        }
    }
    assert!(
        accepted.is_empty(),
        "invalid split-tunnel policies accepted: {accepted:?}"
    );
}

#[test]
fn managed_settings_reject_invalid_quic_policy_values() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../docs/control-center/fixtures/hash-settings.json"
    ))
    .unwrap();
    let mut accepted = Vec::new();
    for field in [
        "max_conns",
        "idle_timeout_secs",
        "max_streams_per_conn",
        "hello_rate_per_ip_per_min",
        "hello_rate_global_per_min",
    ] {
        let mut settings = fixture["body"].clone();
        settings["quic"][field] = Value::from(u64::from(u32::MAX) + 1);
        if validate("hash_settings", &settings, &tables(), &mut BTreeSet::new()).is_ok() {
            accepted.push(format!("{field} wider than u32"));
        }
    }
    for field in [
        "max_conns",
        "idle_timeout_secs",
        "max_streams_per_conn",
        "hello_rate_per_ip_per_min",
    ] {
        let mut settings = fixture["body"].clone();
        settings["quic"][field] = Value::from(0);
        if validate("hash_settings", &settings, &tables(), &mut BTreeSet::new()).is_ok() {
            accepted.push(format!("zero {field}"));
        }
    }
    let mut settings = fixture["body"].clone();
    settings["quic"]["hello_rate_global_per_min"] = Value::from(29);
    if validate("hash_settings", &settings, &tables(), &mut BTreeSet::new()).is_ok() {
        accepted.push("global Hello below per-IP Hello".into());
    }
    assert!(
        accepted.is_empty(),
        "invalid QUIC policies accepted: {accepted:?}"
    );
}
