//! Upstream URL parser.
//!
//! Pure, synchronous: turns operator-facing strings like `1.1.1.1`,
//! `tls://[2606:4700:4700::1111]:853`, or `tcp://dns.example` into a
//! `(proto, addr, server_name)` triple. Network resolution is deferred
//! to the transport layer in P3+.

use std::path::PathBuf;

use nsp_core::config::DnsUpstream;
use rustls::pki_types::ServerName;

use crate::upstream::tls::TlsFiles;
use crate::DnsError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamProto {
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstream {
    pub proto: UpstreamProto,
    /// Socket-form address. IPv6 literals are bracketed: `[::1]:53`.
    pub addr: String,
    /// SNI host for TLS. `None` for plain UDP/TCP.
    pub server_name: Option<String>,
    /// Skip server certificate validation on TLS. Operator escape hatch
    /// for self-signed upstreams; defaults to `false`.
    pub tls_insecure: bool,
    /// `tls://` only: private CA and client certificate files.
    pub tls_files: TlsFiles,
}

/// Parse an upstream URL.
///
/// Accepted forms:
/// - `host` or `host:port` (bare) → UDP, default port 53.
/// - `udp://host[:port]` → UDP, default port 53.
/// - `tcp://host[:port]` → TCP, default port 53.
/// - `tls://host[:port]` → TLS, default port 853; SNI defaults to host.
///
/// IPv6 literals must be bracketed when a port follows: `[::1]:53`.
/// Bare bracketed forms (`[::1]`) are also accepted.
pub fn parse(input: &str) -> Result<ParsedUpstream, DnsError> {
    if input.is_empty() {
        return Err(DnsError::InvalidUrl(String::new()));
    }

    let (proto, rest) = match input.split_once("://") {
        Some(("", _)) => return Err(DnsError::InvalidUrl(input.to_owned())),
        Some(("udp", after)) => (UpstreamProto::Udp, after),
        Some(("tcp", after)) => (UpstreamProto::Tcp, after),
        Some(("tls", after)) => (UpstreamProto::Tls, after),
        Some((other, _)) => return Err(DnsError::UnsupportedScheme(other.to_owned())),
        None => (UpstreamProto::Udp, input),
    };

    let default_port = match proto {
        UpstreamProto::Tls => 853,
        UpstreamProto::Udp | UpstreamProto::Tcp => 53,
    };

    let (host, port) = split_host_port(rest, default_port, input)?;
    if host.is_empty() {
        return Err(DnsError::InvalidUrl(input.to_owned()));
    }

    let (addr, sni_host) = if let Some(inner) = strip_brackets(&host) {
        (format!("[{inner}]:{port}"), inner.to_owned())
    } else if host.contains(':') {
        // Bare IPv6 (multiple colons, no brackets): normalize to bracketed form.
        (format!("[{host}]:{port}"), host.clone())
    } else {
        (format!("{host}:{port}"), host.clone())
    };

    let server_name = match proto {
        UpstreamProto::Tls => Some(sni_host),
        UpstreamProto::Udp | UpstreamProto::Tcp => None,
    };

    Ok(ParsedUpstream {
        proto,
        addr,
        server_name,
        tls_insecure: false,
        tls_files: TlsFiles::default(),
    })
}

/// Build a `ParsedUpstream` from a config-layer [`DnsUpstream`]. Parses
/// `u.url` then overlays `u.tls_insecure` and (when set) `u.tls_server_name`
/// onto the result. SNI override only applies for TLS upstreams; for
/// UDP/TCP it is ignored (parse already leaves `server_name = None`).
pub fn from_upstream(u: &DnsUpstream) -> Result<ParsedUpstream, DnsError> {
    let mut parsed = parse(&u.url)?;
    parsed.tls_insecure = u.tls_insecure;
    let files = TlsFiles {
        ca: path(&u.tls_ca),
        client_cert: path(&u.tls_client_cert),
        client_key: path(&u.tls_client_key),
    };
    if files != TlsFiles::default() {
        if !matches!(parsed.proto, UpstreamProto::Tls) {
            return Err(DnsError::InvalidUrl(format!(
                "{}: tls_ca, tls_client_cert and tls_client_key need a tls:// upstream",
                u.url
            )));
        }
        if files.client_cert.is_some() != files.client_key.is_some() {
            return Err(DnsError::InvalidUrl(format!(
                "{}: tls_client_cert and tls_client_key must be set together",
                u.url
            )));
        }
        parsed.tls_files = files;
    }
    if let Some(name) = &u.tls_server_name {
        if matches!(parsed.proto, UpstreamProto::Tls) {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                require_valid_tls_server_name_override(name, trimmed)?;
                parsed.server_name = Some(trimmed.to_owned());
            }
        }
    }
    Ok(parsed)
}

fn path(value: &Option<String>) -> Option<PathBuf> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn require_valid_tls_server_name_override(raw: &str, trimmed: &str) -> Result<(), DnsError> {
    require_valid_server_name("tls_server_name", raw, trimmed)
}

fn require_valid_server_name(label: &str, raw: &str, name: &str) -> Result<(), DnsError> {
    ServerName::try_from(name.to_owned())
        .map(|_| ())
        .map_err(|err| {
            DnsError::InvalidUrl(format!("{label} {raw}: must be a valid host name ({err})"))
        })
}

/// Reject `tls://` configurations whose effective SNI would be an IP
/// literal in the secure (cert-verifying) path. Shared between the
/// startup-time validator (`crate::validate`) and the per-query DoT
/// transport (`crate::upstream::tls::query_dot`) so a single rule
/// governs both surfaces: an IP-literal SNI is rejected unless the
/// operator has explicitly opted into `tls_insecure = true`, which
/// also bypasses cert chain verification.
///
/// `sni` is the effective SNI string the TLS handshake would use —
/// either the operator's `tls_server_name` override or, when absent,
/// the host portion of the upstream URL.
pub fn require_valid_dot_sni(sni: &str, tls_insecure: bool) -> Result<(), DnsError> {
    if !tls_insecure && sni.parse::<std::net::IpAddr>().is_ok() {
        return Err(DnsError::InvalidUrl(format!(
            "DoT SNI cannot be an IP literal; set tls_server_name or use tls_insecure=true (got {sni})",
        )));
    }
    require_valid_server_name("DoT SNI", sni, sni)
}

/// Returns the inner host for a bracketed literal `[...]`, else `None`.
fn strip_brackets(host: &str) -> Option<&str> {
    host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
}

/// Split `rest` into `(host, port)`. `host` retains brackets for IPv6 literals
/// so the caller can detect the form. `port` falls back to `default_port`.
/// `original` is the unparsed input, used only for error messages.
fn split_host_port(
    rest: &str,
    default_port: u16,
    original: &str,
) -> Result<(String, u16), DnsError> {
    if let Some(stripped) = rest.strip_prefix('[') {
        let close = stripped
            .find(']')
            .ok_or_else(|| DnsError::InvalidUrl(original.to_owned()))?;
        let inner = &stripped[..close];
        if inner.is_empty() {
            return Err(DnsError::InvalidUrl(original.to_owned()));
        }
        let host = format!("[{inner}]");
        let tail = &stripped[close + 1..];
        if tail.is_empty() {
            return Ok((host, default_port));
        }
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| DnsError::InvalidUrl(original.to_owned()))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| DnsError::InvalidUrl(original.to_owned()))?;
        return Ok((host, port));
    }

    match rest.rsplit_once(':') {
        None => Ok((rest.to_owned(), default_port)),
        Some((host, port_str)) => {
            // A colon in `host` means this is a bare IPv6 literal (no port).
            // Operators wanting an explicit port on IPv6 must use the bracketed form.
            if host.contains(':') {
                Ok((rest.to_owned(), default_port))
            } else {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| DnsError::InvalidUrl(original.to_owned()))?;
                Ok((host.to_owned(), port))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(input: &str, proto: UpstreamProto, addr: &str, server_name: Option<&str>) {
        let got = parse(input).unwrap_or_else(|e| panic!("parse({input:?}) failed: {e:?}"));
        assert_eq!(got.proto, proto, "proto for {input:?}");
        assert_eq!(got.addr, addr, "addr for {input:?}");
        assert_eq!(
            got.server_name.as_deref(),
            server_name,
            "server_name for {input:?}"
        );
    }

    #[test]
    fn bare_host_forms() {
        ok("1.1.1.1", UpstreamProto::Udp, "1.1.1.1:53", None);
        ok("1.1.1.1:5353", UpstreamProto::Udp, "1.1.1.1:5353", None);
        ok("[::1]", UpstreamProto::Udp, "[::1]:53", None);
        ok(
            "[2606:4700:4700::1111]:53",
            UpstreamProto::Udp,
            "[2606:4700:4700::1111]:53",
            None,
        );
        // Bare IPv6 (no brackets) — normalised to bracketed addr; default port.
        ok("::1", UpstreamProto::Udp, "[::1]:53", None);
    }

    #[test]
    fn udp_scheme() {
        ok("udp://1.1.1.1", UpstreamProto::Udp, "1.1.1.1:53", None);
        ok(
            "udp://1.1.1.1:5353",
            UpstreamProto::Udp,
            "1.1.1.1:5353",
            None,
        );
        ok("udp://[::1]", UpstreamProto::Udp, "[::1]:53", None);
    }

    #[test]
    fn tcp_scheme() {
        ok("tcp://1.1.1.1", UpstreamProto::Tcp, "1.1.1.1:53", None);
        ok(
            "tcp://1.1.1.1:5353",
            UpstreamProto::Tcp,
            "1.1.1.1:5353",
            None,
        );
        ok("tcp://[::1]:5353", UpstreamProto::Tcp, "[::1]:5353", None);
    }

    #[test]
    fn tls_scheme_defaults_port_and_sni() {
        ok(
            "tls://dns.example",
            UpstreamProto::Tls,
            "dns.example:853",
            Some("dns.example"),
        );
        ok(
            "tls://dns.example:5353",
            UpstreamProto::Tls,
            "dns.example:5353",
            Some("dns.example"),
        );
        ok(
            "tls://[2606:4700:4700::1111]:853",
            UpstreamProto::Tls,
            "[2606:4700:4700::1111]:853",
            Some("2606:4700:4700::1111"),
        );
        // No explicit port — default 853 applies.
        ok(
            "tls://[2606:4700:4700::1111]",
            UpstreamProto::Tls,
            "[2606:4700:4700::1111]:853",
            Some("2606:4700:4700::1111"),
        );
    }

    #[test]
    fn unknown_scheme_rejected() {
        match parse("doh://example.com") {
            Err(DnsError::UnsupportedScheme(s)) => assert_eq!(s, "doh"),
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[test]
    fn invalid_url_rejected() {
        let cases = ["", "://", "tls://", "tls://:853"];
        for c in cases {
            match parse(c) {
                Err(DnsError::InvalidUrl(_)) => {}
                other => panic!("expected InvalidUrl for {c:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn malformed_port_rejected() {
        match parse("1.1.1.1:abc") {
            Err(DnsError::InvalidUrl(_)) => {}
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
        match parse("1.1.1.1:99999") {
            Err(DnsError::InvalidUrl(_)) => {}
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
        match parse("tls://[::1]:abc") {
            Err(DnsError::InvalidUrl(_)) => {}
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
    }

    #[test]
    fn unclosed_bracket_rejected() {
        match parse("[::1") {
            Err(DnsError::InvalidUrl(_)) => {}
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
    }

    #[test]
    fn parse_defaults_tls_insecure_to_false() {
        let p = parse("tls://1.1.1.1").expect("parse");
        assert!(!p.tls_insecure);
    }

    #[test]
    fn from_upstream_propagates_tls_insecure_and_sni() {
        let u = DnsUpstream {
            url: "tls://1.1.1.1".into(),
            tls_insecure: true,
            tls_server_name: Some("cloudflare-dns.com".into()),
            ..DnsUpstream::default()
        };
        let p = from_upstream(&u).expect("from_upstream");
        assert_eq!(p.proto, UpstreamProto::Tls);
        assert_eq!(p.addr, "1.1.1.1:853");
        assert_eq!(p.server_name.as_deref(), Some("cloudflare-dns.com"));
        assert!(p.tls_insecure);
    }

    #[test]
    fn from_upstream_sni_override_ignored_for_non_tls() {
        let u = DnsUpstream {
            url: "udp://1.1.1.1".into(),
            tls_insecure: false,
            tls_server_name: Some("noisy.example".into()),
            ..DnsUpstream::default()
        };
        let p = from_upstream(&u).expect("from_upstream");
        assert_eq!(p.proto, UpstreamProto::Udp);
        assert!(p.server_name.is_none());
    }

    #[test]
    fn from_upstream_defaults_when_sni_unset() {
        let u = DnsUpstream {
            url: "tls://dns.example".into(),
            tls_insecure: false,
            tls_server_name: None,
            ..DnsUpstream::default()
        };
        let p = from_upstream(&u).expect("from_upstream");
        assert_eq!(p.server_name.as_deref(), Some("dns.example"));
        assert!(!p.tls_insecure);
    }

    #[test]
    fn from_upstream_rejects_invalid_tls_server_name() {
        fn with_sni(name: &str) -> DnsUpstream {
            DnsUpstream {
                url: "tls://dns.example".into(),
                tls_insecure: false,
                tls_server_name: Some(name.into()),
                ..DnsUpstream::default()
            }
        }

        let p = from_upstream(&with_sni("")).expect("empty SNI falls back to host");
        assert_eq!(p.server_name.as_deref(), Some("dns.example"));

        let p = from_upstream(&with_sni("   ")).expect("blank SNI falls back to host");
        assert_eq!(p.server_name.as_deref(), Some("dns.example"));

        match from_upstream(&with_sni("bad name")) {
            Err(DnsError::InvalidUrl(msg)) => {
                assert!(msg.contains("tls_server_name bad name"), "{msg}");
            }
            other => panic!("expected InvalidUrl, got {other:?}"),
        }

        let p = from_upstream(&with_sni("valid.host")).expect("valid SNI");
        assert_eq!(p.server_name.as_deref(), Some("valid.host"));
    }
}
