//! ACME (Let's Encrypt) TLS via `rustls-acme`.
//!
//! We bind on `:443` only; the TLS-ALPN-01 challenge reuses the same socket,
//! so no plaintext `:80` handler is required. The renewal loop stores
//! materialized certs in memory (via rustls-acme's resolver) and mirrors them
//! to `tls.acme.cache_dir` so a restart reuses existing material instead of
//! hitting the ACME rate limit.

use std::path::PathBuf;

use anyhow::{anyhow, Context};
use futures::StreamExt;
use nsp_core::config::{AcmeConfig, HttpConfig};
use rustls::server::ResolvesServerCert;
use rustls_acme::{axum::AxumAcceptor, caches::DirCache, AcmeConfig as AcmeCfg};
use tokio::task::JoinHandle;

pub struct AcmeStarted {
    pub acceptor: AxumAcceptor,
    pub renewal: JoinHandle<()>,
    pub resolver: std::sync::Arc<dyn ResolvesServerCert>,
}

/// Start the ACME client and return the TCP acceptor plus the shared resolver.
pub async fn start(http: &HttpConfig, cfg: &AcmeConfig) -> anyhow::Result<AcmeStarted> {
    let domains = resolve_domains(http, cfg)?;
    let email = cfg
        .email
        .clone()
        .ok_or_else(|| anyhow!("tls.acme.email is required when acme is enabled"))?;

    let cache_dir = ensure_cache_dir(&cfg.cache_dir).await?;

    tracing::info!(
        domains = ?domains,
        email = %email,
        production = cfg.production,
        cache = %cache_dir.display(),
        "starting rustls-acme"
    );

    let mut state = build_acme_config(domains.clone(), &email, cache_dir, cfg).state();

    let resolver: std::sync::Arc<dyn ResolvesServerCert> = state.resolver();
    let tcp_config = std::sync::Arc::new(super::build_tcp_server_config(resolver.clone()));
    let acceptor = state.axum_acceptor(tcp_config);

    // Renewal task: rustls-acme drives itself when polled. We spawn a task
    // that forever drains the event stream and surfaces events as tracing.
    let renewal: JoinHandle<()> = tokio::spawn(async move {
        while let Some(ev) = state.next().await {
            match ev {
                Ok(ok) => tracing::info!(target: "nsp::acme", ?ok, "acme event"),
                Err(err) => tracing::error!(target: "nsp::acme", %err, "acme error"),
            }
        }
    });

    Ok(AcmeStarted {
        acceptor,
        renewal,
        resolver,
    })
}

fn build_acme_config(
    domains: Vec<String>,
    email: &str,
    cache_dir: PathBuf,
    cfg: &AcmeConfig,
) -> AcmeCfg<std::io::Error> {
    let acme = AcmeCfg::new(domains)
        .contact(vec![format!("mailto:{email}")])
        .cache(DirCache::new(cache_dir));
    if let Some(directory_url) = cfg.directory_url.as_ref() {
        acme.directory(directory_url)
    } else {
        acme.directory_lets_encrypt(cfg.production)
    }
}

fn resolve_domains(http: &HttpConfig, cfg: &AcmeConfig) -> anyhow::Result<Vec<String>> {
    let mut out: Vec<String> = cfg.domains.clone();
    if out.is_empty() {
        if let Some(domain) = http.domain.as_ref() {
            out.push(domain.clone());
        }
    }
    if out.is_empty() {
        return Err(anyhow!(
            "tls.acme is enabled but no domain is configured \
             (set tls.acme.domains or http.domain)"
        ));
    }
    Ok(out)
}

async fn ensure_cache_dir(dir: &PathBuf) -> anyhow::Result<PathBuf> {
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("create acme cache dir {}", dir.display()))?;
    Ok(dir.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nsp_core::config::{AcmeConfig as A, HttpConfig as H};
    use std::net::SocketAddr;

    #[test]
    fn resolve_uses_acme_domains_when_set() {
        let http = H {
            listen: SocketAddr::from(([0, 0, 0, 0], 443)),
            domain: Some("fallback.example".into()),
        };
        let cfg = A {
            enabled: true,
            email: Some("a@b".into()),
            domains: vec!["prio.example".into()],
            production: false,
            directory_url: None,
            cache_dir: PathBuf::from("/tmp"),
        };
        let got = resolve_domains(&http, &cfg).unwrap();
        assert_eq!(got, vec!["prio.example".to_owned()]);
    }

    #[test]
    fn resolve_falls_back_to_domain() {
        let http = H {
            listen: SocketAddr::from(([0, 0, 0, 0], 443)),
            domain: Some("fallback.example".into()),
        };
        let cfg = A {
            enabled: true,
            email: Some("a@b".into()),
            domains: vec![],
            production: false,
            directory_url: None,
            cache_dir: PathBuf::from("/tmp"),
        };
        let got = resolve_domains(&http, &cfg).unwrap();
        assert_eq!(got, vec!["fallback.example".to_owned()]);
    }

    #[test]
    fn resolve_errs_without_any_domain() {
        let http = H {
            listen: SocketAddr::from(([0, 0, 0, 0], 443)),
            domain: None,
        };
        let cfg = A {
            enabled: true,
            email: Some("a@b".into()),
            domains: vec![],
            production: false,
            directory_url: None,
            cache_dir: PathBuf::from("/tmp"),
        };
        assert!(resolve_domains(&http, &cfg).is_err());
    }

    #[test]
    fn build_acme_config_threads_custom_directory_url() {
        let cfg = A {
            enabled: true,
            email: Some("a@b".into()),
            domains: vec!["nsp.e2e.local".into()],
            production: true,
            directory_url: Some("https://pebble:14000/dir".into()),
            cache_dir: PathBuf::from("/tmp"),
        };
        let built = build_acme_config(
            vec!["nsp.e2e.local".into()],
            "a@b",
            PathBuf::from("/tmp"),
            &cfg,
        );
        let debug = format!("{built:?}");
        assert!(debug.contains("https://pebble:14000/dir"), "{debug}");
        assert!(!debug.contains("letsencrypt.org"), "{debug}");
    }
}
