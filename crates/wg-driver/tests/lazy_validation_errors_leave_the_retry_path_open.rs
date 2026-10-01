use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use async_trait::async_trait;
use nsp_wg_driver::{
    backend::{
        lazy::{LazyContext, PeerResolver},
        BackendPeer,
    },
    error::{Result, WgError},
};
use x25519_dalek::StaticSecret;

#[derive(Debug)]
struct CurrentReadFailure {
    peer: BackendPeer,
    fail_at: Option<usize>,
    checks: AtomicUsize,
}

#[async_trait]
impl PeerResolver for CurrentReadFailure {
    async fn resolve(&self, public_key: [u8; 32]) -> Result<Option<BackendPeer>> {
        assert_eq!(public_key, self.peer.public_key);
        Ok(Some(self.peer.clone()))
    }

    async fn is_current(&self, _peer: &BackendPeer) -> Result<bool> {
        let check = self.checks.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_at == Some(check) {
            Err(WgError::Invalid("persistent currency read failed".into()))
        } else {
            Ok(true)
        }
    }
}

#[tokio::test]
async fn lazy_currency_read_failures_remain_eligible_for_another_lookup() {
    let mut observations = Vec::new();
    for fail_at in [Some(1), Some(2), None] {
        let key = [7; 32];
        let resolver = Arc::new(CurrentReadFailure {
            peer: BackendPeer {
                public_key: key,
                allowed_ip: Ipv4Addr::new(10, 0, 0, 2),
                endpoint: None,
                keepalive: None,
                preshared_key: None,
            },
            fail_at,
            checks: AtomicUsize::new(0),
        });
        let ctx = LazyContext::new(StaticSecret::from([1; 32]), resolver.clone());
        let installations = AtomicUsize::new(0);
        let result = ctx
            .resolve_and_install_for_test(
                key,
                |_| async {
                    installations.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                |_| async { Ok(()) },
            )
            .await;
        let observed = (
            fail_at,
            result.is_err(),
            installations.load(Ordering::SeqCst),
            resolver.checks.load(Ordering::SeqCst),
            ctx.installed_keys().len(),
        );
        eprintln!("currency read observation: {observed:?}");
        observations.push(observed);
    }

    assert_eq!(
        observations,
        vec![
            (Some(1), true, 0, 1, 0),
            (Some(2), true, 1, 2, 0),
            (None, false, 1, 2, 1),
        ],
        "failed currency validation must not populate the cache that skips incoming handshake lookup"
    );
}
