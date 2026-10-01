use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use async_trait::async_trait;
use nsp_wg_driver::{
    backend::{
        lazy::{LazyContext, PeerResolver},
        BackendPeer,
    },
    error::Result,
};
use x25519_dalek::StaticSecret;

#[derive(Debug)]
struct ChangingPeer {
    current: Mutex<Option<BackendPeer>>,
    checks: AtomicUsize,
}

#[async_trait]
impl PeerResolver for ChangingPeer {
    async fn resolve(&self, _key: [u8; 32]) -> Result<Option<BackendPeer>> {
        Ok(self.current.lock().unwrap().clone())
    }

    async fn is_current(&self, peer: &BackendPeer) -> Result<bool> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .current
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|current| current.allowed_ip == peer.allowed_ip))
    }
}

#[tokio::test]
async fn a_second_stale_installation_cannot_leave_a_live_replacement() {
    let mut observations = Vec::new();
    for revoke_at in [1, 2] {
        let key = [19; 32];
        let original = BackendPeer {
            public_key: key,
            allowed_ip: Ipv4Addr::new(10, 0, 0, 2),
            endpoint: None,
            keepalive: None,
            preshared_key: None,
        };
        let mut replacement = original.clone();
        replacement.allowed_ip = Ipv4Addr::new(10, 0, 0, 3);
        let resolver = Arc::new(ChangingPeer {
            current: Mutex::new(Some(original)),
            checks: AtomicUsize::new(0),
        });
        let ctx = LazyContext::new(StaticSecret::from([3; 32]), resolver.clone());
        let live = Mutex::new(None);
        let installations = AtomicUsize::new(0);
        let removals = AtomicUsize::new(0);
        let result = ctx
            .resolve_and_install_for_test(
                key,
                |peer| {
                    *live.lock().unwrap() = Some(peer);
                    let count = installations.fetch_add(1, Ordering::SeqCst) + 1;
                    *resolver.current.lock().unwrap() = if count == revoke_at {
                        None
                    } else {
                        Some(replacement.clone())
                    };
                    async { Ok(()) }
                },
                |removed| {
                    assert_eq!(removed, key);
                    removals.fetch_add(1, Ordering::SeqCst);
                    *live.lock().unwrap() = None;
                    async { Ok(()) }
                },
            )
            .await;
        assert!(resolver.current.lock().unwrap().is_none());
        assert!(ctx.installed_keys().is_empty());
        assert!(!result.unwrap());
        let observed = (
            revoke_at,
            installations.load(Ordering::SeqCst),
            removals.load(Ordering::SeqCst),
            resolver.checks.load(Ordering::SeqCst),
            live.lock().unwrap().as_ref().map(|peer| peer.allowed_ip),
        );
        eprintln!("live installation after revocation: {observed:?}");
        observations.push(observed);
    }
    assert_eq!(
        observations,
        vec![(1, 1, 1, 2, None), (2, 2, 2, 4, None)],
        "a replacement rejected by its own post-install check must be removed from the live backend"
    );
}
