#![cfg_attr(target_os = "linux", allow(unsafe_code))]

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, RwLock},
};

use ipnetwork::Ipv4Network;
use tokio::sync::watch;

/// Decides whether an outbound connection's socket should carry an SO_MARK
/// fwmark, and which value to apply. Returning None means "do not set SO_MARK"
/// so the kernel routes via the main table as usual.
///
/// The lookup is called once per outbound connect and must be fast: a hash-set
/// membership check, not a syscall.
pub trait SplitMarker: Send + Sync {
    fn mark_for(&self, dst: IpAddr) -> Option<u32>;

    fn may_mark_outbound(&self) -> bool {
        true
    }

    fn subscribe_udp_mode_changes(&self) -> Option<watch::Receiver<bool>> {
        None
    }
}

/// Default v1 marker: never marks. Production wiring replaces this with an
/// ipset-backed implementation in the next split-tunnel phase.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMarker;

impl SplitMarker for NoopMarker {
    fn mark_for(&self, _dst: IpAddr) -> Option<u32> {
        None
    }

    fn may_mark_outbound(&self) -> bool {
        false
    }
}

/// Shared marker state reloaded by `SplitDriver::refresh_now`.
#[derive(Debug)]
pub struct IpSetBackedMarkerInner {
    state: RwLock<IpSetBackedMarkerState>,
    udp_mode_tx: watch::Sender<bool>,
}

impl Default for IpSetBackedMarkerInner {
    fn default() -> Self {
        let (udp_mode_tx, _) = watch::channel(false);
        Self {
            state: RwLock::new(IpSetBackedMarkerState::default()),
            udp_mode_tx,
        }
    }
}

#[derive(Debug, Default)]
struct IpSetBackedMarkerState {
    cidrs: HashSet<Ipv4Network>,
    mark_cn: u32,
    mark_default: u32,
    enabled: bool,
    mark_outbound_proxies: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpSetBackedMarkerSnapshot {
    pub cidrs: Vec<Ipv4Network>,
    pub mark_cn: u32,
    pub mark_default: u32,
    pub enabled: bool,
    pub mark_outbound_proxies: bool,
}

/// Production marker backed by the resolved split-tunnel CIDR set.
///
/// Returns `mark_cn` when the destination is inside the resolved CN set and
/// `mark_default` otherwise. The driver atomically reloads the inner set
/// without invalidating marker handles held by data-plane drivers.
#[derive(Debug)]
pub struct IpSetBackedMarker {
    inner: Arc<IpSetBackedMarkerInner>,
}

impl IpSetBackedMarker {
    pub fn new(mark_cn: u32, mark_default: u32) -> (Arc<Self>, Arc<IpSetBackedMarkerInner>) {
        let (udp_mode_tx, _) = watch::channel(false);
        let inner = Arc::new(IpSetBackedMarkerInner {
            state: RwLock::new(IpSetBackedMarkerState {
                mark_cn,
                mark_default,
                mark_outbound_proxies: true,
                ..IpSetBackedMarkerState::default()
            }),
            udp_mode_tx,
        });
        let marker = Arc::new(Self {
            inner: inner.clone(),
        });
        (marker, inner)
    }

    pub fn reload(inner: &IpSetBackedMarkerInner, cidrs: &[Ipv4Network]) {
        update_state(inner, |state| {
            state.cidrs = cidrs.iter().copied().collect();
            state.enabled = true;
            state.mark_outbound_proxies = true;
        });
    }

    pub fn reload_configured(
        inner: &IpSetBackedMarkerInner,
        cidrs: &[Ipv4Network],
        mark_cn: u32,
        mark_default: u32,
        enabled: bool,
        mark_outbound_proxies: bool,
    ) {
        update_state(inner, |state| {
            state.cidrs = cidrs.iter().copied().collect();
            state.mark_cn = mark_cn;
            state.mark_default = mark_default;
            state.enabled = enabled;
            state.mark_outbound_proxies = mark_outbound_proxies;
        });
    }

    pub fn configure(
        inner: &IpSetBackedMarkerInner,
        mark_cn: u32,
        mark_default: u32,
        enabled: bool,
        mark_outbound_proxies: bool,
    ) {
        update_state(inner, |state| {
            state.mark_cn = mark_cn;
            state.mark_default = mark_default;
            state.enabled = enabled;
            state.mark_outbound_proxies = mark_outbound_proxies;
        });
    }

    pub fn clear(inner: &IpSetBackedMarkerInner) {
        update_state(inner, |state| {
            state.cidrs.clear();
            state.enabled = false;
        });
    }

    pub fn snapshot(inner: &IpSetBackedMarkerInner) -> IpSetBackedMarkerSnapshot {
        let guard = match inner.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        IpSetBackedMarkerSnapshot {
            cidrs: guard.cidrs.iter().copied().collect(),
            mark_cn: guard.mark_cn,
            mark_default: guard.mark_default,
            enabled: guard.enabled,
            mark_outbound_proxies: guard.mark_outbound_proxies,
        }
    }

    pub fn restore(inner: &IpSetBackedMarkerInner, snapshot: &IpSetBackedMarkerSnapshot) {
        update_state(inner, |state| {
            state.cidrs = snapshot.cidrs.iter().copied().collect();
            state.mark_cn = snapshot.mark_cn;
            state.mark_default = snapshot.mark_default;
            state.enabled = snapshot.enabled;
            state.mark_outbound_proxies = snapshot.mark_outbound_proxies;
        });
    }
}

impl SplitMarker for IpSetBackedMarker {
    /// IPv6 destinations are left unmarked so they route through the main table.
    fn mark_for(&self, dst: IpAddr) -> Option<u32> {
        let IpAddr::V4(dst) = dst else {
            return None;
        };

        let guard = match self.inner.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !guard.enabled || !guard.mark_outbound_proxies {
            return None;
        }
        if contains_ipv4(&guard.cidrs, dst) {
            Some(guard.mark_cn)
        } else {
            Some(guard.mark_default)
        }
    }

    fn may_mark_outbound(&self) -> bool {
        let guard = match self.inner.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.enabled && guard.mark_outbound_proxies
    }

    fn subscribe_udp_mode_changes(&self) -> Option<watch::Receiver<bool>> {
        Some(self.inner.udp_mode_tx.subscribe())
    }
}

fn update_state(inner: &IpSetBackedMarkerInner, update: impl FnOnce(&mut IpSetBackedMarkerState)) {
    let (before, after) = {
        let mut guard = match inner.state.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let before = guard.enabled && guard.mark_outbound_proxies;
        update(&mut guard);
        let after = guard.enabled && guard.mark_outbound_proxies;
        (before, after)
    };
    if before != after {
        let _ = inner.udp_mode_tx.send(after);
    }
}

fn contains_ipv4(cidrs: &HashSet<Ipv4Network>, dst: Ipv4Addr) -> bool {
    let raw = u32::from(dst);
    (0..=32).any(|prefix| {
        let mask = prefix_mask(prefix);
        Ipv4Network::new(Ipv4Addr::from(raw & mask), prefix)
            .map(|candidate| cidrs.contains(&candidate))
            .unwrap_or(false)
    })
}

fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// Apply an SO_MARK fwmark to a socket file descriptor. Linux-only.
/// Returns Ok(()) on every non-Linux target so callers do not need cfg gates.
///
/// CAP_NET_ADMIN is required; callers decide whether to downgrade EPERM.
#[cfg(target_os = "linux")]
pub fn apply_so_mark(fd: std::os::fd::BorrowedFd<'_>, mark: u32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let raw = fd.as_raw_fd();
    let res = unsafe {
        libc::setsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if res == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn apply_so_mark(_fd: std::os::fd::BorrowedFd<'_>, _mark: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, time::Duration};

    #[derive(Debug)]
    struct MockMarker {
        allow: HashSet<IpAddr>,
        mark_cn: u32,
    }

    impl SplitMarker for MockMarker {
        fn mark_for(&self, dst: IpAddr) -> Option<u32> {
            self.allow.contains(&dst).then_some(self.mark_cn)
        }
    }

    #[test]
    fn noop_marker_returns_none() {
        let ip = IpAddr::V4("1.2.3.4".parse().unwrap());
        assert_eq!(NoopMarker.mark_for(ip), None);
    }

    #[test]
    fn mock_marker_marks_allowed_ips_only() {
        let allowed = IpAddr::V4("1.2.3.4".parse().unwrap());
        let denied = IpAddr::V4("8.8.8.8".parse().unwrap());
        let marker = MockMarker {
            allow: HashSet::from([allowed]),
            mark_cn: 0x100,
        };

        assert_eq!(marker.mark_for(allowed), Some(0x100));
        assert_eq!(marker.mark_for(denied), None);
    }

    #[test]
    fn ip_set_backed_marker_membership() {
        let (marker, inner) = IpSetBackedMarker::new(0x100, 0x101);
        assert_eq!(
            marker.mark_for(IpAddr::V4("1.2.3.4".parse().unwrap())),
            None
        );

        IpSetBackedMarker::reload(
            &inner,
            &[
                "1.2.3.0/24".parse().unwrap(),
                "10.0.0.0/8".parse().unwrap(),
                "203.0.113.8/32".parse().unwrap(),
            ],
        );

        assert_eq!(
            marker.mark_for(IpAddr::V4("1.2.3.4".parse().unwrap())),
            Some(0x100)
        );
        assert_eq!(
            marker.mark_for(IpAddr::V4("203.0.113.8".parse().unwrap())),
            Some(0x100)
        );
        assert_eq!(
            marker.mark_for(IpAddr::V4("8.8.8.8".parse().unwrap())),
            Some(0x101)
        );
        assert_eq!(marker.mark_for(IpAddr::V6("::1".parse().unwrap())), None);
    }

    #[test]
    fn ip_set_backed_marker_reloads_marks_without_replacing_handle() {
        let (marker, inner) = IpSetBackedMarker::new(0x100, 0x101);
        IpSetBackedMarker::reload_configured(
            &inner,
            &["1.2.3.0/24".parse().unwrap()],
            0x200,
            0x201,
            true,
            true,
        );

        assert_eq!(
            marker.mark_for(IpAddr::V4("1.2.3.4".parse().unwrap())),
            Some(0x200)
        );
        assert_eq!(
            marker.mark_for(IpAddr::V4("8.8.8.8".parse().unwrap())),
            Some(0x201)
        );
    }

    #[test]
    fn ip_set_backed_marker_returns_none_when_disabled() {
        let (marker, inner) = IpSetBackedMarker::new(0x100, 0x101);
        IpSetBackedMarker::reload_configured(
            &inner,
            &["1.2.3.0/24".parse().unwrap()],
            0x100,
            0x101,
            false,
            true,
        );

        assert_eq!(
            marker.mark_for(IpAddr::V4("1.2.3.4".parse().unwrap())),
            None
        );
        assert_eq!(
            marker.mark_for(IpAddr::V4("8.8.8.8".parse().unwrap())),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ip_set_backed_marker_reload_is_atomic() {
        let (marker, inner) = IpSetBackedMarker::new(0x100, 0x101);
        IpSetBackedMarker::reload(&inner, &["1.2.3.0/24".parse().unwrap()]);

        let mut tasks = Vec::new();
        for _ in 0..50 {
            let marker = marker.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..1_000 {
                    let _ = marker.mark_for(IpAddr::V4("1.2.3.4".parse().unwrap()));
                    let _ = marker.mark_for(IpAddr::V4("8.8.8.8".parse().unwrap()));
                }
            }));
        }

        IpSetBackedMarker::reload(&inner, &["8.8.8.0/24".parse().unwrap()]);
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ip_set_backed_marker_reload_does_not_block_lookups() {
        let (marker, inner) = IpSetBackedMarker::new(0x100, 0x101);
        IpSetBackedMarker::reload(&inner, &["1.2.3.0/24".parse().unwrap()]);
        let barrier = Arc::new(tokio::sync::Barrier::new(101));
        let mut tasks = Vec::new();

        for _ in 0..100 {
            let marker = marker.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                for _ in 0..100 {
                    let got = marker.mark_for(IpAddr::V4("1.2.3.4".parse().unwrap()));
                    assert!(matches!(got, Some(0x100) | Some(0x101)));
                    tokio::task::yield_now().await;
                }
            }));
        }

        let writer = tokio::spawn({
            let barrier = barrier.clone();
            let inner = inner.clone();
            async move {
                barrier.wait().await;
                for idx in 0..10 {
                    let cidrs = if idx % 2 == 0 {
                        vec!["8.8.8.0/24".parse().unwrap()]
                    } else {
                        vec!["1.2.3.0/24".parse().unwrap()]
                    };
                    IpSetBackedMarker::reload(&inner, &cidrs);
                    tokio::task::yield_now().await;
                }
            }
        });

        tokio::time::timeout(Duration::from_secs(1), async move {
            writer.await.unwrap();
            for task in tasks {
                task.await.unwrap();
            }
        })
        .await
        .expect("reload and lookups complete promptly");
    }

    #[test]
    fn ip_set_backed_marker_returns_none_for_non_v4_dst() {
        let (marker, inner) = IpSetBackedMarker::new(0x100, 0x101);
        IpSetBackedMarker::reload(&inner, &["1.2.3.0/24".parse().unwrap()]);

        assert_eq!(
            marker.mark_for(IpAddr::V6("2001:db8::1".parse().unwrap())),
            None
        );
    }

    #[tokio::test]
    async fn ip_set_backed_marker_may_mark_outbound_reflects_current_flags() {
        let (marker, inner) = IpSetBackedMarker::new(0x100, 0x101);
        let mut changes = marker.subscribe_udp_mode_changes().unwrap();

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, false, true);
        assert!(!marker.may_mark_outbound());

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, true, false);
        assert!(!marker.may_mark_outbound());

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, true, true);
        changes.changed().await.unwrap();
        assert!(marker.may_mark_outbound());
        assert!(*changes.borrow());

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, true, false);
        changes.changed().await.unwrap();
        assert!(!marker.may_mark_outbound());
        assert!(!*changes.borrow());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn so_mark_round_trips_on_linux() {
        use std::os::fd::{AsFd, AsRawFd};
        use tokio::net::{TcpListener, TcpSocket};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpSocket::new_v4().unwrap();
        let mark = 0x100_u32;

        match apply_so_mark(socket.as_fd(), mark) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping SO_MARK round-trip: CAP_NET_ADMIN is not available");
                drop(listener);
                return;
            }
            Err(err) => panic!("apply SO_MARK: {err}"),
        }

        let mut got = 0_u32;
        let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
        let res = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mut got as *mut u32 as *mut libc::c_void,
                &mut len as *mut libc::socklen_t,
            )
        };
        assert_eq!(res, 0, "getsockopt SO_MARK failed");
        assert_eq!(got, mark);

        drop(listener);
    }
}
