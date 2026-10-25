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

    fn udp_relay_mark(&self) -> Option<u32> {
        None
    }

    fn may_mark_outbound(&self) -> bool {
        true
    }

    fn subscribe_udp_mode_changes(&self) -> Option<watch::Receiver<Option<u32>>> {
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
    udp_mode_tx: watch::Sender<Option<u32>>,
    probe: fn(u32) -> std::io::Result<()>,
}

impl Default for IpSetBackedMarkerInner {
    fn default() -> Self {
        let (udp_mode_tx, _) = watch::channel(None);
        Self {
            state: RwLock::new(IpSetBackedMarkerState::default()),
            udp_mode_tx,
            probe: probe_udp_mark,
        }
    }
}

#[derive(Debug, Default)]
struct IpSetBackedMarkerState {
    cidrs: HashSet<Ipv4Network>,
    mark_cn: u32,
    mark_default: u32,
    mark_udp_relay: u32,
    enabled: bool,
    mark_outbound_proxies: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpSetBackedMarkerSnapshot {
    pub cidrs: Vec<Ipv4Network>,
    pub mark_cn: u32,
    pub mark_default: u32,
    pub mark_udp_relay: u32,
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
        Self::new_with_probe(mark_cn, mark_default, probe_udp_mark)
    }

    pub(crate) fn new_with_probe(
        mark_cn: u32,
        mark_default: u32,
        probe: fn(u32) -> std::io::Result<()>,
    ) -> (Arc<Self>, Arc<IpSetBackedMarkerInner>) {
        let (udp_mode_tx, _) = watch::channel(None);
        let inner = Arc::new(IpSetBackedMarkerInner {
            state: RwLock::new(IpSetBackedMarkerState {
                mark_cn,
                mark_default,
                mark_udp_relay: nsp_core::config::SplitTunnelConfig::default().mark_udp_relay,
                mark_outbound_proxies: true,
                ..IpSetBackedMarkerState::default()
            }),
            udp_mode_tx,
            probe,
        });
        let marker = Arc::new(Self {
            inner: inner.clone(),
        });
        (marker, inner)
    }

    pub fn reload(inner: &IpSetBackedMarkerInner, cidrs: &[Ipv4Network]) -> std::io::Result<()> {
        let snapshot = Self::snapshot(inner);
        Self::reload_configured(
            inner,
            cidrs,
            snapshot.mark_cn,
            snapshot.mark_default,
            snapshot.mark_udp_relay,
            true,
            true,
        )
    }

    pub(crate) fn probe_configured(
        inner: &IpSetBackedMarkerInner,
        mark_udp_relay: u32,
        enabled: bool,
        mark_outbound_proxies: bool,
    ) -> std::io::Result<()> {
        if enabled && mark_outbound_proxies {
            (inner.probe)(mark_udp_relay)?;
        }
        Ok(())
    }

    pub fn reload_configured(
        inner: &IpSetBackedMarkerInner,
        cidrs: &[Ipv4Network],
        mark_cn: u32,
        mark_default: u32,
        mark_udp_relay: u32,
        enabled: bool,
        mark_outbound_proxies: bool,
    ) -> std::io::Result<()> {
        Self::probe_configured(inner, mark_udp_relay, enabled, mark_outbound_proxies)?;
        Self::reload_prechecked(
            inner,
            cidrs,
            mark_cn,
            mark_default,
            mark_udp_relay,
            enabled,
            mark_outbound_proxies,
        );
        Ok(())
    }

    pub(crate) fn reload_prechecked(
        inner: &IpSetBackedMarkerInner,
        cidrs: &[Ipv4Network],
        mark_cn: u32,
        mark_default: u32,
        mark_udp_relay: u32,
        enabled: bool,
        mark_outbound_proxies: bool,
    ) {
        update_state(inner, |state| {
            state.cidrs = cidrs.iter().copied().collect();
            state.mark_cn = mark_cn;
            state.mark_default = mark_default;
            state.mark_udp_relay = mark_udp_relay;
            state.enabled = enabled;
            state.mark_outbound_proxies = mark_outbound_proxies;
        });
    }

    pub fn configure(
        inner: &IpSetBackedMarkerInner,
        mark_cn: u32,
        mark_default: u32,
        mark_udp_relay: u32,
        enabled: bool,
        mark_outbound_proxies: bool,
    ) -> std::io::Result<()> {
        Self::probe_configured(inner, mark_udp_relay, enabled, mark_outbound_proxies)?;
        update_state(inner, |state| {
            state.mark_cn = mark_cn;
            state.mark_default = mark_default;
            state.mark_udp_relay = mark_udp_relay;
            state.enabled = enabled;
            state.mark_outbound_proxies = mark_outbound_proxies;
        });
        Ok(())
    }

    pub(crate) fn source_mark_for(&self, dst: IpAddr) -> Option<u32> {
        let guard = match self.inner.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !guard.enabled {
            return None;
        }
        let is_cn = matches!(dst, IpAddr::V4(dst) if contains_ipv4(&guard.cidrs, dst));
        Some(if is_cn {
            guard.mark_cn
        } else {
            guard.mark_default
        })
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
            mark_udp_relay: guard.mark_udp_relay,
            enabled: guard.enabled,
            mark_outbound_proxies: guard.mark_outbound_proxies,
        }
    }

    pub fn restore(inner: &IpSetBackedMarkerInner, snapshot: &IpSetBackedMarkerSnapshot) {
        update_state(inner, |state| {
            state.cidrs = snapshot.cidrs.iter().copied().collect();
            state.mark_cn = snapshot.mark_cn;
            state.mark_default = snapshot.mark_default;
            state.mark_udp_relay = snapshot.mark_udp_relay;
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

    fn udp_relay_mark(&self) -> Option<u32> {
        let guard = match self.inner.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        relay_mark(&guard)
    }

    fn subscribe_udp_mode_changes(&self) -> Option<watch::Receiver<Option<u32>>> {
        Some(self.inner.udp_mode_tx.subscribe())
    }
}

fn relay_mark(state: &IpSetBackedMarkerState) -> Option<u32> {
    (state.enabled && state.mark_outbound_proxies).then_some(state.mark_udp_relay)
}

fn update_state(inner: &IpSetBackedMarkerInner, update: impl FnOnce(&mut IpSetBackedMarkerState)) {
    let mut guard = match inner.state.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let before = relay_mark(&guard);
    update(&mut guard);
    let after = relay_mark(&guard);
    if before != after {
        inner.udp_mode_tx.send_replace(after);
    }
}

fn probe_udp_mark(mark: u32) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        apply_so_mark(socket.as_fd(), mark)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mark;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "UDP relay marking requires Linux",
        ))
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
            (&raw const mark).cast::<libc::c_void>(),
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
    fn relay_probe_failure_preserves_inactive_and_active_state() {
        fn probe(mark: u32) -> std::io::Result<()> {
            if mark == 0x102 {
                Ok(())
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }
        }
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, probe);
        assert!(IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x302, true, true).is_err());
        assert!(!marker.may_mark_outbound());
        assert_eq!(marker.udp_relay_mark(), None);
        IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x102, true, true).unwrap();
        assert!(
            IpSetBackedMarker::reload_configured(&inner, &[], 0x200, 0x201, 0x302, true, true)
                .is_err()
        );
        assert_eq!(marker.udp_relay_mark(), Some(0x102));
        assert_eq!(marker.mark_for("8.8.8.8".parse().unwrap()), Some(0x101));
    }

    #[tokio::test]
    async fn relay_mark_change_notifies_without_enable_toggle() {
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x102, true, true).unwrap();
        let mut changes = marker.subscribe_udp_mode_changes().unwrap();
        IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x302, true, true).unwrap();
        assert!(changes.has_changed().unwrap());
        assert_eq!(*changes.borrow_and_update(), Some(0x302));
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
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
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
        )
        .unwrap();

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
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        IpSetBackedMarker::reload_configured(
            &inner,
            &["1.2.3.0/24".parse().unwrap()],
            0x200,
            0x201,
            0x202,
            true,
            true,
        )
        .unwrap();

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
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        IpSetBackedMarker::reload_configured(
            &inner,
            &["1.2.3.0/24".parse().unwrap()],
            0x100,
            0x101,
            0x102,
            false,
            true,
        )
        .unwrap();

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
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        IpSetBackedMarker::reload(&inner, &["1.2.3.0/24".parse().unwrap()]).unwrap();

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

        IpSetBackedMarker::reload(&inner, &["8.8.8.0/24".parse().unwrap()]).unwrap();
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ip_set_backed_marker_reload_does_not_block_lookups() {
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        IpSetBackedMarker::reload(&inner, &["1.2.3.0/24".parse().unwrap()]).unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(101));
        let mut tasks = Vec::new();

        for _ in 0..100 {
            let marker = marker.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                for _ in 0..100 {
                    let got = marker.mark_for(IpAddr::V4("1.2.3.4".parse().unwrap()));
                    assert!(matches!(got, Some(0x100 | 0x101)));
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
                    IpSetBackedMarker::reload(&inner, &cidrs).unwrap();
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
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        IpSetBackedMarker::reload(&inner, &["1.2.3.0/24".parse().unwrap()]).unwrap();

        assert_eq!(
            marker.mark_for(IpAddr::V6("2001:db8::1".parse().unwrap())),
            None
        );
    }

    #[tokio::test]
    async fn ip_set_backed_marker_may_mark_outbound_reflects_current_flags() {
        let (marker, inner) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        let mut changes = marker.subscribe_udp_mode_changes().unwrap();

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x102, false, true).unwrap();
        assert!(!marker.may_mark_outbound());

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x102, true, false).unwrap();
        assert!(!marker.may_mark_outbound());

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x102, true, true).unwrap();
        changes.changed().await.unwrap();
        assert!(marker.may_mark_outbound());
        assert_eq!(*changes.borrow(), Some(0x102));

        IpSetBackedMarker::configure(&inner, 0x100, 0x101, 0x102, true, false).unwrap();
        changes.changed().await.unwrap();
        assert!(!marker.may_mark_outbound());
        assert_eq!(*changes.borrow(), None);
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
                (&raw mut got).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        assert_eq!(res, 0, "getsockopt SO_MARK failed");
        assert_eq!(got, mark);

        drop(listener);
    }
}
