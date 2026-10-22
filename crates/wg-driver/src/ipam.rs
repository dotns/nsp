//! IPAM allocator for the WireGuard peer subnet.
//!
//! Plain data-structure over an `Ipv4Network`; no I/O, no async. The driver
//! builds one of these on spawn (seeding it from the persisted peers) and
//! calls [`Ipam::allocate`] / [`Ipam::release`] as peers come and go.
//!
//! The first host address (subnet `.1` by default) is reserved for the
//! server and therefore unavailable for peer allocation.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ipnetwork::Ipv4Network;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpamError {
    #[error("subnet `{0}` is too small for even one peer address")]
    SubnetTooSmall(Ipv4Network),

    #[error("subnet has no more free host addresses")]
    Exhausted,

    #[error("address `{0}` is outside subnet `{1}`")]
    OutOfSubnet(Ipv4Addr, Ipv4Network),

    #[error("address `{0}` is reserved for the server")]
    Reserved(Ipv4Addr),

    #[error("address `{0}` is already leased to a peer")]
    AlreadyLeasedToPeer(Ipv4Addr),

    #[error(
        "dns secondary address is already reserved as `{current}`; cannot reserve `{requested}`"
    )]
    DnsSecondaryAlreadySet {
        current: Ipv4Addr,
        requested: Ipv4Addr,
    },

    #[error("address `{0}` is the subnet network address")]
    NetworkAddress(Ipv4Addr),

    #[error("address `{0}` is the subnet broadcast address")]
    BroadcastAddress(Ipv4Addr),
}

/// Stateful allocator. Keeps track of used and freed addresses in the subnet.
#[derive(Debug, Clone)]
pub struct Ipam {
    subnet: Ipv4Network,
    /// Subnet `.1` — the WG server address.
    server: Ipv4Addr,
    /// Optional second reserved host address (DNS forwarder secondary bind).
    /// When `Some`, [`Ipam::allocate`] never returns this address, and
    /// [`Ipam::release`] of it returns [`IpamError::Reserved`].
    dns_secondary: Option<Ipv4Addr>,
    used: BTreeSet<u32>,
}

impl Ipam {
    /// Build an allocator for `subnet`, with the server pinned at the first
    /// host address.
    ///
    /// Pre-seed the allocator with every IP already leased to a peer via
    /// [`Ipam::with_used`]; the returned `Ipam` is the source of truth once
    /// constructed.
    pub fn new(subnet: Ipv4Network) -> Result<Self, IpamError> {
        let first = host_range(subnet)
            .ok_or(IpamError::SubnetTooSmall(subnet))?
            .0;
        Ok(Self {
            subnet,
            server: first,
            dns_secondary: None,
            used: BTreeSet::new(),
        })
    }

    /// Pre-mark an IP as used. Idempotent.
    pub fn mark_used(&mut self, ip: Ipv4Addr) -> Result<(), IpamError> {
        self.check_in_range(ip)?;
        if Some(ip) == self.dns_secondary {
            return Err(IpamError::Reserved(ip));
        }
        self.used.insert(u32::from(ip));
        Ok(())
    }

    /// Seed from an existing collection of leased peer IPs. If a DNS
    /// secondary is reserved later, collisions with this seed are rejected
    /// by [`Ipam::reserve_dns_secondary`].
    pub fn with_used(mut self, ips: impl IntoIterator<Item = Ipv4Addr>) -> Result<Self, IpamError> {
        for ip in ips {
            self.mark_used(ip)?;
        }
        Ok(self)
    }

    /// Server (gateway) address — `.1` in a typical `/24`.
    pub fn server_addr(&self) -> Ipv4Addr {
        self.server
    }

    /// Configured subnet.
    pub fn subnet(&self) -> Ipv4Network {
        self.subnet
    }

    /// Reserve `addr` as the DNS forwarder's secondary bind. Idempotent
    /// when the same address is already reserved; errors when a different
    /// address is already reserved.
    pub fn reserve_dns_secondary(&mut self, addr: Ipv4Addr) -> Result<(), IpamError> {
        self.check_in_range(addr)?;
        if addr == self.server {
            return Err(IpamError::Reserved(addr));
        }
        if self.used.contains(&u32::from(addr)) {
            return Err(IpamError::AlreadyLeasedToPeer(addr));
        }
        if self.dns_secondary == Some(addr) {
            return Ok(());
        }
        if let Some(current) = self.dns_secondary {
            return Err(IpamError::DnsSecondaryAlreadySet {
                current,
                requested: addr,
            });
        }
        self.dns_secondary = Some(addr);
        Ok(())
    }

    /// Returns the currently reserved DNS secondary address, if any.
    pub fn dns_secondary(&self) -> Option<Ipv4Addr> {
        self.dns_secondary
    }

    /// Lease a specific host address chosen by the caller. Rejects an
    /// address outside the subnet, the network or broadcast address, the
    /// server, the DNS secondary and an address already leased.
    pub fn reserve(&mut self, ip: Ipv4Addr) -> Result<(), IpamError> {
        self.check_in_range(ip)?;
        if ip == self.server || Some(ip) == self.dns_secondary {
            return Err(IpamError::Reserved(ip));
        }
        if !self.used.insert(u32::from(ip)) {
            return Err(IpamError::AlreadyLeasedToPeer(ip));
        }
        Ok(())
    }

    /// Take the next free host address. Returns [`IpamError::Exhausted`] when
    /// every usable address in the subnet is already taken.
    pub fn allocate(&mut self) -> Result<Ipv4Addr, IpamError> {
        let (first, last) =
            host_range(self.subnet).ok_or(IpamError::SubnetTooSmall(self.subnet))?;
        let server_u = u32::from(self.server);
        let dns_secondary_u = self.dns_secondary.map(u32::from);
        let first_u = u32::from(first);
        let last_u = u32::from(last);

        let mut candidate = first_u;
        while candidate <= last_u {
            if candidate == server_u
                || dns_secondary_u == Some(candidate)
                || self.used.contains(&candidate)
            {
                candidate += 1;
                continue;
            }
            self.used.insert(candidate);
            return Ok(Ipv4Addr::from(candidate));
        }
        Err(IpamError::Exhausted)
    }

    /// Release a previously allocated IP. Idempotent: releasing an address
    /// that was never allocated is a no-op.
    pub fn release(&mut self, ip: Ipv4Addr) -> Result<(), IpamError> {
        self.check_in_range(ip)?;
        if ip == self.server || Some(ip) == self.dns_secondary {
            return Err(IpamError::Reserved(ip));
        }
        self.used.remove(&u32::from(ip));
        Ok(())
    }

    /// Returns `true` when `ip` is currently allocated to a peer.
    pub fn is_allocated(&self, ip: Ipv4Addr) -> bool {
        self.used.contains(&u32::from(ip))
    }

    /// Snapshot every address currently allocated to a peer.
    pub fn allocated_ips(&self) -> Vec<Ipv4Addr> {
        self.used.iter().copied().map(Ipv4Addr::from).collect()
    }

    fn check_in_range(&self, ip: Ipv4Addr) -> Result<(), IpamError> {
        if !self.subnet.contains(ip) {
            return Err(IpamError::OutOfSubnet(ip, self.subnet));
        }
        if ip == self.subnet.network() {
            return Err(IpamError::NetworkAddress(ip));
        }
        if ip == self.subnet.broadcast() {
            return Err(IpamError::BroadcastAddress(ip));
        }
        Ok(())
    }
}

/// First and last usable host addresses in `subnet`, or `None` when the
/// prefix is too wide to leave any usable host bits (a `/31` or `/32`).
fn host_range(subnet: Ipv4Network) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let prefix = subnet.prefix();
    if prefix >= 31 {
        return None;
    }
    let network = u32::from(subnet.network());
    let broadcast = u32::from(subnet.broadcast());
    if broadcast <= network + 1 {
        return None;
    }
    Some((Ipv4Addr::from(network + 1), Ipv4Addr::from(broadcast - 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Network {
        s.parse().expect("parse subnet")
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().expect("parse ip")
    }

    #[test]
    fn allocates_sequentially_skipping_server() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).expect("new");
        assert_eq!(ipam.server_addr(), ip("10.66.66.1"));
        assert_eq!(ipam.allocate().unwrap(), ip("10.66.66.2"));
        assert_eq!(ipam.allocate().unwrap(), ip("10.66.66.3"));
        assert_eq!(ipam.allocate().unwrap(), ip("10.66.66.4"));
    }

    #[test]
    fn allocate_fills_holes_after_release() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let a = ipam.allocate().unwrap(); // .2
        let b = ipam.allocate().unwrap(); // .3
        let c = ipam.allocate().unwrap(); // .4
        assert_eq!(a, ip("10.66.66.2"));
        assert_eq!(b, ip("10.66.66.3"));
        assert_eq!(c, ip("10.66.66.4"));

        ipam.release(b).unwrap();
        let next = ipam.allocate().unwrap();
        assert_eq!(next, ip("10.66.66.3"));
    }

    #[test]
    fn release_is_idempotent() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let a = ipam.allocate().unwrap();
        ipam.release(a).unwrap();
        // Releasing again is a no-op.
        ipam.release(a).unwrap();
        assert!(!ipam.is_allocated(a));
    }

    #[test]
    fn release_rejects_out_of_subnet() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let err = ipam.release(ip("10.77.0.5")).unwrap_err();
        assert!(matches!(err, IpamError::OutOfSubnet(_, _)));
    }

    #[test]
    fn release_rejects_server_address() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let err = ipam.release(ip("10.66.66.1")).unwrap_err();
        assert!(matches!(err, IpamError::Reserved(_)));
    }

    #[test]
    fn exhaustion_returns_error() {
        // /29 gives us 10.0.0.0 - 10.0.0.7, usable hosts .1 - .6 (6 addrs),
        // .1 reserved for server -> 5 allocatable peer addresses.
        let mut ipam = Ipam::new(net("10.0.0.0/29")).unwrap();
        let allocations: Vec<_> = (0..5).map(|_| ipam.allocate().unwrap()).collect();
        assert_eq!(allocations.len(), 5);
        let err = ipam.allocate().unwrap_err();
        assert!(matches!(err, IpamError::Exhausted));
    }

    #[test]
    fn server_address_never_allocated() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let server = ipam.server_addr();
        for _ in 0..10 {
            let allocated = ipam.allocate().unwrap();
            assert_ne!(allocated, server);
        }
    }

    #[test]
    fn pre_seeded_ips_are_skipped() {
        let used = vec![ip("10.66.66.2"), ip("10.66.66.3")];
        let mut ipam = Ipam::new(net("10.66.66.0/24"))
            .unwrap()
            .with_used(used)
            .unwrap();
        assert_eq!(ipam.allocate().unwrap(), ip("10.66.66.4"));
    }

    #[test]
    fn rejects_prefixes_too_wide() {
        let err = Ipam::new(net("10.0.0.0/31")).unwrap_err();
        assert!(matches!(err, IpamError::SubnetTooSmall(_)));
        let err = Ipam::new(net("10.0.0.0/32")).unwrap_err();
        assert!(matches!(err, IpamError::SubnetTooSmall(_)));
    }

    #[test]
    fn mark_used_prevents_reallocation() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        ipam.mark_used(ip("10.66.66.2")).unwrap();
        assert_eq!(ipam.allocate().unwrap(), ip("10.66.66.3"));
    }

    #[test]
    fn rejects_network_and_broadcast() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let err = ipam.mark_used(ip("10.66.66.0")).unwrap_err();
        assert!(matches!(err, IpamError::NetworkAddress(_)));
        let err = ipam.mark_used(ip("10.66.66.255")).unwrap_err();
        assert!(matches!(err, IpamError::BroadcastAddress(_)));
    }

    #[test]
    fn reserve_dns_secondary_idempotent() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let dns = ip("10.66.66.2");

        ipam.reserve_dns_secondary(dns).unwrap();
        ipam.reserve_dns_secondary(dns).unwrap();

        assert_eq!(ipam.dns_secondary(), Some(dns));
    }

    #[test]
    fn reserve_dns_secondary_blocks_allocate() {
        let mut ipam = Ipam::new(net("10.0.0.0/29")).unwrap();
        let dns = ip("10.0.0.2");
        ipam.reserve_dns_secondary(dns).unwrap();

        let mut allocations = Vec::new();
        loop {
            match ipam.allocate() {
                Ok(ip) => allocations.push(ip),
                Err(IpamError::Exhausted) => break,
                Err(err) => panic!("unexpected allocate error: {err}"),
            }
        }

        assert!(!allocations.contains(&dns));
    }

    #[test]
    fn reserve_dns_secondary_blocks_release_of_it() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let dns = ip("10.66.66.2");
        ipam.reserve_dns_secondary(dns).unwrap();

        let err = ipam.release(dns).unwrap_err();

        assert!(matches!(err, IpamError::Reserved(addr) if addr == dns));
    }

    #[test]
    fn reserve_dns_secondary_rejects_already_leased() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let leased = ipam.allocate().unwrap();

        let err = ipam.reserve_dns_secondary(leased).unwrap_err();

        assert!(matches!(err, IpamError::AlreadyLeasedToPeer(addr) if addr == leased));
    }

    #[test]
    fn reserve_dns_secondary_rejects_server() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let server = ipam.server_addr();

        let err = ipam.reserve_dns_secondary(server).unwrap_err();

        assert!(matches!(err, IpamError::Reserved(addr) if addr == server));
    }

    #[test]
    fn reserve_dns_secondary_rejects_out_of_subnet() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();

        let err = ipam.reserve_dns_secondary(ip("10.77.0.2")).unwrap_err();

        assert!(matches!(err, IpamError::OutOfSubnet(_, _)));
    }

    #[test]
    fn reserve_dns_secondary_rejects_different_when_set() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let current = ip("10.66.66.2");
        let requested = ip("10.66.66.3");
        ipam.reserve_dns_secondary(current).unwrap();

        let err = ipam.reserve_dns_secondary(requested).unwrap_err();

        assert!(
            matches!(err, IpamError::DnsSecondaryAlreadySet { current: c, requested: r } if c == current && r == requested)
        );
    }

    #[test]
    fn reserve_takes_a_free_address() {
        let mut ipam = Ipam::new(net("22.0.0.0/8")).unwrap();

        ipam.reserve(ip("22.65.229.155")).unwrap();

        assert!(ipam.is_allocated(ip("22.65.229.155")));
        assert_eq!(ipam.allocate().unwrap(), ip("22.0.0.2"));
    }

    #[test]
    fn reserve_rejects_the_server_address() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let server = ipam.server_addr();

        let err = ipam.reserve(server).unwrap_err();

        assert!(matches!(err, IpamError::Reserved(addr) if addr == server));
    }

    #[test]
    fn reserve_rejects_the_dns_secondary() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        ipam.reserve_dns_secondary(ip("10.66.66.53")).unwrap();

        let err = ipam.reserve(ip("10.66.66.53")).unwrap_err();

        assert!(matches!(err, IpamError::Reserved(addr) if addr == ip("10.66.66.53")));
    }

    #[test]
    fn reserve_rejects_a_leased_address() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();
        let leased = ipam.allocate().unwrap();

        let err = ipam.reserve(leased).unwrap_err();

        assert!(matches!(err, IpamError::AlreadyLeasedToPeer(addr) if addr == leased));
    }

    #[test]
    fn reserve_rejects_out_of_subnet_and_edge_addresses() {
        let mut ipam = Ipam::new(net("10.66.66.0/24")).unwrap();

        assert!(matches!(
            ipam.reserve(ip("10.77.0.2")).unwrap_err(),
            IpamError::OutOfSubnet(_, _)
        ));
        assert!(matches!(
            ipam.reserve(ip("10.66.66.0")).unwrap_err(),
            IpamError::NetworkAddress(_)
        ));
        assert!(matches!(
            ipam.reserve(ip("10.66.66.255")).unwrap_err(),
            IpamError::BroadcastAddress(_)
        ));
    }
}
