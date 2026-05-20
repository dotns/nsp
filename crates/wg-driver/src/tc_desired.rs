//! Desired traffic-control helpers for WireGuard peers.
//!
//! [`WgClassIdAllocator`] maps each peer `allowed_ip` to one class id in the
//! WireGuard owner range. The first candidate is derived from a stable hash of
//! the IPv4 address, and collisions are resolved by deterministic linear
//! probing within that owner range. Given the same IP set in the same insertion
//! order, allocation is deterministic across process restarts, which lets a
//! crashed driver rebuild the same desired TC state during reconciliation.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    net::Ipv4Addr,
};

use nsp_netctl::TcOwner;

#[derive(Debug, Default, Clone)]
pub struct WgClassIdAllocator {
    by_ip: BTreeMap<Ipv4Addr, u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocateError {
    Exhausted,
}

impl fmt::Display for AllocateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("WireGuard TC class-id range exhausted"),
        }
    }
}

impl Error for AllocateError {}

impl WgClassIdAllocator {
    pub fn allocate(&mut self, allowed_ip: Ipv4Addr) -> Result<u32, AllocateError> {
        if let Some(class_id) = self.by_ip.get(&allowed_ip) {
            return Ok(*class_id);
        }

        let ranges = TcOwner::WgDriver.ranges();
        let capacity = ranges.capacity();
        if self.by_ip.len() as u32 >= capacity {
            return Err(AllocateError::Exhausted);
        }

        let start_offset = class_offset_for(allowed_ip, capacity);
        for probe in 0..capacity {
            let offset = (start_offset + probe) & (capacity - 1);
            let class_id = ranges.class_min + offset;
            if !self.by_ip.values().any(|assigned| *assigned == class_id) {
                self.by_ip.insert(allowed_ip, class_id);
                return Ok(class_id);
            }
        }

        Err(AllocateError::Exhausted)
    }

    pub fn release(&mut self, allowed_ip: Ipv4Addr) -> Option<u32> {
        self.by_ip.remove(&allowed_ip)
    }

    pub fn release_unreferenced<I>(&mut self, referenced_ips: I)
    where
        I: IntoIterator<Item = Ipv4Addr>,
    {
        let referenced_ips = referenced_ips.into_iter().collect::<BTreeSet<_>>();
        self.by_ip
            .retain(|allowed_ip, _| referenced_ips.contains(allowed_ip));
    }

    pub fn get(&self, allowed_ip: Ipv4Addr) -> Option<u32> {
        self.by_ip.get(&allowed_ip).copied()
    }
}

fn class_offset_for(allowed_ip: Ipv4Addr, capacity: u32) -> u32 {
    debug_assert!(capacity.is_power_of_two());
    stable_ipv4_hash(allowed_ip) & (capacity - 1)
}

#[cfg(test)]
fn initial_class_id_for(allowed_ip: Ipv4Addr) -> u32 {
    let ranges = TcOwner::WgDriver.ranges();
    ranges.class_min + class_offset_for(allowed_ip, ranges.capacity())
}

fn stable_ipv4_hash(allowed_ip: Ipv4Addr) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for octet in allowed_ip.octets() {
        hash ^= u32::from(octet);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash ^ (hash >> 16)
}

#[cfg(test)]
mod tests {
    //! P11 coverage audit: allocation/release determinism is covered here.
    //! The allocator has no hydrate-from-DB API, so reload coverage belongs
    //! in driver reconciliation tests instead of this unit.

    use super::*;

    fn ip(n: u32) -> Ipv4Addr {
        Ipv4Addr::from(0x0a00_0001u32 + n)
    }

    fn colliding_pair() -> (Ipv4Addr, Ipv4Addr, u32) {
        let ranges = TcOwner::WgDriver.ranges();
        for a in 0..ranges.capacity() {
            let ip_a = ip(a);
            let class_id = initial_class_id_for(ip_a);
            for b in (a + 1)..=ranges.capacity() {
                let ip_b = ip(b);
                if initial_class_id_for(ip_b) == class_id {
                    return (ip_a, ip_b, class_id);
                }
            }
        }
        panic!("expected to find a WG class-id hash collision");
    }

    #[test]
    fn allocate_returns_id_in_wg_owner_range_for_first_ip() {
        let mut allocator = WgClassIdAllocator::default();
        let ranges = TcOwner::WgDriver.ranges();

        let class_id = allocator.allocate("10.0.0.1".parse().unwrap()).unwrap();

        assert!((ranges.class_min..=ranges.class_max).contains(&class_id));
    }

    #[test]
    fn allocate_returns_same_id_when_called_twice_for_same_ip() {
        let mut allocator = WgClassIdAllocator::default();
        let allowed_ip = "10.0.0.1".parse().unwrap();

        let first = allocator.allocate(allowed_ip).unwrap();
        let second = allocator.allocate(allowed_ip).unwrap();

        assert_eq!(first, second);
        assert_eq!(allocator.get(allowed_ip), Some(first));
    }

    #[test]
    fn release_then_reallocate_same_ip_returns_same_id() {
        let mut allocator = WgClassIdAllocator::default();
        let allowed_ip = "10.0.0.1".parse().unwrap();

        let first = allocator.allocate(allowed_ip).unwrap();
        assert_eq!(allocator.release(allowed_ip), Some(first));
        let second = allocator.allocate(allowed_ip).unwrap();

        assert_eq!(second, first);
        assert_eq!(allocator.get(allowed_ip), Some(first));
    }

    #[test]
    fn allocate_advances_on_collision_with_different_ip() {
        let mut allocator = WgClassIdAllocator::default();
        let (ip_a, ip_b, colliding_class_id) = colliding_pair();

        let first = allocator.allocate(ip_a).unwrap();
        let second = allocator.allocate(ip_b).unwrap();
        let expected_second = next_class_id(colliding_class_id);

        assert_eq!(first, colliding_class_id);
        assert_ne!(second, first);
        assert_eq!(second, expected_second);
    }

    #[test]
    fn allocate_returns_err_exhausted_at_4097th_distinct_ip() {
        let mut allocator = WgClassIdAllocator::default();
        let ranges = TcOwner::WgDriver.ranges();

        for n in 0..ranges.capacity() {
            allocator.allocate(ip(n)).unwrap();
        }

        assert_eq!(
            allocator.allocate(ip(ranges.capacity())),
            Err(AllocateError::Exhausted)
        );
    }

    #[test]
    fn release_frees_the_slot_for_reuse() {
        let mut allocator = WgClassIdAllocator::default();
        let (ip_a, ip_b, colliding_class_id) = colliding_pair();

        assert_eq!(allocator.allocate(ip_a).unwrap(), colliding_class_id);
        assert_eq!(allocator.release(ip_a), Some(colliding_class_id));
        assert_eq!(allocator.allocate(ip_b).unwrap(), colliding_class_id);
    }

    #[test]
    fn class_id_derivation_does_not_alias_ips_separated_by_2_to_the_12() {
        let base = Ipv4Addr::new(10, 66, 0, 1);
        let separated = Ipv4Addr::new(10, 66, 16, 1);

        assert_eq!(u32::from(separated) - u32::from(base), 1 << 12);
        assert_ne!(initial_class_id_for(base), initial_class_id_for(separated));
    }

    fn next_class_id(class_id: u32) -> u32 {
        let ranges = TcOwner::WgDriver.ranges();
        if class_id == ranges.class_max {
            ranges.class_min
        } else {
            class_id + 1
        }
    }
}
