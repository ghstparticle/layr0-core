use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{ProofNetError, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PeerId(pub u32);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ipv4Network {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ipv6Network {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

pub enum IpNetwork {
    V4(Ipv4Network),
    V6(Ipv6Network),
}

impl fmt::Display for IpNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpNetwork::V4(n) => write!(f, "{}/{}", n.addr, n.prefix_len),
            IpNetwork::V6(n) => write!(f, "{}/{}", n.addr, n.prefix_len),
        }
    }
}

#[derive(Default)]
pub struct AllowedIps {
    v4: Vec<(Ipv4Network, PeerId)>,
    v6: Vec<(Ipv6Network, PeerId)>,
}

fn ipv4_contains(net: &Ipv4Network, addr: Ipv4Addr) -> bool {
    if net.prefix_len == 0 {
        return true;
    }
    if net.prefix_len > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - net.prefix_len);
    let net_bits = u32::from(net.addr) & mask;
    let addr_bits = u32::from(addr) & mask;
    net_bits == addr_bits
}

fn ipv6_contains(net: &Ipv6Network, addr: Ipv6Addr) -> bool {
    if net.prefix_len == 0 {
        return true;
    }
    if net.prefix_len > 128 {
        return false;
    }
    let mask = u128::MAX << (128 - net.prefix_len);
    let net_bits = u128::from(net.addr) & mask;
    let addr_bits = u128::from(addr) & mask;
    net_bits == addr_bits
}

fn ipv4_overlaps(a: &Ipv4Network, b: &Ipv4Network) -> bool {
    let shorter_prefix = a.prefix_len.min(b.prefix_len);
    if shorter_prefix == 0 {
        return true;
    }
    if shorter_prefix > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - shorter_prefix);
    let a_bits = u32::from(a.addr) & mask;
    let b_bits = u32::from(b.addr) & mask;
    a_bits == b_bits
}

fn ipv6_overlaps(a: &Ipv6Network, b: &Ipv6Network) -> bool {
    let shorter_prefix = a.prefix_len.min(b.prefix_len);
    if shorter_prefix == 0 {
        return true;
    }
    if shorter_prefix > 128 {
        return false;
    }
    let mask = u128::MAX << (128 - shorter_prefix);
    let a_bits = u128::from(a.addr) & mask;
    let b_bits = u128::from(b.addr) & mask;
    a_bits == b_bits
}

impl AllowedIps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, network: IpNetwork, peer: PeerId) -> Result<()> {
        match network {
            IpNetwork::V4(net) => {
                for (existing, existing_peer) in &self.v4 {
                    if *existing_peer != peer && ipv4_overlaps(existing, &net) {
                        return Err(ProofNetError::Config(format!(
                            "overlapping IPv4 network {}/{} (peer {}) with {}/{} (peer {})",
                            net.addr,
                            net.prefix_len,
                            peer.0,
                            existing.addr,
                            existing.prefix_len,
                            existing_peer.0,
                        )));
                    }
                }
                self.v4.push((net, peer));
            }
            IpNetwork::V6(net) => {
                for (existing, existing_peer) in &self.v6 {
                    if *existing_peer != peer && ipv6_overlaps(existing, &net) {
                        return Err(ProofNetError::Config(format!(
                            "overlapping IPv6 network {}/{} (peer {}) with {}/{} (peer {})",
                            net.addr,
                            net.prefix_len,
                            peer.0,
                            existing.addr,
                            existing.prefix_len,
                            existing_peer.0,
                        )));
                    }
                }
                self.v6.push((net, peer));
            }
        }
        Ok(())
    }

    pub fn lookup(&self, addr: IpAddr) -> Option<PeerId> {
        match addr {
            IpAddr::V4(v4) => {
                let mut best: Option<(u8, PeerId)> = None;
                for (net, peer) in &self.v4 {
                    if ipv4_contains(net, v4) {
                        match best {
                            Some((best_prefix, _)) if net.prefix_len > best_prefix => {
                                best = Some((net.prefix_len, *peer));
                            }
                            None => {
                                best = Some((net.prefix_len, *peer));
                            }
                            _ => {}
                        }
                    }
                }
                best.map(|(_, peer)| peer)
            }
            IpAddr::V6(v6) => {
                let mut best: Option<(u8, PeerId)> = None;
                for (net, peer) in &self.v6 {
                    if ipv6_contains(net, v6) {
                        match best {
                            Some((best_prefix, _)) if net.prefix_len > best_prefix => {
                                best = Some((net.prefix_len, *peer));
                            }
                            None => {
                                best = Some((net.prefix_len, *peer));
                            }
                            _ => {}
                        }
                    }
                }
                best.map(|(_, peer)| peer)
            }
        }
    }

    /// Remove all entries for a given peer.
    pub fn remove_peer(&mut self, peer: PeerId) {
        self.v4.retain(|(_, p)| *p != peer);
        self.v6.retain(|(_, p)| *p != peer);
    }

    pub fn contains(&self, peer: PeerId, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(v4) => self
                .v4
                .iter()
                .any(|(net, p)| *p == peer && ipv4_contains(net, v4)),
            IpAddr::V6(v6) => self
                .v6
                .iter()
                .any(|(net, p)| *p == peer && ipv6_contains(net, v6)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u32) -> PeerId {
        PeerId(id)
    }

    fn v4net(addr: &str, prefix_len: u8) -> IpNetwork {
        IpNetwork::V4(Ipv4Network {
            addr: addr.parse().unwrap(),
            prefix_len,
        })
    }

    fn v6net(addr: &str, prefix_len: u8) -> IpNetwork {
        IpNetwork::V6(Ipv6Network {
            addr: addr.parse().unwrap(),
            prefix_len,
        })
    }

    #[test]
    fn exact_match_v4_32() {
        let mut table = AllowedIps::new();
        table.insert(v4net("10.0.0.1", 32), peer(1)).unwrap();
        table.insert(v4net("10.0.0.2", 32), peer(2)).unwrap();

        assert_eq!(table.lookup("10.0.0.1".parse().unwrap()), Some(peer(1)));
        assert_eq!(table.lookup("10.0.0.2".parse().unwrap()), Some(peer(2)));
    }

    #[test]
    fn slash_24_matches_range() {
        let mut table = AllowedIps::new();
        table.insert(v4net("192.168.1.0", 24), peer(1)).unwrap();

        assert_eq!(
            table.lookup("192.168.1.100".parse().unwrap()),
            Some(peer(1))
        );
        assert_eq!(
            table.lookup("192.168.1.255".parse().unwrap()),
            Some(peer(1))
        );
        assert_eq!(table.lookup("192.168.2.1".parse().unwrap()), None);
    }

    #[test]
    fn longest_prefix_wins() {
        let mut table = AllowedIps::new();
        // Same peer owns both /24 and /25 — no overlap conflict
        table.insert(v4net("10.0.0.0", 24), peer(1)).unwrap();
        table.insert(v4net("10.0.0.0", 25), peer(1)).unwrap();

        // /25 covers 10.0.0.0 - 10.0.0.127, /24 covers 10.0.0.0 - 10.0.0.255
        // 10.0.0.50 matches both, but /25 (longer prefix) wins
        assert_eq!(table.lookup("10.0.0.50".parse().unwrap()), Some(peer(1)));
        // 10.0.0.200 only matches /24
        assert_eq!(table.lookup("10.0.0.200".parse().unwrap()), Some(peer(1)));
    }

    #[test]
    fn overlapping_different_peers_rejected() {
        let mut table = AllowedIps::new();
        table.insert(v4net("10.0.0.0", 24), peer(1)).unwrap();

        // /25 within /24 assigned to different peer — must fail
        let result = table.insert(v4net("10.0.0.0", 25), peer(2));
        assert!(result.is_err());
    }

    #[test]
    fn same_peer_overlapping_allowed() {
        let mut table = AllowedIps::new();
        table.insert(v4net("10.0.0.0", 24), peer(1)).unwrap();
        // Same peer, overlapping — allowed
        table.insert(v4net("10.0.0.0", 25), peer(1)).unwrap();
        assert_eq!(table.lookup("10.0.0.50".parse().unwrap()), Some(peer(1)));
    }

    #[test]
    fn ipv4_and_ipv6_independent() {
        let mut table = AllowedIps::new();
        table.insert(v4net("10.0.0.0", 24), peer(1)).unwrap();
        table.insert(v6net("fd00::1", 128), peer(2)).unwrap();

        assert_eq!(table.lookup("10.0.0.1".parse().unwrap()), Some(peer(1)));
        assert_eq!(table.lookup("fd00::1".parse().unwrap()), Some(peer(2)));
        // v6 lookup doesn't find v4 peer
        assert_eq!(table.lookup("fd00::2".parse().unwrap()), None);
    }

    #[test]
    fn lookup_miss_returns_none() {
        let mut table = AllowedIps::new();
        table.insert(v4net("10.0.0.0", 24), peer(1)).unwrap();

        assert_eq!(table.lookup("172.16.0.1".parse().unwrap()), None);
        assert_eq!(table.lookup("::1".parse().unwrap()), None);
    }

    #[test]
    fn contains_validates_source_ip() {
        let mut table = AllowedIps::new();
        table.insert(v4net("10.0.0.0", 24), peer(1)).unwrap();
        table.insert(v4net("192.168.0.0", 16), peer(2)).unwrap();

        assert!(table.contains(peer(1), "10.0.0.5".parse().unwrap()));
        assert!(!table.contains(peer(1), "192.168.1.1".parse().unwrap()));
        assert!(table.contains(peer(2), "192.168.1.1".parse().unwrap()));
        assert!(!table.contains(peer(2), "10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn ipv6_longest_prefix_match() {
        let mut table = AllowedIps::new();
        table.insert(v6net("fd00::", 64), peer(1)).unwrap();
        table.insert(v6net("fd00::", 96), peer(1)).unwrap();

        // /96 is longer, should be preferred for addresses in that range
        assert_eq!(table.lookup("fd00::1".parse().unwrap()), Some(peer(1)));
    }

    #[test]
    fn ipv6_overlapping_different_peers_rejected() {
        let mut table = AllowedIps::new();
        table.insert(v6net("fd00::", 64), peer(1)).unwrap();

        let result = table.insert(v6net("fd00::", 96), peer(2));
        assert!(result.is_err());
    }

    #[test]
    fn prefix_zero_matches_all() {
        let mut table = AllowedIps::new();
        table.insert(v4net("0.0.0.0", 0), peer(1)).unwrap();

        assert_eq!(table.lookup("1.2.3.4".parse().unwrap()), Some(peer(1)));
        assert_eq!(
            table.lookup("255.255.255.255".parse().unwrap()),
            Some(peer(1))
        );
    }
}
