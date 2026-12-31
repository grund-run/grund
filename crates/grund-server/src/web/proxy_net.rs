//! An address or CIDR block a trusted proxy may connect from
//! (GRUND_TRUSTED_PROXIES), and whether an address is inside it.

use std::{net::IpAddr, str::FromStr};

/// An address or a CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyNet {
    network: IpAddr,
    prefix: u8,
}

impl FromStr for ProxyNet {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (address, prefix) = value.trim().split_once('/').unwrap_or((value.trim(), ""));
        let network: IpAddr = address
            .parse()
            .map_err(|_| format!("{value:?} is not an IP address or CIDR"))?;
        let width = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            "" => width,
            bits => bits
                .parse::<u8>()
                .ok()
                .filter(|bits| *bits <= width)
                .ok_or_else(|| format!("{value:?} has a bad prefix length"))?,
        };
        Ok(Self { network, prefix })
    }
}

fn bits(address: IpAddr) -> (u128, u8) {
    match address.to_canonical() {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)) << 96, 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

impl ProxyNet {
    /// Whether `address` is inside this block.
    pub fn contains(&self, address: IpAddr) -> bool {
        let ((network, width), (candidate, candidate_width)) = (bits(self.network), bits(address));
        if width != candidate_width {
            return false;
        }
        let mask = u128::MAX
            .checked_shl(128 - u32::from(self.prefix))
            .unwrap_or(0);
        network & mask == candidate & mask
    }
}
