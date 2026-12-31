//! Which proxies may say who the client is. With GRUND_TRUSTED_PROXIES set,
//! `X-Forwarded-For` is read only when the connecting peer is one of them,
//! and the client is the right-most entry that is not itself a trusted
//! proxy. A header from anyone else is ignored, so no client chooses the
//! address it is limited under (grund-docs design/signup-protection.md §6).

use std::net::IpAddr;

use axum::http::HeaderMap;
use clap::Args;

pub use super::proxy_net::ProxyNet;

/// The trusted proxy setting.
#[derive(Clone, Debug, Args)]
pub struct TrustedProxyArgs {
    /// Reverse proxies allowed to name the client in X-Forwarded-For,
    /// comma-separated addresses or CIDRs (e.g. traefik's address on
    /// grund's network). Unset: GRUND_TRUSTED_PROXY_HOPS decides. Cannot be
    /// combined with it.
    #[arg(long, env = "GRUND_TRUSTED_PROXIES")]
    pub trusted_proxies: Option<String>,

    /// The parsed GRUND_TRUSTED_PROXIES.
    #[arg(skip)]
    pub nets: Vec<ProxyNet>,
}

impl TrustedProxyArgs {
    /// Parses the list; refuses it alongside a hop count.
    pub fn validate(&mut self, hops: u8) -> anyhow::Result<()> {
        let listed = self.trusted_proxies.as_deref().unwrap_or_default();
        self.nets = listed
            .split(',')
            .filter(|entry| !entry.trim().is_empty())
            .map(|entry| {
                entry
                    .parse()
                    .map_err(|e| anyhow::anyhow!("GRUND_TRUSTED_PROXIES: {e}"))
            })
            .collect::<anyhow::Result<_>>()?;
        anyhow::ensure!(
            self.nets.is_empty() || hops == 0,
            "GRUND_TRUSTED_PROXIES and GRUND_TRUSTED_PROXY_HOPS cannot both be set"
        );
        Ok(())
    }
}

fn forwarded(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect()
}

/// The client address under `nets`: the peer, unless the peer is trusted
/// and `X-Forwarded-For` names someone untrusted.
pub fn resolve(headers: &HeaderMap, peer: Option<&str>, nets: &[ProxyNet]) -> String {
    let peer = peer.unwrap_or_default();
    let trusted = |address: IpAddr| nets.iter().any(|net| net.contains(address));
    if !peer.parse().is_ok_and(trusted) {
        return peer.to_string();
    }
    for entry in forwarded(headers).into_iter().rev() {
        match entry.parse::<IpAddr>() {
            Ok(address) if trusted(address) => continue,
            Ok(address) => return address.to_canonical().to_string(),
            Err(_) => return entry.chars().take(64).collect(),
        }
    }
    peer.to_string()
}

/// The client address under a hop count: the entry `hops` places from the
/// right of `X-Forwarded-For`, or the peer with 0 hops or too few entries.
pub fn by_hops(headers: &HeaderMap, peer: Option<&str>, hops: u8) -> String {
    let forwarded = forwarded(headers);
    let entry = forwarded
        .len()
        .checked_sub(usize::from(hops))
        .filter(|_| hops > 0)
        .and_then(|index| forwarded.get(index));
    match entry {
        Some(address) => address.chars().take(64).collect(),
        None => peer.unwrap_or_default().to_string(),
    }
}

/// The client address of a request: by GRUND_TRUSTED_PROXIES when it names
/// any proxy, else by GRUND_TRUSTED_PROXY_HOPS.
pub fn client_address(
    headers: &HeaderMap,
    peer: Option<&str>,
    hops: u8,
    nets: &[ProxyNet],
) -> String {
    if nets.is_empty() {
        return by_hops(headers, peer, hops);
    }
    resolve(headers, peer, nets)
}

#[cfg(test)]
#[path = "trusted_proxy_tests.rs"]
mod tests;
