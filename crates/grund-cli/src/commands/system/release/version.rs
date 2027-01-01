use clap::ValueEnum;

use crate::error::{CliError, CliResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Channel {
    Stable,
    Alpha,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    base: [u64; 3],
    alpha: Option<u64>,
}

impl Version {
    pub fn parse(tag: &str) -> CliResult<Self> {
        let invalid = || {
            CliError::usage("version must be vX.Y.Z or vX.Y.Z-alpha.N (N starts at 1)")
                .field("version")
        };
        let raw = tag.strip_prefix('v').ok_or_else(invalid)?;
        let (base, alpha) = match raw.split_once("-alpha.") {
            Some((base, number)) => (base, Some(number)),
            None => (raw, None),
        };
        let number = |s: &str| -> CliResult<u64> {
            if s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return Err(invalid());
            }
            s.parse().map_err(|_| invalid())
        };
        let mut parts = base.split('.');
        let base = [
            number(parts.next().ok_or_else(invalid)?)?,
            number(parts.next().ok_or_else(invalid)?)?,
            number(parts.next().ok_or_else(invalid)?)?,
        ];
        if parts.next().is_some() {
            return Err(invalid());
        }
        let alpha = alpha.map(number).transpose()?;
        if alpha == Some(0) {
            return Err(invalid());
        }
        Ok(Self { base, alpha })
    }

    pub fn channel(&self) -> Channel {
        if self.alpha.is_some() {
            Channel::Alpha
        } else {
            Channel::Stable
        }
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.base
            .cmp(&other.base)
            .then_with(|| match (self.alpha, other.alpha) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => a.cmp(&b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
