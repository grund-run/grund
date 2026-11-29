//! The agent's open-file limit and its use. systemd's default soft limit
//! is 1024 and Rust never raises it; [`raise`] covers hosts whose unit sets
//! no `LimitNOFILE=`.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// This process's open-file limit; `None` is unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub soft: Option<u64>,
    pub hard: Option<u64>,
}

/// Raises this process's soft open-file limit to its hard limit, and
/// returns the limit in force afterwards. A refusal leaves the limit as it
/// was and returns why.
pub fn raise() -> Result<Limit, (Limit, std::io::Error)> {
    let before = limit();
    if before.soft == before.hard {
        return Ok(before);
    }
    match setrlimit(
        Resource::Nofile,
        Rlimit {
            current: before.hard,
            maximum: before.hard,
        },
    ) {
        Ok(()) => Ok(limit()),
        Err(error) => Err((limit(), error.into())),
    }
}

/// This process's open-file limit now.
pub fn limit() -> Limit {
    let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
    Limit {
        soft: current,
        hard: maximum,
    }
}

/// How many descriptors this process holds open, from `/proc/self/fd`;
/// `None` when it cannot be read, as when no descriptor is left to read it
/// with.
pub fn open() -> Option<u64> {
    let mut count = 0_u64;
    for entry in std::fs::read_dir("/proc/self/fd").ok()? {
        entry.ok()?;
        count += 1;
    }
    count.checked_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_soft_limit_is_raised_to_the_hard_limit() {
        let raised = raise().map_err(|(_, error)| error).unwrap();
        assert_eq!(raised.soft, raised.hard);
        assert_eq!(limit(), raised);
        assert_eq!(raise().map_err(|(_, error)| error).unwrap(), raised);
    }

    #[test]
    fn the_open_count_follows_descriptors_opened_and_closed() {
        let files: Vec<std::fs::File> = (0..64)
            .map(|_| std::fs::File::open("/proc/self/stat").unwrap())
            .collect();
        let held = open().unwrap();
        drop(files);
        let after = open().unwrap();
        assert!(
            held >= 64 && after + 32 <= held,
            "{held} open with the files, {after} after"
        );
    }
}
