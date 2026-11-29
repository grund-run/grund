//! Whether this machine can run grund's containers, from what the kernel
//! says: no download, no daemon, a few small files read.

use std::path::Path;

use grund_agent::runtime::AppsCapabilities;

use crate::binaries::Arch;

/// `CGROUP2_SUPER_MAGIC`: the filesystem of a cgroup v2 hierarchy.
pub const CGROUP2_MAGIC: i64 = 0x6367_7270;

/// Memory kept for the kernel's runtime allocations, agent, containerd and shims.
pub const SYSTEM_MEMORY_RESERVE_MIB: u64 = 256;
/// CPU kept for the agent, containerd and the operating system.
pub const SYSTEM_CPU_RESERVE_MILLIS: u32 = 250;

/// What the machine's kernel and files say, gathered by [`HostFacts::read`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFacts {
    pub euid: u32,
    /// The kernel's architecture name (`uname -m`).
    pub arch: String,
    /// Whether `/sys/fs/cgroup` is a cgroup v2 hierarchy.
    pub cgroup2: bool,
    /// `/sys/fs/cgroup/cgroup.controllers`.
    pub controllers: String,
    /// `/proc/filesystems`.
    pub filesystems: String,
    /// Whether the overlay module is on disk, to be loaded on first mount.
    pub overlay_module: bool,
    /// `/proc/meminfo`.
    pub meminfo: String,
    pub cpus: usize,
    /// Why one of the files above could not be read, when it exists and
    /// still could not: then its field says nothing about the machine.
    pub unreadable: Option<String>,
}

impl HostFacts {
    /// Reads this machine's facts.
    pub fn read() -> Self {
        let release = kernel_release();
        let overlay_module = !release.is_empty()
            && Path::new(&format!("/lib/modules/{release}/kernel/fs/overlayfs")).is_dir();
        let mut unreadable = None;
        Self {
            euid: unsafe { libc::geteuid() },
            arch: std::env::consts::ARCH.into(),
            cgroup2: fs_magic(Path::new("/sys/fs/cgroup")) == Some(CGROUP2_MAGIC),
            controllers: read("/sys/fs/cgroup/cgroup.controllers", &mut unreadable),
            filesystems: read("/proc/filesystems", &mut unreadable),
            overlay_module,
            meminfo: read("/proc/meminfo", &mut unreadable),
            cpus: std::thread::available_parallelism().map_or(1, |n| n.get()),
            unreadable,
        }
    }
}

fn read(path: &str, unreadable: &mut Option<String>) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| {
        if error.kind() != std::io::ErrorKind::NotFound && unreadable.is_none() {
            *unreadable = Some(why_unreadable(path, &error));
        }
        String::new()
    })
}

fn why_unreadable(path: &str, error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::EMFILE) => {
            format!("the agent has no file descriptors left (cannot read {path}: {error})")
        }
        Some(libc::ENFILE) => {
            format!("the system has no file descriptors left (cannot read {path}: {error})")
        }
        _ => format!("cannot read {path}: {error}"),
    }
}

fn kernel_release() -> String {
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut name) } != 0 {
        return String::new();
    }
    let release: Vec<u8> = name
        .release
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8_lossy(&release).into_owned()
}

fn fs_magic(path: &Path) -> Option<i64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some(stat.f_type as i64)
}

/// What `facts` allow, with the first reason they do not.
pub fn assess(facts: &HostFacts) -> AppsCapabilities {
    let memory_mib = facts
        .meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| {
            rest.trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map_or(0, |kib| kib / 1024)
        .saturating_sub(SYSTEM_MEMORY_RESERVE_MIB);
    let cpu_millis = u32::try_from(facts.cpus.saturating_mul(1000))
        .unwrap_or(u32::MAX)
        .saturating_sub(SYSTEM_CPU_RESERVE_MILLIS);
    let controllers: Vec<&str> = facts.controllers.split_whitespace().collect();
    let overlay = facts
        .filesystems
        .lines()
        .any(|line| line.split_whitespace().last() == Some("overlay"));
    let reason = if Arch::parse(&facts.arch).is_none() {
        format!("containers run on x86_64 and aarch64, not {}", facts.arch)
    } else if facts.euid != 0 {
        "the agent does not run as root".to_string()
    } else if let Some(unreadable) = &facts.unreadable {
        unreadable.clone()
    } else if !facts.cgroup2 {
        "/sys/fs/cgroup is not cgroup v2".to_string()
    } else if !controllers.contains(&"memory") || !controllers.contains(&"cpu") {
        "cgroup v2 lacks the memory or cpu controller".to_string()
    } else if !overlay && !facts.overlay_module {
        "the kernel has no overlay filesystem".to_string()
    } else if memory_mib == 0 || cpu_millis == 0 {
        "no app capacity remains after the system reserve".to_string()
    } else {
        String::new()
    };
    AppsCapabilities {
        apps: reason.is_empty(),
        reason,
        arch: facts.arch.clone(),
        memory_mib,
        cpu_millis,
        resources_allocatable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capable() -> HostFacts {
        HostFacts {
            euid: 0,
            arch: "x86_64".into(),
            cgroup2: true,
            controllers: "cpuset cpu io memory hugetlb pids rdma misc\n".into(),
            filesystems: "nodev\tsysfs\nnodev\tproc\n\text4\nnodev\toverlay\n".into(),
            overlay_module: false,
            meminfo: "MemTotal:        2014412 kB\nMemFree:          1201212 kB\n".into(),
            cpus: 2,
            unreadable: None,
        }
    }

    #[test]
    fn running_out_of_descriptors_is_the_reason_not_a_missing_controller() {
        let mut facts = capable();
        facts.controllers = String::new();
        facts.unreadable = Some(why_unreadable(
            "/sys/fs/cgroup/cgroup.controllers",
            &std::io::Error::from_raw_os_error(libc::EMFILE),
        ));
        let caps = assess(&facts);
        assert!(!caps.apps);
        assert!(
            caps.reason.starts_with(
                "the agent has no file descriptors left (cannot read /sys/fs/cgroup/cgroup.controllers: "
            ),
            "{}",
            caps.reason
        );
        assert!(caps.reason.chars().count() <= 200, "{}", caps.reason);
    }

    #[test]
    fn a_file_that_does_not_exist_is_an_absent_feature_not_an_unreadable_one() {
        let mut unreadable = None;
        assert_eq!(read("/proc/grund-no-such-file", &mut unreadable), "");
        assert_eq!(unreadable, None);
        assert_eq!(read("/proc/self", &mut unreadable), "");
        assert!(unreadable.unwrap().starts_with("cannot read /proc/self: "));
    }

    #[test]
    fn a_root_agent_on_cgroup_v2_with_overlay_can_run_apps() {
        let caps = assess(&capable());
        assert!(caps.apps, "{}", caps.reason);
        assert_eq!(caps.reason, "");
        assert_eq!(caps.arch, "x86_64");
        assert_eq!(caps.memory_mib, 1711);
        assert_eq!(caps.cpu_millis, 1750);
    }

    #[test]
    fn each_missing_piece_is_the_reason() {
        for (change, reason) in [
            (
                (|f: &mut HostFacts| f.arch = "riscv64".into()) as fn(&mut HostFacts),
                "containers run on x86_64 and aarch64, not riscv64",
            ),
            (|f| f.euid = 1000, "the agent does not run as root"),
            (|f| f.cgroup2 = false, "/sys/fs/cgroup is not cgroup v2"),
            (
                |f| f.controllers = "cpuset io pids".into(),
                "cgroup v2 lacks the memory or cpu controller",
            ),
            (
                |f| f.filesystems = "nodev\tproc\n".into(),
                "the kernel has no overlay filesystem",
            ),
        ] {
            let mut facts = capable();
            change(&mut facts);
            let caps = assess(&facts);
            assert!(!caps.apps);
            assert_eq!(caps.reason, reason);
        }
    }

    #[test]
    fn an_overlay_module_on_disk_is_enough() {
        let mut facts = capable();
        facts.filesystems = "nodev\tproc\n".into();
        facts.overlay_module = true;
        assert!(assess(&facts).apps);
        facts.arch = "aarch64".into();
        assert!(assess(&facts).apps);
    }

    #[test]
    fn system_capacity_is_never_advertised_as_app_capacity() {
        let mut facts = capable();
        facts.meminfo = "MemTotal: 131072 kB\n".into();
        facts.cpus = 1;
        let caps = assess(&facts);
        assert!(!caps.apps);
        assert_eq!(caps.memory_mib, 0);
        assert_eq!(caps.cpu_millis, 750);
        assert_eq!(
            caps.reason,
            "no app capacity remains after the system reserve"
        );
    }
}
