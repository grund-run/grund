use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const STEP: &str = include_str!("../src/app/postgres-password.sh");

fn found(tool: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {tool}")])
        .output()
        .is_ok_and(|out| out.status.success())
}

fn run(command: &mut Command, what: &str) -> Output {
    let out = command.output().expect(what);
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn stub(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

struct Cluster {
    root: PathBuf,
    port: u16,
}

impl Cluster {
    fn new(password: &str) -> Self {
        let root = std::env::temp_dir().join(format!("gpw-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["stubs", "stash"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        stub(&root.join("stubs"), "gosu", "shift\nexec \"$@\"");
        stub(&root.join("stubs"), "chown", "exit 0");
        fs::write(root.join("old"), password).unwrap();
        let data = root.join("data");
        run(
            Command::new("initdb")
                .arg("-D")
                .arg(&data)
                .args(["-U", "grund", "-A", "scram-sha-256", "--pwfile"])
                .arg(root.join("old")),
            "initdb",
        );
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        Self { root, port }
    }

    fn step(&self, secret: &str) -> String {
        let script = format!(
            "log() {{ printf 'grund: %s\\n' \"$*\" >&2; }}\nfail() {{ log \"$*\"; exit 1; }}\nstash={}\n{STEP}",
            self.root.join("stash").display()
        );
        let path = format!(
            "{}:{}",
            self.root.join("stubs").display(),
            std::env::var("PATH").unwrap()
        );
        let out = run(
            Command::new("sh")
                .args(["-ec", &script])
                .env("PATH", path)
                .env("PGDATA", self.root.join("data"))
                .env("POSTGRES_USER", "grund")
                .env("POSTGRES_PASSWORD", secret),
            "the password step",
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn pg_ctl(&self, action: &str) {
        let options = format!(
            "-p {} -k {} -c listen_addresses=127.0.0.1",
            self.port,
            self.root.display()
        );
        run(
            Command::new("pg_ctl")
                .arg("-D")
                .arg(self.root.join("data"))
                .args(["-o", &options, "-l"])
                .arg(self.root.join("log"))
                .args(["-w", "-m", "fast", action]),
            action,
        );
    }

    fn signs_in(&self, password: &str) -> bool {
        Command::new("psql")
            .args([
                "-X",
                "-w",
                "-h",
                "127.0.0.1",
                "-U",
                "grund",
                "-d",
                "postgres",
            ])
            .args(["-p", &self.port.to_string(), "-c", "SELECT 1"])
            .env("PGPASSWORD", password)
            .output()
            .is_ok_and(|out| out.status.success())
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_cluster_made_with_another_password_gets_the_services_secret_once() {
    if !["initdb", "pg_ctl", "psql", "sha256sum"]
        .iter()
        .all(|t| found(t))
    {
        eprintln!("skipped: needs initdb, pg_ctl, psql and sha256sum on PATH");
        return;
    }
    let cluster = Cluster::new("source-secret");
    let said = cluster.step("copy-secret");
    assert!(
        said.contains("set the grund role's password to this service's secret"),
        "{said}"
    );
    cluster.pg_ctl("start");
    let (new, old) = (
        cluster.signs_in("copy-secret"),
        cluster.signs_in("source-secret"),
    );
    cluster.pg_ctl("stop");
    assert!(
        new && !old,
        "the copy's secret signs in and the source's does not"
    );
    let again = cluster.step("copy-secret");
    assert!(!again.contains("password"), "no second reset: {again}");
}
