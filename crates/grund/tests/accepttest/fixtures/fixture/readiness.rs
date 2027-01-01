use std::time::{Duration, Instant};

use anyhow::Context;

use super::super::client;
use super::{DEFAULT_DATABASE_URL, Fixture};

pub const SPAWNED_READY_DEADLINE: Duration = Duration::from_secs(120);

impl Fixture {
    pub async fn becomes_ready_within(&self, within: Duration) -> anyhow::Result<Duration> {
        let started = Instant::now();
        loop {
            if let Ok(response) =
                client::send(&self.origin, "GET", "/health/ready", &[], None).await
                && response.status == 200
            {
                return Ok(started.elapsed());
            }
            anyhow::ensure!(
                started.elapsed() < within,
                "not ready within {within:?}:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub(super) async fn wait_until_live(
        &self,
        log: Option<&std::path::Path>,
    ) -> anyhow::Result<()> {
        let deadline = Instant::now() + SPAWNED_READY_DEADLINE;
        loop {
            let error = match client::send(&self.origin, "GET", "/health/ready", &[], None).await {
                Ok(response) if response.status == 200 => return Ok(()),
                Ok(response) => anyhow::anyhow!("status {}: {}", response.status, response.text()),
                Err(error) => error,
            };
            let child_state = self
                .child
                .lock()
                .unwrap()
                .as_mut()
                .map(|child| {
                    child
                        .try_wait()
                        .map(|status| (child.id(), status))
                        .context("read grund child exit status")
                })
                .transpose()?;
            let exited = child_state.is_some_and(|(_, status)| status.is_some());
            if exited || Instant::now() > deadline {
                let log = log
                    .and_then(|path| std::fs::read_to_string(path).ok())
                    .unwrap_or_default();
                let child_state = match child_state {
                    Some((pid, Some(status))) => format!("pid {pid} exited with {status}"),
                    Some((pid, None)) => format!("pid {pid} is still running"),
                    None => "no local child (external target or network lab)".into(),
                };
                anyhow::bail!(
                    "{}/health/ready never answered 200: {error:#}\nchild: {child_state}\n\
                     (spawned instances need PostgreSQL at GRUND_ACCEPT_DATABASE_URL, default \
                     {DEFAULT_DATABASE_URL}: `docker compose -f compose.yaml -f compose.dev.yaml \
                     up -d postgres nats mailpit`)\n--- server stdout/stderr\n{log}",
                    self.origin.authority()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
