use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    declarative_files::volume, declarative_prune_cli::grund, release_tokens::Forest, stacks::token,
    volume_claims::ship_as, volume_resources::volumes,
};

const CLAIM: &str = "      volumes:\n        data:\n          path: /data\n          name: shop-data\n          existing: true\n";

fn create(f: &Forest, name: &str, key: &str) -> Value {
    json!({"organisation": f.org, "volume": name, "machine": "stack-box", "idempotencyKey": key})
}

pub(super) async fn holds_volumes(f: &Forest) -> anyhow::Result<String> {
    let started = std::time::Instant::now();
    loop {
        let body = json!({"organisation": f.org}).to_string();
        f.when
            .calling("/grund.machine.v1.MachineService/ListMachines", &body)
            .await?;
        let listed = f.then.status(200)?.json()?;
        let machine = &listed["machines"][0];
        if machine["capabilities"]["volumes"] == true {
            return Ok(machine["machineId"].as_str().unwrap_or_default().to_owned());
        }
        ensure!(
            started.elapsed().as_secs() < 30,
            "stack-box never reported volumes: {listed}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn an_organisation_volume_is_created_on_an_own_machine_and_a_stack_claims_it_by_name()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    holds_volumes(&f).await?;
    let made = volumes(&f, "CreateVolume", create(&f, "shop-data", "c-1"), 200).await?;
    let made = &made["volume"];
    ensure!(
        made["lifecycle"] == "available",
        "created volumes wait for a claim: {made}"
    );
    let again = volumes(&f, "CreateVolume", create(&f, "shop-data", "c-1"), 200).await?;
    ensure!(
        again["volume"]["volumeId"] == made["volumeId"],
        "a retry returns the same volume: {again}"
    );
    volumes(&f, "CreateVolume", create(&f, "shop-data", "c-2"), 400).await?;
    let elsewhere = json!({"organisation": f.org, "volume": "lost", "machine": "nowhere", "idempotencyKey": "c-3"});
    volumes(&f, "CreateVolume", elsewhere, 404).await?;

    let full = token(&f.when, &f.then, &f.org, "admin", "TOKEN_SCOPE_FULL", &[]).await?;
    let args = [
        "volume",
        "create",
        "cli-data",
        "--machine",
        "stack-box",
        "--reclaim",
        "delete",
    ];
    let cli = grund(&f, full.trim_start_matches("Bearer "), &args).await?;
    ensure!(
        cli["reclaim"] == "delete" && cli["lifecycle"] == "available",
        "{cli}"
    );

    let stack = ship_as(&f, "shop", CLAIM, "r-1").await?;
    ensure!(
        volume(&stack, "db")?["volumeId"] == made["volumeId"],
        "the stack claims the created volume: {stack}"
    );
    Ok(())
}

#[tokio::test]
async fn the_volumes_page_creates_a_volume_on_an_own_machine() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let machine = holds_volumes(&f).await?;
    let page = format!("/{}/volumes", f.org);
    f.when.visiting(&page).await?;
    f.then
        .status(200)?
        .body_contains("Create a volume")?
        .body_contains("stack-box")?;
    let action = format!("{page}/create");
    let fields = [
        ("key", "form-1"),
        ("name", "web-data"),
        ("machine", machine.as_str()),
        ("reclaim", "delete"),
    ];
    f.when.submitting(&page, &action, &fields).await?;
    f.then.redirects_to(&format!("{page}?done=created"))?;
    let mut taken = fields;
    taken[0].1 = "form-2";
    f.when.submitting(&page, &action, &taken).await?;
    f.then.redirects_to(&format!("{page}?error=name"))?;
    let get = json!({"organisation": f.org, "volume": "web-data"});
    let made = volumes(&f, "GetVolume", get, 200).await?;
    ensure!(
        made["volume"]["lifecycle"] == "available" && made["volume"]["reclaim"] == "delete",
        "{made}"
    );
    Ok(())
}
