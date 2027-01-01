//! `/{org}/apps`: an organisation's apps (searched, sorted, as a list or a
//! grid), `/{org}/deploy` for a new app, and each app's page with its
//! copies, its rollout, its releases and the forms that deploy, scale, roll
//! back and set secrets (grund-docs design/apps.md §8.5, §5.4, §9). Also
//! `/{org}/templates`, the premade apps Deploy app also offers
//! (`grund_domain::app::templates`). Every member sees the pages; owners and
//! admins change. The handlers call the same service as
//! `grund.app.v1.AppService`, so the pages and the API refuse the same
//! things.

use axum::{
    Form,
    extract::{Path, Query, State as AxumState},
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use grund_config::app::{
    file::{SCHEMA_PATH, render as render_file},
    spec::{
        AppSpec, CheckKind, CheckSpec, EnvVar, MAX_COPIES, PortSpec, Protocol, STOP_SIGNALS,
        SecretEnv, SettingsInput, StopSpec, VolumeSpec,
    },
};
use grund_domain::app::{
    ReleaseSource,
    updates::{CandidateKind, ImageUpdate, UpdateState},
};
use grund_domain::{app::templates, organisation::Role};
use grund_store::{
    apps::{ReleaseRow, ReplicaRow},
    organisations::Membership,
};

use serde::Deserialize;
use uuid::Uuid;

use crate::services::deletion::{AppDeletion, Deletion};
use crate::{
    services::{
        app_telemetry::AppTelemetryState,
        apps::{
            AppListing, AppStack, AppView, ApplyImageUpdate, AppsError, AppsState, Change,
            DeployInput, Launch,
        },
        backups::BackupsState,
        domains::DomainsState,
        entry::{EntryState, publishes},
        machines::MachinesState,
        sessions::Session,
        volumes::VolumesState,
    },
    state::State,
    web::{
        browser::Browser,
        orgs::Member,
        pages::{AppSearch, PageError, PageResult, forged, redirect, signed_in_typed},
    },
};

pub(super) fn manages(membership: &Membership) -> bool {
    Role::parse(&membership.role).is_some_and(|role| role.manages_members())
}

fn days_remaining(deadline: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    (deadline - now).num_seconds().max(0).saturating_add(86_399) / 86_400
}

fn when(at: DateTime<Utc>) -> String {
    at.format("%-d %b %Y %H:%M UTC").to_string()
}

fn connected(seen: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    seen.is_some_and(|seen| now - seen <= chrono::Duration::seconds(30))
}

fn copies(n: usize) -> String {
    if n == 1 {
        "1 copy".into()
    } else {
        format!("{n} copies")
    }
}

fn replica_words(replica: &ReplicaRow, now: DateTime<Utc>) -> (String, &'static str) {
    let machine = replica
        .machine_name
        .clone()
        .unwrap_or_else(|| "its machine".into());
    if !connected(replica.last_seen_at, now) {
        return (format!("{machine} is not responding"), "orange");
    }
    if replica.state == "draining" {
        return ("Finishing its requests".into(), "muted");
    }
    let reason = replica.reason.clone().unwrap_or_default();
    match replica.observed_state.as_deref() {
        None => ("Waiting for its machine".into(), "muted"),
        Some("pulling") if reason.is_empty() => ("Fetching its image".into(), "muted"),
        Some("pulling") => (capitalise(&reason), "orange"),
        Some("starting") => ("Starting".into(), "muted"),
        Some("running") if replica.ready == Some(true) => ("Ready".into(), "ok"),
        Some("running") if reason.is_empty() => ("Running, not ready yet".into(), "muted"),
        Some("running") => (format!("Not ready: {reason}"), "orange"),
        Some("exited") => (
            format!(
                "Keeps stopping (exit code {}, {} restarts). grund restarts it.",
                replica.last_exit_code.unwrap_or(0),
                replica.restarts.unwrap_or(0)
            ),
            "orange",
        ),
        Some("refused") => (format!("{machine} refused it: {reason}"), "orange"),
        Some("failed") => (capitalise(&reason), "orange"),
        Some("stopping") => ("Stopping".into(), "muted"),
        Some(other) => (capitalise(other), "muted"),
    }
}

fn capitalise(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

struct Health {
    word: &'static str,
    tone: &'static str,
}

fn ready_copies(view: &AppView, release: i64, now: DateTime<Utc>) -> usize {
    view.replicas
        .iter()
        .filter(|r| {
            r.release as i64 == release
                && r.state == "running"
                && r.ready == Some(true)
                && connected(r.last_seen_at, now)
        })
        .count()
}

fn health(view: &AppView, now: DateTime<Utc>) -> Health {
    let row = &view.row;
    let wanted = row.settings.0.copies as usize;
    let current = row.current_release.map(i64::from);
    let ready = current.map_or(0, |c| ready_copies(view, c, now));
    let (word, tone) = match row.rollout.as_ref().and_then(|r| r["state"].as_str()) {
        _ if row.deleted_at.is_some() => ("Deleted", "muted"),
        _ if row.halted => ("Failed", "danger"),
        Some("in_progress") => ("Rolling out", "blue"),
        Some("failed") => ("Failed", "danger"),
        _ => match current {
            None => ("Stopped", "muted"),
            Some(_) if ready >= wanted => ("Live", "ok"),
            Some(_) => ("Degraded", "orange"),
        },
    };
    Health { word, tone }
}

/// The icon for a recognized product image, or a neutral glyph for whoami.
/// Other Docker Hub images use `docker`; images from elsewhere use `image`.
pub fn image_icon(image: &str) -> &'static str {
    const KNOWN: &[(&str, &[&str])] = &[
        ("nginx", &["nginx", "nginx-unprivileged", "openresty"]),
        (
            "postgres",
            &[
                "postgres",
                "postgresql",
                "postgis",
                "timescaledb",
                "timescaledb-ha",
            ],
        ),
        ("redis", &["redis", "redis-stack", "redis-stack-server"]),
        ("nats", &["nats", "nats-streaming", "nats-server"]),
        ("clickhouse", &["clickhouse", "clickhouse-server"]),
        ("mongo", &["mongo", "mongodb", "mongodb-community-server"]),
        ("node", &["node"]),
        ("python", &["python"]),
        ("prometheus", &["prometheus"]),
        ("rabbitmq", &["rabbitmq"]),
        ("minio", &["minio"]),
        ("image", &["whoami"]),
    ];
    let reference = image.split('@').next().unwrap_or_default().trim();
    let mut parts: Vec<&str> = reference.split('/').collect();
    let registry = (parts.len() > 1
        && (parts[0].contains('.') || parts[0].contains(':') || parts[0] == "localhost"))
        .then(|| parts.remove(0));
    let hosted = registry.is_some_and(|host| {
        !matches!(
            host,
            "docker.io" | "index.docker.io" | "registry-1.docker.io"
        )
    });
    let name = parts
        .last()
        .and_then(|last| last.split(':').next())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let known = KNOWN
        .iter()
        .find(|(_, names)| names.contains(&name.as_str()));
    match known {
        Some((icon, _)) => icon,
        None if reference.is_empty() || hosted => "image",
        None => "docker",
    }
}

fn internal_address(name: &str, spec: &AppSpec) -> Option<String> {
    spec.ports
        .first()
        .map(|port| format!("{name}.grund.internal:{}", port.port))
}

pub struct ListingView {
    pub name: String,
    pub tone: &'static str,
    pub copies: u32,
    pub icon: &'static str,
    pub image: String,
    pub address: Option<String>,
    pub internal: Option<String>,
    pub public: bool,
    pub update_label: &'static str,
    pub update_tone: &'static str,
    pub stack: Option<AppStack>,
}

/// An app as a list row or card shows it.
pub fn listing_view(listing: &AppListing) -> ListingView {
    let view = &listing.view;
    let Health { tone, .. } = health(view, Utc::now());
    let image = listing
        .spec
        .as_ref()
        .map(|spec| spec.image.clone())
        .unwrap_or_default();
    ListingView {
        name: view.row.name.clone(),
        tone,
        copies: view.row.settings.0.copies,
        icon: image_icon(&image),
        image,
        update_label: update_words(listing.update.state).0,
        update_tone: update_words(listing.update.state).1,
        address: listing.address.clone(),
        public: listing.spec.as_ref().is_some_and(publishes),
        stack: listing.stack.clone(),
        internal: listing
            .spec
            .as_ref()
            .and_then(|spec| internal_address(&view.row.name, spec)),
    }
}

/// The distinct icons of `listings`, for the page's sprite.
pub fn icons_of(listings: &[&AppListing]) -> Vec<&'static str> {
    let mut icons: Vec<&'static str> = listings
        .iter()
        .map(|l| {
            image_icon(
                l.spec
                    .as_ref()
                    .map(|s| s.image.as_str())
                    .unwrap_or_default(),
            )
        })
        .collect();
    icons.sort_unstable();
    icons.dedup();
    icons
}

const SORTS: &[(&str, &str)] = &[
    ("name", "Name"),
    ("deployed", "Last deployed"),
    ("created", "Newest"),
];

fn sort_listings(listings: &mut [&AppListing], sort: &str) {
    match sort {
        "deployed" => listings.sort_by(|a, b| {
            b.deployed_at
                .cmp(&a.deployed_at)
                .then_with(|| a.view.row.name.cmp(&b.view.row.name))
        }),
        "created" => listings.sort_by(|a, b| {
            b.view
                .row
                .created_at
                .cmp(&a.view.row.created_at)
                .then_with(|| a.view.row.name.cmp(&b.view.row.name))
        }),
        _ => listings.sort_by(|a, b| a.view.row.name.cmp(&b.view.row.name)),
    }
}

fn matches(listing: &AppListing, query: &str) -> bool {
    query.is_empty()
        || listing.view.row.name.contains(query)
        || listing
            .spec
            .as_ref()
            .is_some_and(|spec| spec.image.to_ascii_lowercase().contains(query))
}

struct ReleaseWords {
    by: String,
    verb: String,
    source: &'static str,
}

fn restarted(row: &ReleaseRow) -> bool {
    row.source == "dashboard" && row.rollback_of.is_some()
}

fn release_words(row: &ReleaseRow) -> ReleaseWords {
    ReleaseWords {
        by: row
            .created_by_name
            .clone()
            .unwrap_or_else(|| "someone".into()),
        verb: match row.rollback_of {
            Some(number) if row.source == "rollback" => format!("Rolled back to v{number}"),
            _ if restarted(row) => "Restarted".into(),
            _ => "Deployed".into(),
        },
        source: match row.source.as_str() {
            "dashboard" => "from the dashboard",
            "api" => "from the API",
            "file" => "from grund.yaml",
            _ => "",
        },
    }
}

pub struct ReleaseView {
    pub event: String,
    pub short_digest: String,
    pub number: i32,
    pub image: String,
    pub digest: String,
    pub by: String,
    pub verb: String,
    pub source: &'static str,
    pub at: String,
    pub ago: String,
    pub iso: String,
    pub note: String,
    pub outcome: &'static str,
    pub tone: &'static str,
    pub state: &'static str,
    pub reason: Option<String>,
    pub live: bool,
    pub again: &'static str,
}

fn release_view(row: &ReleaseRow, current: Option<i32>, now: DateTime<Utc>) -> ReleaseView {
    let (outcome, tone, state) = match row.outcome.as_deref() {
        Some("rolling_out") => ("Releasing", "blue", "busy"),
        Some("live") => ("Live", "ok", "ok"),
        Some("replaced") => ("Replaced", "muted", ""),
        Some("failed") => ("Failed", "danger", "failed"),
        Some("superseded") => ("Superseded", "muted", ""),
        _ => ("Made", "muted", ""),
    };
    let words = release_words(row);
    let digest = row.image_digest.trim_start_matches("sha256:");
    ReleaseView {
        event: match row.rollback_of {
            Some(number) if row.source == "rollback" => {
                format!("v{} · rolled back to v{number}", row.number)
            }
            _ if restarted(row) => format!("v{} · restart", row.number),
            _ => format!("v{} · deployed", row.number),
        },
        short_digest: digest.chars().take(12).collect(),
        number: row.number,
        image: row.spec.0.image.clone(),
        digest: row.image_digest.clone(),
        by: words.by,
        verb: words.verb,
        source: words.source,
        at: when(row.created_at),
        ago: super::time::ago(row.created_at, now),
        iso: row.created_at.to_rfc3339(),
        note: if restarted(row) {
            String::new()
        } else {
            row.note.clone()
        },
        outcome,
        tone,
        state,
        reason: row.reason.clone(),
        live: row.outcome.as_deref() == Some("live"),
        again: if current.is_some_and(|c| row.number < c) {
            "Roll back to this"
        } else {
            "Run this again"
        },
    }
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    done: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    sort: String,
    #[serde(default)]
    view: String,
}

pub struct RestorableApp {
    pub name: String,
    pub status: String,
    pub stack: Option<AppStack>,
}

fn notice_words(done: &str) -> &'static str {
    match done {
        "created" => "App made. Its first release is rolling out.",
        "released-file" => "grund.yaml applied as a new release. It is rolling out.",
        "released" => "Saved as a new release. It is rolling out.",
        "update-checked" => "Image update check completed.",
        "image-updated" => "Image update released. It is rolling out.",
        "restart-requested" => "Restart requested. It is rolling out as a new release.",
        "saved" => "Saved.",
        "secret" => "Secret stored. A release that reads it is rolling out.",
        "secret-removed" => "Secret removed. A release without it is rolling out.",
        "backup-setup" => {
            "Backup destination saved. No recovery point is available until a successful backup is restored and verified."
        }
        "restore-requested" => {
            "Restore requested into a new app-owned volume. The source has not changed."
        }
        "rolled-back" => "Rolling back, as a new release.",
        "deleted" => "App deleted. Its copies are stopping; restore before the displayed deadline.",
        "app-restored" => "App restored.",
        "volume-restored" => "Volume restored.",
        _ => "",
    }
}

fn error_words(error: &str) -> &'static str {
    match error {
        "not-allowed" => "Your role does not allow that.",
        "gone" => "That app is no longer there.",
        "restore-unavailable" => "Nothing was restored. The recovery window may have closed.",
        "no-release" => "It has no release to change yet.",
        "backup" => {
            "The backup destination was not saved. Check the endpoint, volume attachment, and destination version."
        }
        "restore" => {
            "Nothing was restored. Choose an existing verified recovery point and a different volume name on an eligible machine."
        }
        _ => "",
    }
}

/// `/{org}/apps`, searched by `q`, ordered by `sort` and drawn as `view`
/// (`list` or `grid`).
pub struct AppsPage<'a> {
    pub slug: String,
    pub list_href: String,
    pub grid_href: String,
    pub all_href: String,
    pub icons: Vec<&'static str>,
    pub apps: Vec<ListingView>,
    pub restorable: Vec<RestorableApp>,
    pub total: usize,
    pub list: &'a AppSearch,
    pub sorts: &'static [(&'static str, &'static str)],
    pub notice: &'static str,
    pub error: &'static str,
    pub manages: bool,
    pub csrf: &'a str,
}

pub async fn apps_page(
    AxumState(state): AxumState<State>,
    Member {
        browser,
        session,
        membership,
    }: Member,
    Query(query): Query<ListQuery>,
) -> PageResult {
    let listings = state
        .apps()
        .listings(membership.organisation_id, &membership.slug)
        .await
        .map_err(|e| PageError::from(anyhow::anyhow!(e)))?;
    let restorable = if membership.role == "owner" {
        let deleted = state
            .apps()
            .restorable(membership.organisation_id)
            .await
            .map_err(|e| PageError::from(anyhow::anyhow!(e)))?;
        let mut stacks = if deleted.is_empty() {
            std::collections::HashMap::new()
        } else {
            state
                .apps()
                .stack_owners(membership.organisation_id)
                .await
                .map_err(|e| PageError::from(anyhow::anyhow!(e)))?
        };
        let mut rows: Vec<RestorableApp> = deleted
            .into_iter()
            .filter_map(|row| {
                let deleted_at = row.deleted_at?;
                let purge_after = row.purge_after?;
                if purge_after <= Utc::now() {
                    return None;
                }
                Some(RestorableApp {
                    status: AppsError::NameReserved {
                        name: row.name.clone(),
                        deleted_at,
                        purge_after,
                    }
                    .to_string(),
                    name: row.name,
                    stack: stacks.remove(&row.app_id),
                })
            })
            .collect();
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        rows
    } else {
        Vec::new()
    };
    let q: String = query
        .q
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(100)
        .collect();
    let sort = SORTS
        .iter()
        .find(|(value, _)| *value == query.sort)
        .map_or("name", |(value, _)| value);
    let view = if query.view == "grid" { "grid" } else { "list" };
    let mut shown: Vec<&AppListing> = listings.iter().filter(|l| matches(l, &q)).collect();
    sort_listings(&mut shown, sort);
    let href = |q: &str, view: &str| {
        let mut pairs = Vec::new();
        if !q.is_empty() {
            pairs.push(("q", q));
        }
        pairs.extend([("sort", sort), ("view", view)]);
        format!(
            "/{}/apps?{}",
            membership.slug,
            serde_urlencoded::to_string(pairs).unwrap_or_default()
        )
    };
    let list = AppSearch {
        q,
        sort: sort.into(),
        view: view.into(),
    };
    signed_in_typed(
        &state,
        &browser,
        &session,
        Some(&membership),
        StatusCode::OK,
        "Apps",
        "apps",
        Some(&list),
        None,
        None,
        |_, csrf| {
            let total = listings.len() + restorable.len();
            let page = AppsPage {
                slug: membership.slug.clone(),
                list_href: href(&list.q, "list"),
                grid_href: href(&list.q, "grid"),
                all_href: href("", view),
                icons: icons_of(&shown),
                apps: shown.iter().map(|l| listing_view(l)).collect(),
                restorable: restorable
                    .into_iter()
                    .filter(|row| list.q.is_empty() || row.name.contains(&list.q))
                    .collect(),
                total,
                list: &list,
                sorts: SORTS,
                notice: notice_words(&query.done),
                error: error_words(&query.error),
                manages: manages(&membership),
                csrf,
            };
            crate::templates::compiled::pages::apps::render(&page)
        },
    )
    .await
}

/// Which mode `/{org}/deploy` shows, and the template it starts on.
#[derive(Deserialize, Default)]
pub struct DeployQuery {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    template: String,
}

/// `/{org}/deploy`: Deploy app, as a custom image or a premade app. The
/// mode is a query parameter, so the switch works without the script.
pub async fn deploy_page(
    AxumState(state): AxumState<State>,
    Member {
        browser,
        session,
        membership,
    }: Member,
    Query(query): Query<DeployQuery>,
) -> PageResult {
    let template = templates::find(&query.template);
    let premade = query.mode == "premade" || template.is_some();
    let form = NewForm {
        mode: if premade { "premade" } else { "custom" }.into(),
        template: template.map(|t| t.key.to_string()).unwrap_or_default(),
        name: template.map(|t| t.key.to_string()).unwrap_or_default(),
        ..NewForm::default()
    };
    new_view(
        &state,
        &browser,
        &session,
        &membership,
        form,
        Refusal::default(),
        None,
    )
    .await
}

#[derive(Debug, Default)]
pub(super) struct Refusal {
    pub(super) banner: String,
    pub(super) fields: std::collections::BTreeMap<&'static str, String>,
}

impl Refusal {
    pub(super) fn add(&mut self, field: &'static str, message: impl Into<String>) {
        self.fields.entry(field).or_insert_with(|| message.into());
    }

    fn field(field: &'static str, message: impl Into<String>) -> Self {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert(field, message.into());
        Self {
            banner: "Nothing was deployed. Check the field marked below.".into(),
            fields,
        }
    }

    fn banner(message: impl Into<String>) -> Self {
        Self {
            banner: message.into(),
            fields: Default::default(),
        }
    }
}

const FORM_FIELDS: &[&str] = &[
    "template",
    "name",
    "image",
    "exposure",
    "port",
    "copies",
    "env",
    "secrets",
    "check",
    "memory",
    "cpu",
    "command",
    "stop",
    "volumes",
    "volume_name",
    "volume_path",
    "volume_source",
    "volume_size_gib",
    "volume_backup",
];

fn form_field(spec_field: &str) -> Option<&'static str> {
    let head = spec_field.split(['.', '[']).next().unwrap_or_default();
    Some(match head {
        "name" => "name",
        "image" => "image",
        "copies" | "rollout" | "reschedule_after_seconds" => "copies",
        "ports" | "port" => "port",
        "env" => "env",
        "secrets" | "secret" | "value" => "secrets",
        "check" => "check",
        "resources" if spec_field.ends_with("memory_mib") => "memory",
        "resources" => "cpu",
        "command" => "command",
        "stop" => "stop",
        "volumes" => "volumes",
        "machines" | "placement" => "placement",
        _ => return None,
    })
}

fn line_of(spec_field: &str) -> Option<usize> {
    let index = spec_field.split_once('[')?.1.split_once(']')?.0;
    index.parse::<usize>().ok().map(|i| i + 1)
}

pub(super) fn refusal(error: &AppsError) -> Refusal {
    match error {
        AppsError::Spec(spec) => {
            let problem = capitalise(&spec.problem);
            let message = match (form_field(&spec.field), line_of(&spec.field)) {
                (Some("env" | "secrets"), Some(line)) => {
                    format!("Row {line}: {}.", spec.problem)
                }
                (Some("command"), Some(line)) => format!("Line {line}: {}.", spec.problem),
                _ => format!("{problem}."),
            };
            match form_field(&spec.field) {
                Some(field) => Refusal::field(field, message),
                None => Refusal::banner(format!("{}: {}.", spec.field, spec.problem)),
            }
        }
        AppsError::NameTaken => Refusal::field(
            "name",
            "An app of that name already exists here. Choose another.",
        ),
        AppsError::NameReserved { .. } => Refusal::field("name", error.to_string()),
        AppsError::ImageUnresolved(message) | AppsError::ImageUnsupported(message) => {
            Refusal::field("image", format!("{message}."))
        }
        AppsError::DomainRequired => Refusal::field(
            "exposure",
            "Bind a verified custom domain to this app before choosing Public HTTP.",
        ),
        other => Refusal::banner(sentence(other)),
    }
}

pub struct ExposureChoice {
    pub value: &'static str,
    pub title: &'static str,
    pub icon: &'static str,
    pub text: String,
    pub disabled: bool,
    pub tag: Option<&'static str>,
}

fn exposures(app_domain: Option<&str>, custom_only: bool, has_domain: bool) -> Vec<ExposureChoice> {
    vec![
        ExposureChoice {
            value: "private",
            title: "Private",
            icon: "lock",
            text: "Only other apps reach it".into(),
            disabled: false,
            tag: None,
        },
        ExposureChoice {
            value: "public",
            title: "Public HTTP",
            icon: "globe",
            text: if custom_only {
                "Requires a verified custom domain bound to this app".into()
            } else {
                app_domain.map_or_else(
                    || "This instance gives apps no address of their own".into(),
                    |domain| format!("Via a {domain} address"),
                )
            },
            disabled: if custom_only {
                !has_domain
            } else {
                app_domain.is_none()
            },
            tag: (if custom_only {
                !has_domain
            } else {
                app_domain.is_none()
            })
            .then_some("Not set up"),
        },
    ]
}

/// A premade app's image icon: its image's, or its key's while it has none.
pub fn template_icon(template: &templates::Template) -> &'static str {
    image_icon(if template.image.is_empty() {
        template.key
    } else {
        template.image
    })
}

fn template_icons() -> Vec<&'static str> {
    let mut icons: Vec<&'static str> = templates::CATALOGUE.iter().map(template_icon).collect();
    icons.sort_unstable();
    icons.dedup();
    icons
}

const STORAGE_UNAVAILABLE: &str = "No connected machine can store this app. Connect an own machine with volumes enabled and enough memory and CPU, or a hosted machine with working storage and a free disk slot.";

pub struct TemplateView {
    pub key: &'static str,
    pub title: &'static str,
    pub summary: String,
    pub icon: &'static str,
    pub soon: Option<&'static str>,
}

pub struct TemplateChoice {
    pub value: &'static str,
    pub title: &'static str,
    pub disabled: bool,
    pub tag: Option<&'static str>,
    pub hint: String,
}

pub struct DeployAdvanced {
    pub summary: String,
    pub access: bool,
    pub environment: bool,
    pub storage: bool,
    pub resources: bool,
    pub runtime: bool,
}

impl DeployAdvanced {
    fn new(form: &NewForm, refused: &Refusal, secrets_dropped: bool) -> Self {
        let has_error = |fields: &[&str]| {
            fields
                .iter()
                .any(|field| refused.fields.contains_key(field))
        };
        let copies = if form.copies.trim().is_empty() {
            "1"
        } else {
            form.copies.trim()
        };
        let custom = form.mode != "premade"
            && (!form.env.is_empty()
                || !form.secrets.is_empty()
                || [
                    &form.port,
                    &form.check,
                    &form.check_path,
                    &form.memory,
                    &form.cpu,
                    &form.command,
                    &form.volume_name,
                    &form.volume_path,
                    &form.volume_source,
                    &form.volume_size_gib,
                ]
                .iter()
                .any(|value| !value.trim().is_empty())
                || (!form.stop_signal.is_empty() && form.stop_signal != "SIGTERM")
                || !form.stop_grace.is_empty()
                || form.volume_backup == "on");
        let defaults = if custom {
            "custom settings"
        } else if form.mode == "premade" {
            "template defaults"
        } else {
            "image defaults"
        };
        Self {
            summary: format!(
                "{} · {copies} {} · {defaults}",
                if form.exposure == "public" {
                    "Public HTTP"
                } else {
                    "Private"
                },
                if copies.parse::<u32>() == Ok(1) {
                    "copy"
                } else {
                    "copies"
                },
            ),
            access: has_error(&["exposure", "port"]),
            environment: secrets_dropped || has_error(&["env", "secrets"]),
            storage: has_error(&[
                "volumes",
                "volume_name",
                "volume_path",
                "volume_source",
                "volume_size_gib",
                "volume_backup",
            ]),
            resources: has_error(&["copies", "memory", "cpu"]),
            runtime: has_error(&["check", "command", "stop"]),
        }
    }

    /// Whether a refused advanced field or dropped secret needs its group visible.
    pub fn open(&self) -> bool {
        self.access || self.environment || self.storage || self.resources || self.runtime
    }
}

pub struct DeployPage<'a> {
    pub slug: String,
    pub manages: bool,
    pub mode: &'static str,
    pub source_tabs: &'a [(&'a str, &'a str, &'a str, &'a str)],
    pub new: NewForm,
    pub new_error: String,
    pub errors: std::collections::BTreeMap<&'static str, String>,
    pub restore_href: Option<String>,
    pub advanced: DeployAdvanced,
    pub secrets_dropped: bool,
    pub exposures: Vec<ExposureChoice>,
    pub public_hint: String,
    pub storage_hint: String,
    pub templates: Vec<TemplateChoice>,
    pub signals: Vec<(&'static str, &'static str)>,
    pub memory_steps: &'static [u64],
    pub cpu_steps: Vec<String>,
    pub checks: &'static [(&'static str, &'static str)],
    pub action: String,
    pub csrf: String,
}

pub struct TemplatesPage {
    pub slug: String,
    pub manages: bool,
    pub templates: Vec<TemplateView>,
    pub image_keys: Vec<&'static str>,
}

async fn template_views(state: &State, org: Uuid) -> Result<Vec<TemplateView>, PageError> {
    let mut views = Vec::with_capacity(templates::CATALOGUE.len());
    for template in templates::CATALOGUE {
        let target = if template.unavailable.is_none() {
            state
                .volumes()
                .template_target(org, template)
                .await
                .map_err(|error| PageError::from(anyhow::anyhow!(error)))?
        } else {
            None
        };
        let mut summary = template.summary.to_string();
        if let (Some(storage), Some(machine)) = (&template.storage, &target) {
            if machine.pool == "management" {
                summary.push_str(&format!(
                    " {} GiB on {} at {}. Daily snapshots requested; no backup until a recovery point is verified. Same-site only, not protection against whole-site loss. Capacity is fixed; resizing is not supported.",
                    storage.size_gib, machine.pool_name.as_deref().unwrap_or(&machine.name), storage.path,
                ));
            } else {
                summary.push_str(&format!(
                    " Data stays on {} at {} across restarts and redeploys. Uses that machine's disk without a size limit. No automatic backup; losing the disk loses the data.",
                    machine.pool_name.as_deref().unwrap_or(&machine.name), storage.path,
                ));
            }
        }
        let reason = template.unavailable.or_else(|| {
            (template.storage.is_some() && target.is_none()).then_some(STORAGE_UNAVAILABLE)
        });
        if let Some(reason) = reason {
            summary.push(' ');
            summary.push_str(reason);
        }
        views.push(TemplateView {
            key: template.key,
            title: template.title,
            summary,
            icon: template_icon(template),
            soon: reason.map(|_| "Unavailable"),
        });
    }
    Ok(views)
}

async fn new_view(
    state: &State,
    browser: &Browser,
    session: &Session,
    membership: &Membership,
    new: NewForm,
    refused: Refusal,
    restore_name: Option<String>,
) -> PageResult {
    let slug = &membership.slug;
    let available = template_views(state, membership.organisation_id).await?;
    let storage_hint = available
        .iter()
        .find(|t| t.key == new.template)
        .map(|t| t.summary.clone())
        .unwrap_or_else(|| "Choose a template to see where its data lives.".into());
    let choices: Vec<TemplateChoice> = available
        .iter()
        .map(|t| TemplateChoice {
            value: t.key,
            title: t.title,
            disabled: t.soon.is_some(),
            tag: t.soon,
            hint: t.summary.clone(),
        })
        .collect();
    let premade = new.mode == "premade";
    let image_href = format!("/{slug}/deploy?mode=custom");
    let template_href = format!("/{slug}/deploy?mode=premade");
    let source_tabs = [
        ("custom", image_href.as_str(), "Image", ""),
        ("premade", template_href.as_str(), "Template", ""),
    ];
    let secrets_dropped = !refused.banner.is_empty() && !new.secrets.is_empty();
    let advanced = DeployAdvanced::new(&new, &refused, secrets_dropped);
    let errors: std::collections::BTreeMap<&'static str, String> = FORM_FIELDS
        .iter()
        .map(|field| {
            (
                *field,
                refused.fields.get(field).cloned().unwrap_or_default(),
            )
        })
        .collect();
    let mut page = DeployPage {
        slug: slug.clone(),
        manages: manages(membership),
        mode: if premade { "premade" } else { "custom" },
        restore_href: restore_name
            .filter(|_| membership.role == "owner")
            .map(|name| format!("/{slug}/apps?q={name}#restorable-apps")),
        source_tabs: &source_tabs,
        new,
        new_error: refused.banner.clone(),
        errors,
        advanced,
        secrets_dropped,
        exposures: exposures(
            state.entry().app_domain(),
            state.config.entry.app_domains == crate::config::AppDomains::CustomOnly,
            false,
        ),
        public_hint: state
            .entry()
            .app_domain()
            .map(|domain| format!("Public: https://<name>-{slug}.{domain}"))
            .unwrap_or_default(),
        storage_hint,
        templates: choices,
        signals: STOP_SIGNALS.iter().map(|s| (*s, *s)).collect(),
        memory_steps: super::resources::MEMORY_STEPS,
        cpu_steps: super::resources::CPU_STEPS
            .iter()
            .map(|c| super::resources::vcpus(*c))
            .collect(),
        checks: &[
            ("", "None"),
            ("http", "HTTP request"),
            ("tcp", "TCP connection"),
        ],
        action: format!("/{slug}/deploy"),
        csrf: String::new(),
    };
    signed_in_typed(
        state,
        browser,
        session,
        Some(membership),
        if page.new_error.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        },
        "Deploy app",
        "deploy",
        None,
        None,
        None,
        |_, csrf| {
            page.csrf = csrf.to_owned();
            crate::templates::compiled::pages::deploy::render(&page)
        },
    )
    .await
}

/// `/{org}/templates`: the premade apps, the same list Deploy app offers.
pub async fn templates_page(
    AxumState(state): AxumState<State>,
    Member {
        browser,
        session,
        membership,
    }: Member,
) -> PageResult {
    let page = TemplatesPage {
        slug: membership.slug.clone(),
        manages: manages(&membership),
        templates: template_views(&state, membership.organisation_id).await?,
        image_keys: template_icons(),
    };
    signed_in_typed(
        &state,
        &browser,
        &session,
        Some(&membership),
        StatusCode::OK,
        "Templates",
        "templates",
        None,
        None,
        None,
        |_, _| crate::templates::compiled::pages::templates::render(&page),
    )
    .await
}

/// The Deploy app form, in either mode, and the parts of an app's
/// Settings that make a release. Its environment and secrets post as rows
/// (`env_key`/`env_value`, `secrets_key`/`secrets_value`), so it is read
/// with [`NewForm::from_pairs`]. `secrets` is never written back into the
/// page.
#[derive(Deserialize, Default)]
pub struct NewForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    pub(crate) mode: String,
    #[serde(default)]
    pub(crate) template: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) image: String,
    #[serde(default)]
    pub(crate) exposure: String,
    #[serde(default)]
    pub(crate) port: String,
    #[serde(default)]
    pub(crate) copies: String,
    #[serde(skip_deserializing)]
    pub(crate) env: Vec<(String, String)>,
    #[serde(skip)]
    secrets: Vec<(String, String)>,
    #[serde(default)]
    pub(crate) check: String,
    #[serde(default)]
    pub(crate) check_path: String,
    #[serde(default)]
    pub(crate) memory: String,
    #[serde(default)]
    pub(crate) cpu: String,
    #[serde(default)]
    pub(crate) preset: String,
    #[serde(default)]
    pub(crate) shown_preset: String,
    #[serde(default)]
    pub(crate) command: String,
    #[serde(default)]
    pub(crate) stop_signal: String,
    #[serde(default)]
    pub(crate) stop_grace: String,
    #[serde(default)]
    pub(crate) volume_name: String,
    #[serde(default)]
    pub(crate) volume_path: String,
    #[serde(default)]
    pub(crate) volume_source: String,
    #[serde(default)]
    pub(crate) volume_size_gib: String,
    #[serde(default)]
    pub(crate) volume_backup: String,
    #[serde(default)]
    part: String,
}

fn nonzero(n: impl Into<u64>) -> String {
    match n.into() {
        0 => String::new(),
        n => n.to_string(),
    }
}

impl NewForm {
    fn from_spec(spec: &AppSpec, copies: u32) -> Self {
        let main = spec.ports.iter().find(|p| p.public).or(spec.ports.first());
        let lines = |items: Vec<String>| items.join("\n");
        let (check, check_path) = match spec.check.as_ref().map(|c| &c.kind) {
            Some(CheckKind::Http { path }) => ("http", path.clone()),
            Some(CheckKind::Tcp) => ("tcp", String::new()),
            None => ("", String::new()),
        };
        Self {
            mode: "custom".into(),
            image: spec.image.clone(),
            exposure: if main.is_some_and(|p| p.public) {
                "public"
            } else {
                "private"
            }
            .into(),
            port: main.map(|p| p.port.to_string()).unwrap_or_default(),
            copies: copies.to_string(),
            env: spec
                .env
                .iter()
                .map(|e| (e.name.clone(), e.value.clone()))
                .collect(),
            check: check.into(),
            check_path,
            memory: nonzero(spec.memory_mib),
            cpu: match spec.cpu_millis {
                0 => String::new(),
                millis => super::resources::vcpus(millis),
            },
            command: lines(spec.command.clone()),
            stop_signal: spec.stop.signal.clone(),
            stop_grace: nonzero(spec.stop.grace_seconds),
            ..Self::default()
        }
    }

    fn from_pairs(posted: Vec<(String, String)>) -> Self {
        let mut single = serde_json::Map::new();
        let mut rows: std::collections::BTreeMap<&str, (Vec<String>, Vec<String>)> =
            Default::default();
        for (key, value) in posted {
            match key.as_str() {
                "env_key" => rows.entry("env").or_default().0.push(value),
                "env_value" => rows.entry("env").or_default().1.push(value),
                "secrets_key" => rows.entry("secrets").or_default().0.push(value),
                "secrets_value" => rows.entry("secrets").or_default().1.push(value),
                _ => {
                    single.insert(key, serde_json::Value::String(value));
                }
            }
        }
        let mut form: NewForm =
            serde_json::from_value(serde_json::Value::Object(single)).unwrap_or_default();
        let mut take = |part: &str| {
            let (keys, values) = rows.remove(part).unwrap_or_default();
            let mut values = values.into_iter();
            keys.into_iter()
                .map(|key| (key, values.next().unwrap_or_default()))
                .filter(|(key, value)| !(key.trim().is_empty() && value.is_empty()))
                .collect::<Vec<_>>()
        };
        form.env = take("env");
        form.secrets = take("secrets");
        form
    }
}

fn number<T: std::str::FromStr>(
    text: &str,
    field: &'static str,
    words: &str,
) -> Result<Option<T>, Refusal> {
    match text.trim() {
        "" => Ok(None),
        text => text
            .parse()
            .map(Some)
            .map_err(|_| Refusal::field(field, words.to_string())),
    }
}

fn named(rows: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
    rows.iter()
        .enumerate()
        .map(|(i, (name, value))| match name.trim() {
            "" => Err(format!("Row {}: give the value a name.", i + 1)),
            name => Ok((name.to_string(), value.clone())),
        })
        .collect()
}

fn copies_of(form: &NewForm) -> Result<Option<u32>, Refusal> {
    number(
        &form.copies,
        "copies",
        &format!("Copies is a whole number from 1 to {MAX_COPIES}."),
    )
}

fn form_spec(
    form: &NewForm,
    base: Option<&AppSpec>,
    public: bool,
) -> Result<(AppSpec, Option<PortSpec>), Refusal> {
    let port: Option<u16> = number(&form.port, "port", "A port is a number from 1 to 65535.")?;
    let mut ports = base.map(|b| b.ports.clone()).unwrap_or_default();
    let main_at = ports.iter().position(|p| p.public).unwrap_or(0);
    let mut main = match ports.get(main_at) {
        Some(main) => main.clone(),
        None => PortSpec {
            name: "http".into(),
            port: 0,
            protocol: Protocol::Http,
            public,
        },
    };
    main.public = public;
    if public {
        for other in &mut ports {
            other.public = false;
        }
    }
    let detect = match port {
        Some(number) => {
            main.port = number;
            match ports.get_mut(main_at) {
                Some(slot) => *slot = main,
                None => ports.push(main),
            }
            None
        }
        None => {
            if main_at < ports.len() {
                ports.remove(main_at);
            }
            Some(main)
        }
    };
    let env = named(&form.env)
        .map_err(|message| Refusal::field("env", message))?
        .into_iter()
        .map(|(name, value)| EnvVar { name, value })
        .collect();
    let kind = match form.check.as_str() {
        "http" => Some(CheckKind::Http {
            path: match form.check_path.trim() {
                "" => "/".to_string(),
                path => path.to_string(),
            },
        }),
        "tcp" => Some(CheckKind::Tcp),
        _ => None,
    };
    let before = base.and_then(|b| b.check.as_ref());
    let check = kind.map(|kind| CheckSpec {
        kind,
        port: before
            .map(|c| c.port)
            .filter(|p| ports.iter().any(|port| port.port == *p))
            .unwrap_or(0),
        interval_ms: before.map_or(0, |c| c.interval_ms),
        timeout_ms: before.map_or(0, |c| c.timeout_ms),
    });
    let memory_mib = number(
        &form.memory,
        "memory",
        "Memory is a whole number of MiB, from 16 to 262144.",
    )?;
    let cpu_millis =
        match form.cpu.trim() {
            "" => None,
            text => Some(super::resources::millis_of(text).ok_or_else(|| {
                Refusal::field("cpu", "CPU is a number of vCPUs, from 0.01 to 64.")
            })?),
        };
    let grace_seconds = number(
        &form.stop_grace,
        "stop",
        "The grace period is a whole number of seconds, at most 300.",
    )?;
    let size_gib: Option<u64> = number(
        &form.volume_size_gib,
        "volume_size_gib",
        "Hosted volume capacity is a whole number of GiB from 1 to 4096.",
    )?;
    if size_gib.is_some_and(|size| !(1..=4096).contains(&size)) {
        return Err(Refusal::field(
            "volume_size_gib",
            "Hosted volume capacity is a whole number of GiB from 1 to 4096.",
        ));
    }
    if size_gib.is_some() && !form.volume_source.trim().is_empty() {
        return Err(Refusal::field(
            "volume_size_gib",
            "Hosted capacity cannot be combined with an existing host directory.",
        ));
    }
    let mut volumes = base.map(|b| b.volumes.clone()).unwrap_or_default();
    if !form.volume_name.trim().is_empty()
        || !form.volume_path.trim().is_empty()
        || !form.volume_source.trim().is_empty()
        || size_gib.is_some()
        || form.volume_backup == "on"
    {
        if form.volume_name.trim().is_empty() || form.volume_path.trim().is_empty() {
            return Err(Refusal::field(
                "volumes",
                "Give both a volume name and its path inside the container.",
            ));
        }
        volumes.push(VolumeSpec {
            name: form.volume_name.trim().to_string(),
            path: form.volume_path.trim().to_string(),
            source: (!form.volume_source.trim().is_empty())
                .then(|| form.volume_source.trim().to_string()),
            size_gib,
            backup: form.volume_backup == "on",
            ..Default::default()
        });
    }
    Ok((
        AppSpec {
            image: form.image.trim().to_string(),
            command: form
                .command
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect(),
            ports,
            memory_mib: memory_mib.unwrap_or(0),
            cpu_millis: cpu_millis.unwrap_or(0),
            env,
            volumes,
            secrets: base.map(|b| b.secrets.clone()).unwrap_or_default(),
            check,
            stop: StopSpec {
                signal: form.stop_signal.trim().to_string(),
                grace_seconds: grace_seconds.unwrap_or(0),
            },
        },
        detect,
    ))
}

fn custom_launch(form: &NewForm, public: bool) -> Result<Launch, Refusal> {
    let (spec, detect_port) = form_spec(form, None, public)?;
    Ok(Launch {
        name: form.name.clone(),
        settings: SettingsInput {
            copies: copies_of(form)?,
            ..Default::default()
        },
        spec,
        detect_port,
        secrets: named(&form.secrets).map_err(|message| Refusal::field("secrets", message))?,
        generated_template: None,
    })
}

async fn premade_launch(
    state: &State,
    org: Uuid,
    form: &NewForm,
    public: bool,
) -> Result<Launch, Refusal> {
    let template = templates::find(&form.template)
        .ok_or_else(|| Refusal::field("template", "Choose one of the apps."))?;
    if public && template.publishable.is_none() {
        return Err(Refusal::field(
            "exposure",
            format!(
                "{} has no HTTP port to publish. Choose Private.",
                template.title
            ),
        ));
    }
    let mut spec = template.spec(public).ok_or_else(|| {
        Refusal::field(
            "template",
            template
                .unavailable
                .unwrap_or("That template is unavailable."),
        )
    })?;
    let mut machines = Vec::new();
    let mut kind = String::new();
    if let Some(storage) = &template.storage {
        if copies_of(form)?.unwrap_or(1) != 1 {
            return Err(Refusal::field(
                "copies",
                "An app with storage runs exactly one copy.",
            ));
        }
        let target = state
            .volumes()
            .template_target(org, template)
            .await
            .map_err(|error| Refusal::banner(sentence(&AppsError::Volume(error))))?
            .ok_or_else(|| Refusal::field("template", STORAGE_UNAVAILABLE))?;
        machines.push(target.pool_name.clone().unwrap_or(target.name));
        let hosted = target.pool == "management";
        kind = if hosted { "hosted" } else { "own" }.into();
        if hosted {
            for volume in &mut spec.volumes {
                volume.size_gib = Some(storage.size_gib);
                volume.backup = true;
            }
        }
    }
    Ok(Launch {
        name: match form.name.trim() {
            "" => template.key.to_string(),
            name => name.to_string(),
        },
        settings: SettingsInput {
            copies: copies_of(form)?,
            machines,
            kind,
            ..Default::default()
        },
        spec,
        detect_port: None,
        secrets: Vec::new(),
        generated_template: template.storage.as_ref().map(|_| template.key),
    })
}

fn sentence(error: &AppsError) -> String {
    match error {
        AppsError::Spec(spec) => format!("{}: {}.", spec.field, spec.problem),
        AppsError::NameTaken => "An app of that name already exists.".into(),
        AppsError::AppLimit => "This organisation has all the apps it may have.".into(),
        AppsError::DomainConfiguration(message) => capitalise(message),
        AppsError::Internal(_) => "grund could not finish that. Try again.".into(),
        other => capitalise(&format!("{other}.")),
    }
}

/// `POST /{org}/deploy`: makes the app and rolls out its first version.
/// Every refusal comes back as the form with a message under the field
/// that caused it, and nothing made.
pub async fn create(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path(slug): Path<String>,
    Form(posted): Form<Vec<(String, String)>>,
) -> PageResult {
    let form = NewForm::from_pairs(posted);
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps?error=not-allowed")));
    }
    let public = form.exposure == "public";
    let launch =
        if public && state.config.entry.app_domains == crate::config::AppDomains::CustomOnly {
            Err(Refusal::field(
                "exposure",
                "Deploy privately, bind a verified custom domain, then choose Public HTTP.",
            ))
        } else if public && state.entry().app_domain().is_none() {
            Err(Refusal::field(
                "exposure",
                "This instance gives apps no public address. Choose Private.",
            ))
        } else if form.mode == "premade" {
            premade_launch(&state, membership.organisation_id, &form, public).await
        } else {
            custom_launch(&form, public)
        };
    let mut restore_name = None;
    let refused = match launch {
        Ok(launch) => {
            let wanted = launch.name.trim().to_ascii_lowercase();
            let apps = state.apps();
            match apps
                .launch(session.account_id, membership.organisation_id, launch)
                .await
            {
                Ok((name, _)) => {
                    return Ok(redirect(&format!("/{slug}/apps/{name}?done=created")));
                }
                Err(AppsError::Internal(error)) => {
                    tracing::error!(error = %format!("{error:#}"), "the deploy page could not make an app");
                    let error = AppsError::Internal(error);
                    if apps.get(membership.organisation_id, &wanted).await.is_ok() {
                        return Ok(redirect(&format!(
                            "/{slug}/apps/{wanted}?deploy_error={}",
                            urlencode(&sentence(&error))
                        )));
                    }
                    Refusal::banner(sentence(&error))
                }
                Err(error) => {
                    if let AppsError::NameReserved { name, .. } = &error {
                        restore_name = Some(name.clone());
                    }
                    refusal(&error)
                }
            }
        }
        Err(refused) => refused,
    };
    new_view(
        &state,
        &browser,
        &session,
        &membership,
        form,
        refused,
        restore_name,
    )
    .await
}

fn urlencode(text: &str) -> String {
    serde_urlencoded::to_string([("v", text)])
        .map(|s| s.trim_start_matches("v=").to_string())
        .unwrap_or_default()
}

#[derive(Deserialize, Default)]
pub struct AppQuery {
    #[serde(default)]
    done: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    deploy_error: String,
    #[serde(default)]
    edit: String,
    #[serde(default)]
    volume: String,
    #[serde(flatten)]
    telemetry: super::app_telemetry::TelemetryQuery,
}

pub struct AppTab {
    pub key: &'static str,
    pub href: String,
    pub label: &'static str,
    pub icon: &'static str,
}

const APP_TABS: &[(&str, &str, &str, &str)] = &[
    ("overview", "", "Overview", "home"),
    ("deployments", "/deployments", "Deployments", "layers"),
    ("logs", "/logs", "Logs", "file"),
    ("metrics", "/metrics", "Metrics", "bars"),
    ("settings", "/settings", "Settings", "gear"),
];

fn part_of(field: &str) -> &'static str {
    match field {
        "image" => "image",
        "exposure" | "port" => "exposure",
        "env" => "env",
        "check" => "check",
        "memory" | "cpu" => "resources",
        "command" | "stop" => "command",
        "volumes" | "volume_name" | "volume_path" | "volume_source" | "volume_size_gib"
        | "volume_backup" => "volumes",
        _ => "",
    }
}

fn mib(n: u64) -> String {
    if n >= 1024 && n.is_multiple_of(1024) {
        format!("{} GiB", n / 1024)
    } else {
        format!("{n} MiB")
    }
}

fn cpus(millis: u32) -> String {
    match millis {
        1000 => "1 CPU".into(),
        m if m.is_multiple_of(1000) => format!("{} CPUs", m / 1000),
        m => format!("{:.2} CPU", f64::from(m) / 1000.0),
    }
}

fn names(items: &[String]) -> String {
    let shown: Vec<&str> = items.iter().take(4).map(String::as_str).collect();
    let more = items.len().saturating_sub(shown.len());
    let list = shown.join(", ");
    match (items.len(), more) {
        (0, _) => String::new(),
        (n, 0) => format!("{n}: {list}"),
        (n, more) => format!("{n}: {list} and {more} more"),
    }
}

fn image_line(image: &str, digest: &str) -> String {
    let image = image.split('@').next().unwrap_or_default();
    let short = image
        .trim_start_matches("docker.io/")
        .trim_start_matches("library/");
    let hex: String = digest
        .trim_start_matches("sha256:")
        .chars()
        .take(12)
        .collect();
    format!("{short} · {hex}")
}

fn image_named(now: &str, given: &str) -> String {
    let given = given.trim();
    if given.is_empty() || given.contains(['/', ':', '@']) {
        return given.to_string();
    }
    let name = now.split('@').next().unwrap_or_default();
    let last = name.rfind('/').map_or(0, |i| i + 1);
    let repository = match name[last..].rfind(':') {
        Some(colon) => &name[..last + colon],
        None => name,
    };
    format!("{repository}:{given}")
}

pub struct SettingItem {
    pub key: &'static str,
    pub title: &'static str,
    pub icon: &'static str,
    pub value: Option<String>,
}

pub struct SettingItems {
    pub configured: Vec<SettingItem>,
    pub more: Vec<SettingItem>,
}

pub struct VolumeItem {
    pub id: String,
    pub version: i64,
    pub name: String,
    pub path: String,
    pub source: String,
    pub size: String,
    pub status: String,
    pub machine: String,
    pub usage: String,
    pub backup: &'static str,
    pub backup_requested: bool,
    pub hosted: bool,
    pub managed: bool,
    pub pending_deletion: bool,
}

pub struct VolumeSummary {
    pub items: Vec<VolumeItem>,
    pub usage: String,
    pub host_paths: usize,
    pub window: String,
}

fn volume_summary(rows: Vec<grund_store::volumes::VolumeRow>, now: DateTime<Utc>) -> VolumeSummary {
    let mut bytes = Some(0_u64);
    let mut host_paths = 0;
    let items = rows
        .into_iter()
        .map(|row| {
            let managed = row.source.is_none();
            if managed {
                bytes = bytes.and_then(|total| {
                    row.measured_bytes
                        .and_then(|measured| u64::try_from(measured).ok())
                        .and_then(|measured| total.checked_add(measured))
                });
            } else {
                host_paths += 1;
                bytes = None;
            }
            let pending_deletion = row.status == "pending_deletion";
            VolumeItem {
                id: row.volume_id.to_string(),
                version: row.stream_version,
                name: row.name,
                path: row.path,
                source: row.source.unwrap_or_else(|| {
                    if row.size_gib.is_some() {
                        "Hosted block volume".into()
                    } else {
                        "Agent-managed directory".into()
                    }
                }),
                size: row.size_gib.map_or_else(
                    || "No quota (own-machine directory)".into(),
                    |size| format!("{size} GiB"),
                ),
                status: if let (Some(host), Some(at)) = (&row.lost_host_name, row.lost_at) {
                    format!(
                        "Volume lost with host {host} on {}; {}",
                        at.format("%Y-%m-%d %H:%M UTC"),
                        row.lost_snapshot_id.as_ref().map_or_else(
                            || "no completed snapshot; recovery requires accept_empty and starts with empty data".to_string(),
                            |id| format!("restore from completed snapshot {id} to a NEW volume"),
                        ),
                    )
                } else if pending_deletion {
                    row.purge_after.map_or_else(
                        || "Pending deletion".into(),
                        |deadline| format!("Deleting in {} days", days_remaining(deadline, now)),
                    )
                } else {
                    row.status
                },
                machine: row
                    .machine_id
                    .map_or_else(|| "Detached".into(), |id| id.to_string()),
                usage: row.measured_bytes.filter(|n| *n >= 0).map_or_else(
                    || {
                        if row.size_gib.is_some() {
                            "Size unknown".into()
                        } else {
                            "Size unknown (no quota)".into()
                        }
                    },
                    |n| {
                        let measured = format!("{:.2} GiB measured", n as f64 / 1_073_741_824.0);
                        if row.size_gib.is_some() {
                            measured
                        } else {
                            format!("{measured} (no quota)")
                        }
                    },
                ),
                backup: if row.backup && row.size_gib.is_some() {
                    "Requested; provider-managed encrypted daily snapshots need a verified recovery point"
                } else if row.backup {
                    "Requested; set up S3 and verify a recovery point before relying on it"
                } else {
                    "Off; losing this disk loses its data"
                },
                backup_requested: row.backup,
                hosted: row.size_gib.is_some(),
                managed,
                pending_deletion,
            }
        })
        .collect();
    VolumeSummary {
        items,
        usage: bytes.map_or_else(
            || "size unknown".into(),
            |bytes| format!("{:.2} GiB measured", bytes as f64 / 1_073_741_824.0),
        ),
        host_paths,
        window: String::new(),
    }
}

fn restored_data_candidate(
    row: &grund_store::volumes::VolumeRow,
    service: &grund_domain::stack::Service,
    machine: Option<Uuid>,
) -> bool {
    let Some(storage) = service
        .template
        .as_deref()
        .and_then(grund_domain::app::templates::find)
        .and_then(|template| template.storage.as_ref())
    else {
        return false;
    };
    let Some(mounted) = service
        .release
        .spec
        .volumes
        .iter()
        .find(|volume| volume.path == storage.path)
    else {
        return false;
    };
    row.app_id == service.app_id
        && row.name != mounted.name
        && row.path == storage.path
        && row.source.is_none()
        && matches!(row.status.as_str(), "available" | "attached")
        && !row.detachment_pending
        && row.lost_at.is_none()
        && row.lost_host_id.is_none()
        && row.machine_id.is_some()
        && row.machine_id == machine
        && row.size_gib.and_then(|size| u64::try_from(size).ok()) == mounted.size_gib
}

async fn completed_data_selections(
    state: &State,
    org: Uuid,
    owner: &AppStack,
    rows: &[grund_store::volumes::VolumeRow],
) -> Result<Vec<String>, PageError> {
    let stack = grund_store::stacks::by_name(&state.pool, org, &owner.name)
        .await
        .map_err(|error| PageError::from(anyhow::anyhow!(error)))?;
    let Some(stack) = stack else {
        return Ok(Vec::new());
    };
    let Some(service) = stack
        .state
        .revisions
        .get(&stack.state.desired_revision)
        .and_then(|revision| revision.services.get(&owner.service))
    else {
        return Ok(Vec::new());
    };
    let mut selections = Vec::new();
    for row in rows {
        if !restored_data_candidate(row, service, stack.state.machine_id) {
            continue;
        }
        let restore = state
            .backups()
            .restore_status(org, row.app_id, row.volume_id)
            .await
            .map_err(|error| PageError::from(anyhow::anyhow!(error)))?;
        if restore.is_some_and(|(status, _)| status == "completed") {
            selections.push(grund_config::stack::data_volume_yaml_line(&row.name));
        }
    }
    Ok(selections)
}

pub struct RecoveryPointItem {
    pub id: String,
    pub completed: String,
    pub verified: String,
}

pub struct VolumeDetail {
    pub id: String,
    pub backup_enabled: bool,
    pub backup_version: i64,
    pub endpoint: String,
    pub bucket: String,
    pub next_due: String,
    pub last_verified: String,
    pub last_error: Option<String>,
    pub points: Vec<RecoveryPointItem>,
}

fn setting_items(
    spec: &AppSpec,
    image: &str,
    settings: &grund_config::app::spec::AppSettings,
    address: Option<&str>,
    secrets: &[String],
    domains: &[String],
    volume_count: usize,
) -> SettingItems {
    let main = spec.ports.iter().find(|p| p.public).or(spec.ports.first());
    let exposure = match (main, address) {
        (Some(port), Some(address)) if port.public => {
            format!("Public HTTP on port {} · https://{address}", port.port)
        }
        (Some(port), _) if port.public => {
            format!("Public HTTP on port {} · No default address", port.port)
        }
        (Some(port), _) => format!("Private on port {}", port.port),
        (None, _) => "No port: nothing reaches it".into(),
    };
    let check = match spec.check.as_ref().map(|c| &c.kind) {
        Some(CheckKind::Http { path }) => Some(format!("An HTTP request to {path} must answer")),
        Some(CheckKind::Tcp) => Some("A TCP connection must open".into()),
        None => None,
    };
    let memory = if spec.memory_mib == 0 {
        512
    } else {
        spec.memory_mib
    };
    let cpu = if spec.cpu_millis == 0 {
        1000
    } else {
        spec.cpu_millis
    };
    let signal = if spec.stop.signal.is_empty() {
        "SIGTERM"
    } else {
        spec.stop.signal.as_str()
    };
    let grace = if spec.stop.grace_seconds == 0 {
        30
    } else {
        spec.stop.grace_seconds
    };
    let command = (!spec.command.is_empty() || signal != "SIGTERM" || grace != 30).then(|| {
        let run = if spec.command.is_empty() {
            "The image's own command".to_string()
        } else {
            spec.command.join(" ")
        };
        format!("{run} · stops with {signal}, killed after {grace} s")
    });
    let env: Vec<String> = spec.env.iter().map(|e| e.name.clone()).collect();
    let placed = !settings.machines.is_empty()
        || !settings.placement.is_default()
        || settings.reschedule_after_seconds
            != grund_config::app::spec::AppSettings::default().reschedule_after_seconds;
    let optional = [
        (
            "placement",
            "Placement",
            "server",
            placed.then(|| placement_words(settings)),
        ),
        ("check", "Health check", "ok", check),
        (
            "env",
            "Environment variables",
            "list",
            (!env.is_empty()).then(|| names(&env)),
        ),
        (
            "secrets",
            "Secrets",
            "key",
            (!secrets.is_empty()).then(|| names(secrets)),
        ),
        (
            "domains",
            "Custom domain",
            "link",
            (!domains.is_empty()).then(|| domains.join(", ")),
        ),
        (
            "volumes",
            "Volumes / storage",
            "box",
            (volume_count > 0).then(|| {
                format!(
                    "{volume_count} app-owned {}",
                    if volume_count == 1 {
                        "volume"
                    } else {
                        "volumes"
                    }
                )
            }),
        ),
        ("command", "Command override", "code", command),
    ];
    let item = |key: &'static str,
                title: &'static str,
                icon: &'static str,
                value: Option<String>| SettingItem {
        key,
        title,
        icon,
        value,
    };
    let mut configured = vec![
        item("image", "Image", "layers", Some(image.to_string())),
        item(
            "exposure",
            "Exposure",
            if main.is_some_and(|p| p.public) {
                "globe"
            } else {
                "lock"
            },
            Some(exposure),
        ),
        item(
            "copies",
            "Copies",
            "copy",
            Some(copies(settings.copies as usize)),
        ),
    ];
    let mut more = Vec::new();
    for (key, title, icon, value) in optional {
        match value {
            Some(value) => configured.push(item(key, title, icon, Some(value))),
            None => more.push(item(key, title, icon, None)),
        }
        if key == "check" {
            configured.push(item(
                "resources",
                "Resources",
                "bars",
                Some(format!("{} and {} per copy", mib(memory), cpus(cpu))),
            ));
        }
    }
    more.push(item("file", FILE_NAME, "file", None));
    SettingItems { configured, more }
}

const FILE_NAME: &str = "grund.yaml";

fn placement_words(settings: &grund_config::app::spec::AppSettings) -> String {
    let rules = &settings.placement;
    let mut parts = vec![
        grund_domain::app::placement::rules_words(settings)
            .map_or("Anywhere".to_string(), |words| capitalise(&words)),
    ];
    if let Some(key) = &rules.spread_by {
        parts.push(format!("spread by {key}"));
    }
    if !rules.near.is_empty() {
        parts.push(format!("near {}", rules.near.join(", ")));
    }
    if !rules.apart.is_empty() {
        parts.push(format!("apart from {}", rules.apart.join(", ")));
    }
    if settings.reschedule_after_seconds
        != grund_config::app::spec::AppSettings::default().reschedule_after_seconds
    {
        parts.push(format!(
            "replaced after {}",
            grund_domain::app::reconcile::span_words(chrono::Duration::seconds(i64::from(
                settings.reschedule_after_seconds
            )))
        ));
    }
    parts.join(" · ")
}

async fn resource_ceiling(
    state: &State,
    membership: &Membership,
) -> Result<Option<(u64, u32)>, PageError> {
    let machines: Vec<_> = state
        .machines()
        .organisation_machines(membership.organisation_id)
        .await?
        .iter()
        .map(|row| crate::services::apps::machine_view(row, None))
        .collect();
    Ok(super::resources::ceiling(&machines))
}

#[derive(Default)]
pub(super) struct Refused {
    pub(super) part: &'static str,
    pub(super) edit: String,
    pub(super) refusal: Refusal,
    pub(super) form: Option<NewForm>,
    pub(super) volume: String,
    pub(super) variable: String,
    pub(super) file: Option<String>,
    pub(super) placement: Option<super::placement::PlacementForm>,
    pub(super) domain: Option<String>,
    pub(super) subdomain: Option<String>,
    pub(super) telemetry: super::app_telemetry::TelemetryQuery,
}

macro_rules! app_page {
    ($name:ident, $tab:literal, $doc:literal) => {
        #[doc = $doc]
        pub async fn $name(
            AxumState(state): AxumState<State>,
            Member {
                browser,
                session,
                membership,
            }: Member,
            Path((_, name)): Path<(String, String)>,
            Query(query): Query<AppQuery>,
        ) -> PageResult {
            let error = match error_words(&query.error) {
                "" => query.deploy_error.chars().take(300).collect(),
                words => words.to_string(),
            };
            app_view(
                &state,
                &browser,
                &session,
                &membership,
                &name,
                $tab,
                (notice_words(&query.done).to_string(), error),
                Refused {
                    edit: query.edit,
                    volume: query.volume,
                    telemetry: query.telemetry,
                    ..Refused::default()
                },
            )
            .await
        }
    };
}

app_page!(
    app_page,
    "overview",
    "`/{org}/apps/{app}`: how it is, where it answers and what happened lately."
);
app_page!(
    deployments_page,
    "deployments",
    "`/{org}/apps/{app}/deployments`: its copies and every release, with rollback."
);
app_page!(
    logs_page,
    "logs",
    "`/{org}/apps/{app}/logs`: searchable output and live follow."
);
app_page!(
    metrics_page,
    "metrics",
    "`/{org}/apps/{app}/metrics`: measured CPU and memory against reservations."
);
app_page!(
    settings_page,
    "settings",
    "`/{org}/apps/{app}/settings`: copies, exposure, port, checks, environment, secrets and delete."
);

pub struct AppDomain {
    pub name: String,
    pub public: bool,
}

pub struct AppIdentity {
    pub name: String,
    pub base: String,
    pub icon: &'static str,
    pub image: Option<String>,
    pub address: Option<String>,
    pub domains: Vec<AppDomain>,
    pub internal: Option<String>,
    pub word: &'static str,
    pub tone: &'static str,
    pub stack: Option<AppStack>,
}

pub struct RunningRelease {
    pub version: String,
    pub line: String,
    pub reference: String,
}

pub struct ReplicaView {
    pub slot: i32,
    pub of: u32,
    pub release: i32,
    pub machine: String,
    pub words: String,
    pub tone: &'static str,
    pub placed: String,
}

pub struct SecretView {
    pub variable: String,
    pub name: String,
    pub sub: String,
}

pub struct AppShellPage {
    pub slug: String,
    pub tab: String,
    pub tabs: Vec<AppTab>,
    pub services: Vec<(String, String)>,
    pub app: AppIdentity,
    pub waiting: Vec<String>,
    pub notice: String,
    pub error: String,
    pub manages: bool,
}

pub struct TemplateConnection {
    pub environment: Vec<(String, String)>,
    pub credentials: Vec<(String, Option<String>)>,
    pub storage: String,
}

pub struct AppOverviewPage<'a> {
    pub app: &'a AppIdentity,
    pub running: &'a Option<RunningRelease>,
    pub releases: &'a [ReleaseView],
    pub update: &'a ImageUpdateView,
    pub connection: &'a Option<TemplateConnection>,
    pub manages: bool,
    pub csrf: &'a str,
}

fn update_words(state: UpdateState) -> (&'static str, &'static str) {
    match state {
        UpdateState::NotChecked => ("Not checked", "muted"),
        UpdateState::Current => ("No change found", "muted"),
        UpdateState::Available => ("Update available", "orange"),
        UpdateState::Pinned => ("Pinned image", "muted"),
        UpdateState::Error => ("Check failed", "danger"),
    }
}

pub struct ImageUpdateView {
    pub observation: ImageUpdate,
    pub label: &'static str,
    pub tone: &'static str,
    pub checked: String,
    pub catalogue: bool,
    pub reason: &'static str,
}

impl ImageUpdateView {
    fn new(observation: ImageUpdate) -> Self {
        let (label, tone) = update_words(observation.state);
        let checked = observation
            .checked_at
            .map_or_else(|| "Never checked".into(), when);
        let catalogue = observation
            .candidates
            .iter()
            .any(|candidate| candidate.kind == CandidateKind::Catalogue);
        let reason = match observation.state {
            UpdateState::NotChecked => "Use Check for updates to inspect this app's image.",
            UpdateState::Current => "The last check found no different image content.",
            UpdateState::Available => "Choose an image below to make a release.",
            UpdateState::Pinned => "This image has no tag to check.",
            UpdateState::Error => "The image could not be checked. Try Check for updates again.",
        };
        Self {
            observation,
            label,
            tone,
            checked,
            catalogue,
            reason,
        }
    }
}

pub struct AppDeploymentsPage<'a> {
    pub app: &'a AppIdentity,
    pub replicas: &'a [ReplicaView],
    pub crowded: &'a Option<String>,
    pub releases: &'a [ReleaseView],
    pub manages: bool,
    pub csrf: &'a str,
}

pub enum SettingsEdit {
    List,
    Image {
        image: String,
    },
    Exposure {
        exposure: String,
        port: String,
        choices: Vec<ExposureChoice>,
        hint: String,
        port_hint: String,
        ports: Vec<String>,
    },
    Copies {
        copies: String,
        auto_rollback: bool,
    },
    Placement(Box<super::placement::PlacementView>),
    Check {
        check: String,
        path: String,
    },
    Resources(super::resources::ResourceView),
    Env {
        pairs: Vec<(String, String)>,
    },
    Secrets {
        rows: Vec<SecretView>,
        variable: String,
    },
    Domains {
        domains: Vec<crate::services::domains::DomainView>,
        apps: Vec<String>,
        public: bool,
        added_name: String,
        parent: Option<String>,
        subdomain: String,
        edge_target: Option<String>,
    },
    Volumes {
        summary: VolumeSummary,
        name: String,
        path: String,
        selected: Option<VolumeDetail>,
        source: String,
        size_gib: String,
        backup: bool,
    },
    Command {
        command: String,
        stop_signal: String,
        stop_grace: String,
        signals: Vec<(&'static str, &'static str)>,
    },
    File {
        content: Option<String>,
        rows: usize,
        href: String,
    },
    Delete(VolumeSummary),
}

pub struct AppSettingsData {
    pub items: Option<SettingItems>,
    pub edit: SettingsEdit,
    pub next: Option<i32>,
    pub errors: std::collections::BTreeMap<&'static str, String>,
    pub banners: std::collections::BTreeMap<&'static str, String>,
    pub completed_data_selections: Vec<String>,
}

/// Borrowed options for the form components' slice props. Built once from the
/// selected edit, rather than allocating adapters while rendering markup.
#[derive(Default)]
pub struct SettingsOptions<'a> {
    pub ports: Vec<&'a str>,
    pub machines: Vec<(&'a str, &'a str)>,
    pub chosen_machines: Vec<&'a str>,
    pub labels: Vec<(&'a str, &'a str)>,
    pub chosen_labels: Vec<&'a str>,
    pub apps: Vec<(&'a str, &'a str)>,
    pub near: Vec<&'a str>,
    pub apart: Vec<&'a str>,
    pub typed_labels: Vec<(&'a str, &'a str)>,
    pub label_keys: Vec<&'a str>,
    pub label_values: Vec<&'a str>,
    pub memory_steps: Vec<(&'a str, &'a str)>,
    pub cpu_steps: Vec<(&'a str, &'a str)>,
    pub memory_min: String,
    pub memory_max: String,
    pub env: Vec<(&'a str, &'a str)>,
}

fn setting_options<'a>(edit: &'a SettingsEdit, memory_values: &'a [String]) -> SettingsOptions<'a> {
    let pairs = |rows: &'a [(String, String)]| {
        rows.iter()
            .map(|(value, text)| (value.as_str(), text.as_str()))
            .collect()
    };
    let strings = |values: &'a [String]| values.iter().map(String::as_str).collect();
    match edit {
        SettingsEdit::Exposure { ports, .. } => SettingsOptions {
            ports: strings(ports),
            ..Default::default()
        },
        SettingsEdit::Placement(place) => SettingsOptions {
            machines: pairs(&place.machines),
            chosen_machines: strings(&place.chosen_machines),
            labels: pairs(&place.labels),
            chosen_labels: strings(&place.chosen_labels),
            apps: pairs(&place.apps),
            near: strings(&place.near),
            apart: strings(&place.apart),
            typed_labels: pairs(&place.typed_labels),
            label_keys: strings(&place.label_keys),
            label_values: strings(&place.label_values),
            ..Default::default()
        },
        SettingsEdit::Resources(resources) => SettingsOptions {
            memory_steps: resources
                .memory_steps
                .iter()
                .zip(memory_values.iter())
                .map(|((_, label), value)| (value.as_str(), label.as_str()))
                .collect(),
            cpu_steps: pairs(&resources.cpu_steps),
            memory_min: resources.memory_min.to_string(),
            memory_max: resources.memory_max.to_string(),
            ..Default::default()
        },
        SettingsEdit::Env { pairs: rows } => SettingsOptions {
            env: pairs(rows),
            ..Default::default()
        },
        SettingsEdit::Domains { apps, .. } => SettingsOptions {
            apps: apps
                .iter()
                .map(|app| (app.as_str(), app.as_str()))
                .collect(),
            ..Default::default()
        },
        _ => SettingsOptions::default(),
    }
}

pub struct AppSettingsPage<'a> {
    pub app: &'a AppIdentity,
    pub items: &'a Option<SettingItems>,
    pub edit: &'a SettingsEdit,
    pub next: Option<i32>,
    pub manages: bool,
    pub owner: bool,
    pub form: crate::templates::FormState<'a>,
    pub options: SettingsOptions<'a>,
    pub update: &'a ImageUpdateView,
    pub completed_data_selections: &'a [String],
}

pub struct AppDetailPage {
    pub shell: AppShellPage,
    pub owner: bool,
    pub running: Option<RunningRelease>,
    pub releases: Vec<ReleaseView>,
    pub replicas: Vec<ReplicaView>,
    pub crowded: Option<String>,
    pub settings: AppSettingsData,
    pub update: ImageUpdateView,
}

#[tracing::instrument(name = "web.apps.app_view", skip_all)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn app_view(
    state: &State,
    browser: &Browser,
    session: &Session,
    membership: &Membership,
    name: &str,
    tab: &str,
    (notice, error): (String, String),
    refused: Refused,
) -> PageResult {
    let slug = &membership.slug;
    let apps = state.apps();
    let listing = match apps.listing(membership.organisation_id, slug, name).await {
        Ok(listing) => listing,
        Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    let releases = apps
        .releases_for(listing.view.row.app_id)
        .await
        .map_err(|e| PageError::from(anyhow::anyhow!(e)))?;
    let update = ImageUpdateView::new(if listing.view.row.deleted_at.is_some() {
        listing.update.clone()
    } else {
        apps.get_update(membership.organisation_id, name)
            .await
            .map_err(|e| PageError::from(anyhow::anyhow!(e)))?
    });
    let view = &listing.view;
    let stack_owned = listing.stack.is_some();
    let base = format!("/{slug}/apps/{}", view.row.name);
    let services = if stack_owned && matches!(tab, "logs" | "metrics") {
        grund_store::stacks::live_service_links(
            &state.pool,
            membership.organisation_id,
            view.row.app_id,
        )
        .await
        .map_err(PageError::from)?
        .into_iter()
        .map(|(service, app)| (service, format!("/{slug}/apps/{app}/{tab}")))
        .collect()
    } else {
        Vec::new()
    };
    let live_instances: Vec<String> = view
        .replicas
        .iter()
        .filter(|replica| matches!(replica.state.as_str(), "running" | "draining"))
        .map(|replica| replica.replica_id.to_string())
        .collect();
    let telemetry_html = if matches!(tab, "logs" | "metrics") {
        super::app_telemetry::render(
            state,
            membership.organisation_id,
            view.row.app_id,
            slug,
            name,
            &base,
            tab,
            refused.telemetry,
            if tab == "logs" && !stack_owned {
                super::app_telemetry::RestartControls {
                    action: format!("{base}/restart"),
                    csrf: browser.csrf_token(),
                    manages: manages(membership),
                    single_copy: view.row.settings.0.copies == 1,
                    current_instances: live_instances.clone(),
                    separate_instances: if manages(membership) {
                        state
                            .app_telemetry()
                            .separate_capture(membership.organisation_id, view.row.app_id)
                            .await
                            .map_err(PageError::from)?
                    } else {
                        Vec::new()
                    },
                }
            } else {
                Default::default()
            },
            &live_instances,
        )
        .await
    } else {
        String::new()
    };
    let now = Utc::now();
    let volume_rows = if tab == "settings" {
        state
            .volumes()
            .list(membership.organisation_id, view.row.app_id)
            .await
            .map_err(|e| PageError::from(anyhow::anyhow!(e)))?
    } else {
        Vec::new()
    };
    let completed_data_selections = if tab == "settings" && membership.role == "owner" {
        if let Some(owner) = &listing.stack {
            completed_data_selections(state, membership.organisation_id, owner, &volume_rows)
                .await?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let selected_volume = if !stack_owned
        && tab == "settings"
        && refused.edit == "volumes"
        && !refused.volume.is_empty()
    {
        let chosen = Uuid::parse_str(&refused.volume)
            .ok()
            .filter(|id| volume_rows.iter().any(|row| row.volume_id == *id));
        if let Some(id) = chosen {
            let backups = state.backups();
            let destination = backups
                .get(membership.organisation_id, view.row.app_id, id)
                .await
                .map_err(|e| PageError::from(anyhow::anyhow!(e)))?;
            let points = backups
                .list_points(membership.organisation_id, view.row.app_id, id)
                .await
                .map_err(|e| PageError::from(anyhow::anyhow!(e)))?
                .into_iter()
                .map(|point| RecoveryPointItem {
                    id: point.snapshot_id,
                    completed: when(point.completed_at),
                    verified: when(point.verified_at),
                })
                .collect();
            Some(VolumeDetail {
                id: id.to_string(),
                backup_enabled: destination.enabled,
                backup_version: destination.version,
                endpoint: destination.endpoint,
                bucket: destination.bucket,
                next_due: destination
                    .next_due
                    .map_or_else(|| "Not scheduled".into(), when),
                last_verified: destination
                    .last_verified
                    .map_or_else(|| "No verified recovery point".into(), when),
                last_error: destination.last_error,
                points,
            })
        } else {
            return Ok(redirect(&format!("{base}/settings?edit=volumes")));
        }
    } else {
        None
    };
    let mut volume_summary = volume_summary(volume_rows, now);
    let window = state.config.volume_delete_window.as_secs();
    volume_summary.window = if window.is_multiple_of(86_400) {
        format!("{} days", window / 86_400)
    } else {
        format!("{} hours", window / 3_600)
    };
    let volume_count = volume_summary.items.len();
    let wanted = view.row.settings.0.copies;
    let current = view.row.current_release;
    let health = health(view, now);
    let icon = listing
        .spec
        .as_ref()
        .map_or("image", |spec| image_icon(&spec.image));
    let running = current
        .and_then(|number| releases.iter().find(|r| r.number == number))
        .map(|r| RunningRelease {
            version: format!("v{}", r.number),
            line: image_line(&r.spec.0.image, &r.image_digest),
            reference: format!(
                "{}@{}",
                r.spec.0.image.split('@').next().unwrap_or_default(),
                r.image_digest
            ),
        });
    let replicas: Vec<ReplicaView> = view
        .replicas
        .iter()
        .map(|replica| {
            let (words, tone) = replica_words(replica, now);
            ReplicaView {
                slot: replica.slot + 1,
                of: wanted,
                release: replica.release,
                machine: replica.machine_name.clone().unwrap_or_default(),
                words,
                tone,
                placed: when(replica.placed_at),
            }
        })
        .collect();
    let machines: std::collections::BTreeSet<&str> = view
        .replicas
        .iter()
        .filter(|r| r.state == "running")
        .filter_map(|r| r.machine_name.as_deref())
        .collect();
    let crowded = (wanted >= 2 && machines.len() == 1)
        .then(|| machines.iter().next().map(|m| m.to_string()))
        .flatten();
    let waiting: Vec<String> = view
        .row
        .waiting
        .as_array()
        .map(|w| {
            let mut messages: Vec<String> = w
                .iter()
                .filter_map(|w| w["message"].as_str().map(str::to_string))
                .collect();
            messages.dedup();
            messages
        })
        .unwrap_or_default();
    let waiting: Vec<String> = waiting
        .into_iter()
        .enumerate()
        .map(|(i, message)| match current {
            Some(release)
                if i == 0 && ready_copies(view, i64::from(release), now) < wanted as usize =>
            {
                let ready = ready_copies(view, i64::from(release), now);
                format!(
                    "{ready} of {wanted} {} running. {message}",
                    if wanted == 1 { "copy" } else { "copies" }
                )
            }
            _ => message,
        })
        .collect();
    let busy = view
        .row
        .rollout
        .as_ref()
        .is_some_and(|r| r["state"] == "in_progress")
        || !waiting.is_empty()
        || view
            .replicas
            .iter()
            .any(|r| r.state == "draining" || r.ready != Some(true));
    let history: Vec<ReleaseView> = releases
        .iter()
        .map(|r| release_view(r, current, now))
        .collect();
    let newest = releases.first();
    let spec = newest.map(|r| &r.spec.0);
    let connection = if tab == "overview" {
        if let Some(spec) = spec {
            let origin: Option<String> = sqlx::query_scalar(
                "SELECT template FROM grund_template_credentials \
                 WHERE organisation_id=$1 AND app_id=$2 LIMIT 1",
            )
            .bind(membership.organisation_id)
            .bind(view.row.app_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(anyhow::Error::from)?;
            match origin.as_deref() {
                Some(key @ ("postgres" | "redis" | "seaweedfs")) => {
                    let postgres = key == "postgres";
                    let env = |name: &str, fallback: &str| {
                        spec.env
                            .iter()
                            .find(|env| env.name == name)
                            .map_or_else(|| fallback.to_string(), |env| env.value.clone())
                    };
                    let mut environment = if key == "seaweedfs" {
                        vec![
                            (
                                "S3_ENDPOINT".into(),
                                format!("http://{name}.grund.internal:8333"),
                            ),
                            ("S3_REGION".into(), "us-east-1".into()),
                        ]
                    } else {
                        vec![
                            (
                                (if postgres { "PGHOST" } else { "REDIS_HOST" }).into(),
                                format!("{name}.grund.internal"),
                            ),
                            (
                                (if postgres { "PGPORT" } else { "REDIS_PORT" }).into(),
                                spec.ports
                                    .first()
                                    .map_or_else(String::new, |p| p.port.to_string()),
                            ),
                        ]
                    };
                    if postgres {
                        environment.push(("PGDATABASE".into(), env("POSTGRES_DB", "grund")));
                        environment.push(("PGUSER".into(), env("POSTGRES_USER", "grund")));
                    }
                    let generated = apps
                        .generated_credentials(membership.organisation_id, view.row.app_id)
                        .await
                        .map_err(|error| PageError::from(anyhow::anyhow!(error)))?;
                    let variables: &[(&str, &str)] = match key {
                        "postgres" => &[("PGPASSWORD", "POSTGRES_PASSWORD")],
                        "redis" => &[("REDIS_PASSWORD", "REDIS_PASSWORD")],
                        _ => &[
                            ("S3_ACCESS_KEY_ID", "S3_ACCESS_KEY_ID"),
                            ("S3_SECRET_ACCESS_KEY", "S3_SECRET_ACCESS_KEY"),
                        ],
                    };
                    let credentials = variables
                        .iter()
                        .map(|(consumer, variable)| {
                            let secret = spec
                                .secrets
                                .iter()
                                .find(|read| {
                                    read.env == *variable
                                        && generated.iter().any(|(name, _)| *name == read.secret)
                                })
                                .map(|read| read.secret.clone());
                            ((*consumer).into(), secret)
                        })
                        .collect();
                    let storage = match spec.volumes.first() {
                        Some(volume) => match volume.size_gib {
                            Some(size) => format!(
                                "{size} GiB hosted disk at {}. {} Same-site only: whole-site loss is not covered. Snapshots are crash-consistent, not database-consistent. Capacity is fixed; resizing is not supported.",
                                volume.path,
                                if volume.backup { "Daily snapshots requested; check Storage for a verified recovery point before relying on a backup." }
                                else { "No automatic backup requested." },
                            ),
                            None => format!(
                                "Local disk at {} on {}. No size quota. {} Losing an unbacked-up disk loses its data.",
                                volume.path, view.row.settings.0.machines.join(", "),
                                if volume.backup { "Backups requested; check Storage for a verified recovery point." }
                                else { "No automatic backup." },
                            ),
                        },
                        None => "No data volume mounted. Data does not survive replacement of this container.".into(),
                    };
                    Some(TemplateConnection {
                        environment,
                        credentials,
                        storage,
                    })
                }
                _ => None,
            }
        } else {
            None
        }
    } else {
        None
    };
    let edit = if stack_owned {
        ""
    } else if refused.part.is_empty() {
        refused.edit.as_str()
    } else {
        refused.part
    };
    let form = if tab == "settings"
        && matches!(
            edit,
            "image" | "exposure" | "check" | "resources" | "env" | "command" | "volumes"
        ) {
        refused.form.unwrap_or_else(|| match spec {
            Some(spec) => NewForm::from_spec(spec, wanted),
            None => NewForm::default(),
        })
    } else {
        NewForm::default()
    };
    let read: Vec<&SecretEnv> = if tab == "settings" && edit == "secrets" {
        spec.map(|s| s.secrets.iter().collect()).unwrap_or_default()
    } else {
        Vec::new()
    };
    let secret_names: Vec<String> = if tab == "settings" {
        spec.map(|s| s.secrets.iter().map(|secret| secret.env.clone()).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut secrets: Vec<SecretView> = read
        .iter()
        .map(|secret| {
            let stored = view.secrets.iter().find(|(n, _, _)| *n == secret.secret);
            SecretView {
                variable: secret.env.clone(),
                name: secret.secret.clone(),
                sub: match stored {
                    Some((_, version, at)) => format!(
                        "secret {} · version {version} · set {}",
                        secret.secret,
                        when(*at)
                    ),
                    None => format!("secret {} · not stored", secret.secret),
                },
            }
        })
        .collect();
    if tab == "settings" && edit == "secrets" {
        secrets.extend(
            view.secrets
                .iter()
                .filter(|(n, _, _)| !read.iter().any(|s| s.secret == *n))
                .map(|(name, version, at)| SecretView {
                    variable: String::new(),
                    name: name.clone(),
                    sub: format!(
                        "not read by the app · version {version} · set {}",
                        when(*at)
                    ),
                }),
        );
    }
    let errors: std::collections::BTreeMap<&str, &str> = refused
        .refusal
        .fields
        .iter()
        .map(|(field, text)| (*field, text.as_str()))
        .collect();
    let ports = if tab == "settings" && edit == "exposure" {
        match newest {
            Some(release) => match &release.exposed_ports {
                Some(ports) => ports.0.clone(),
                None => {
                    apps.cache_legacy_ports(membership.organisation_id, release);
                    Vec::new()
                }
            },
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let placement = if tab == "settings" && edit == "placement" {
        let placement_form = refused
            .placement
            .unwrap_or_else(|| super::placement::PlacementForm::of(&view.row.settings.0));
        Some(
            super::placement::context_for(
                state,
                membership,
                &view.row.name,
                &placement_form,
                &errors,
            )
            .await?,
        )
    } else {
        None
    };
    let banners = if refused.part.is_empty() || refused.refusal.banner.is_empty() {
        std::collections::BTreeMap::new()
    } else {
        std::collections::BTreeMap::from([(refused.part, refused.refusal.banner)])
    };
    let file = if tab == "settings" && edit == "file" {
        refused.file.or_else(|| {
            newest.map(|r| {
                render_file(
                    &view.row.name,
                    &r.spec.0,
                    &view.row.settings.0,
                    &schema_url(state),
                )
            })
        })
    } else {
        None
    };
    let bound = state
        .domains()
        .of_app(view.row.app_id)
        .await
        .map_err(|e| PageError::from(anyhow::anyhow!(e)))?;
    let domain_names: Vec<String> = bound.iter().map(|d| d.name.clone()).collect();
    let domains: Vec<AppDomain> = bound
        .into_iter()
        .map(|domain| {
            let public = listing.spec.as_ref().is_some_and(publishes);
            AppDomain {
                name: domain.name,
                public,
            }
        })
        .collect();
    let settings_edit = if tab != "settings" || newest.is_none() {
        SettingsEdit::List
    } else {
        match edit {
            "image" => SettingsEdit::Image { image: form.image },
            "exposure" => {
                let port_words: Vec<String> = ports.iter().map(u16::to_string).collect();
                let port_hint = if port_words.is_empty() {
                    "Empty: no port.".to_string()
                } else {
                    format!(
                        "The image listens on {}. Empty: no port.",
                        port_words.join(", ")
                    )
                };
                SettingsEdit::Exposure {
                    exposure: form.exposure,
                    port: form.port,
                    choices: exposures(
                        state.entry().app_domain(),
                        state.config.entry.app_domains == crate::config::AppDomains::CustomOnly,
                        !domain_names.is_empty(),
                    ),
                    hint: state
                        .entry()
                        .app_domain()
                        .map(|domain| format!("Public: https://{}-{slug}.{domain}", view.row.name))
                        .unwrap_or_default(),
                    port_hint,
                    ports: port_words,
                }
            }
            "copies" => SettingsEdit::Copies {
                copies: wanted.to_string(),
                auto_rollback: view.row.settings.0.auto_rollback,
            },
            "placement" => SettingsEdit::Placement(Box::new(placement.expect("placement view"))),
            "check" => SettingsEdit::Check {
                check: form.check,
                path: form.check_path,
            },
            "resources" => SettingsEdit::Resources(super::resources::view(
                &form.memory,
                &form.cpu,
                resource_ceiling(state, membership).await?,
            )),
            "env" => SettingsEdit::Env { pairs: form.env },
            "secrets" => SettingsEdit::Secrets {
                rows: secrets,
                variable: refused.variable,
            },
            "domains" => {
                let domains = state
                    .domains()
                    .list(membership.organisation_id)
                    .await
                    .map_err(|error| PageError::from(anyhow::anyhow!(error)))?;
                let parent = domains
                    .iter()
                    .find(|domain| domain.is_app_domain)
                    .map(|domain| domain.name.clone());
                let subdomain = refused.subdomain.unwrap_or_else(|| {
                    domains
                        .iter()
                        .find(|domain| {
                            domain.parent_domain.is_some()
                                && domain.managed_app_name.as_deref() == Some(name)
                        })
                        .and_then(|domain| domain.name.split_once('.'))
                        .map_or_else(|| name.to_string(), |(label, _)| label.to_string())
                });
                SettingsEdit::Domains {
                    parent,
                    subdomain,
                    edge_target: state.config.entry.edges.first().cloned(),
                    domains: domains
                        .into_iter()
                        .filter(|domain| {
                            if domain.parent_domain.is_some() {
                                domain.managed_app_name.as_deref() == Some(name)
                            } else {
                                domain.app_name.as_deref().is_none_or(|app| app == name)
                            }
                        })
                        .collect(),
                    apps: apps
                        .listings(membership.organisation_id, slug)
                        .await
                        .map_err(|error| PageError::from(anyhow::anyhow!(error)))?
                        .into_iter()
                        .filter(|app| {
                            app.view.row.name != name
                                && (state.config.entry.app_domains
                                    == crate::config::AppDomains::CustomOnly
                                    || app.spec.as_ref().is_some_and(publishes))
                        })
                        .map(|app| app.view.row.name)
                        .collect(),
                    public: listing.spec.as_ref().is_some_and(publishes),
                    added_name: refused.domain.unwrap_or_default(),
                }
            }
            "volumes" => SettingsEdit::Volumes {
                summary: volume_summary,
                name: form.volume_name,
                path: form.volume_path,
                source: form.volume_source,
                size_gib: form.volume_size_gib,
                backup: form.volume_backup == "on",
                selected: selected_volume,
            },
            "command" => SettingsEdit::Command {
                command: form.command,
                stop_signal: form.stop_signal,
                stop_grace: form.stop_grace,
                signals: STOP_SIGNALS
                    .iter()
                    .map(|signal| (*signal, *signal))
                    .collect(),
            },
            "file" => SettingsEdit::File {
                rows: file.as_ref().map_or(0, |f| f.lines().count() + 1),
                content: file,
                href: format!("{base}/grund.yaml"),
            },
            "delete" if manages(membership) => SettingsEdit::Delete(volume_summary),
            _ => SettingsEdit::List,
        }
    };
    let page = AppDetailPage {
        shell: AppShellPage {
            slug: slug.clone(),
            tab: tab.to_owned(),
            tabs: APP_TABS
                .iter()
                .map(|(key, path, label, icon)| AppTab {
                    key,
                    href: format!("{base}{path}"),
                    label,
                    icon,
                })
                .collect(),
            services,
            app: AppIdentity {
                name: view.row.name.clone(),
                base: base.clone(),
                icon,
                image: spec.map(|s| s.image.clone()),
                address: listing.address.clone(),
                domains,
                internal: listing
                    .spec
                    .as_ref()
                    .and_then(|spec| internal_address(&view.row.name, spec)),
                word: health.word,
                tone: health.tone,
                stack: listing.stack.clone(),
            },
            waiting,
            notice,
            error,
            manages: manages(membership),
        },
        owner: membership.role == "owner",
        running,
        releases: history,
        replicas,
        crowded,
        update,
        settings: AppSettingsData {
            items: if tab == "settings" {
                newest.map(|r| {
                    setting_items(
                        &r.spec.0,
                        &image_line(&r.spec.0.image, &r.image_digest),
                        &view.row.settings.0,
                        listing.address.as_deref(),
                        &secret_names,
                        &domain_names,
                        volume_count,
                    )
                })
            } else {
                None
            },
            edit: settings_edit,
            next: newest.map(|r| r.number + 1),
            errors: refused.refusal.fields,
            banners,
            completed_data_selections,
        },
    };
    let status = if refused.part.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    let title = format!("{} · Apps", view.row.name);
    signed_in_typed(
        state,
        browser,
        session,
        Some(membership),
        status,
        &title,
        "apps",
        None,
        (busy && matches!(tab, "overview" | "deployments")).then_some(5),
        None,
        |_, csrf| {
            let mut html = crate::templates::compiled::pages::app::render(&page.shell);
            html.push_str(&match tab {
                "overview" => {
                    crate::templates::compiled::pages::app_overview::render(&AppOverviewPage {
                        app: &page.shell.app,
                        running: &page.running,
                        releases: &page.releases,
                        update: &page.update,
                        connection: &connection,
                        manages: page.shell.manages,
                        csrf,
                    })
                }
                "deployments" => crate::templates::compiled::pages::app_deployments::render(
                    &AppDeploymentsPage {
                        app: &page.shell.app,
                        replicas: &page.replicas,
                        crowded: &page.crowded,
                        releases: &page.releases,
                        manages: page.shell.manages,
                        csrf,
                    },
                ),
                "settings" => {
                    let memory_values: Vec<String> = match &page.settings.edit {
                        SettingsEdit::Resources(view) => view
                            .memory_steps
                            .iter()
                            .map(|(mib, _)| mib.to_string())
                            .collect(),
                        _ => Vec::new(),
                    };
                    crate::templates::compiled::pages::app_settings::render(&AppSettingsPage {
                        app: &page.shell.app,
                        items: &page.settings.items,
                        edit: &page.settings.edit,
                        next: page.settings.next,
                        update: &page.update,
                        manages: page.shell.manages,
                        completed_data_selections: &page.settings.completed_data_selections,
                        owner: page.owner,
                        form: crate::templates::FormState {
                            csrf,
                            errors: &page.settings.errors,
                            banners: &page.settings.banners,
                        },
                        options: setting_options(&page.settings.edit, &memory_values),
                    })
                }
                _ => telemetry_html,
            });
            sedge_rt::Render::render(
                &crate::templates::compiled::components::ImageLogoNotices {
                    icons: &[page.shell.app.icon],
                },
                &mut html,
            );
            html
        },
    )
    .await
}

async fn newest_spec(
    state: &State,
    membership: &Membership,
    name: &str,
) -> Result<Result<(AppSpec, u32), Response>, PageError> {
    let slug = &membership.slug;
    let apps = state.apps();
    let view = match apps.get(membership.organisation_id, name).await {
        Ok(view) => view,
        Err(AppsError::NotFound) => return Ok(Err(redirect(&format!("/{slug}/apps?error=gone")))),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    let releases = apps
        .releases(membership.organisation_id, name)
        .await
        .map_err(|e| PageError::from(anyhow::anyhow!(e)))?;
    Ok(match releases.into_iter().next() {
        Some(release) => Ok((release.spec.0, view.row.settings.0.copies)),
        None => Err(redirect(&format!("/{slug}/apps/{name}?error=no-release"))),
    })
}

macro_rules! newest_or_return {
    ($state:expr, $membership:expr, $name:expr) => {
        match newest_spec($state, $membership, $name).await? {
            Ok(found) => found,
            Err(response) => return Ok(response),
        }
    };
}

#[allow(clippy::too_many_arguments)]
async fn refuse_setting(
    state: &State,
    browser: &Browser,
    session: &Session,
    membership: &Membership,
    name: &str,
    part: &'static str,
    refusal: Refusal,
    form: Option<NewForm>,
) -> PageResult {
    app_view(
        state,
        browser,
        session,
        membership,
        name,
        "settings",
        (String::new(), String::new()),
        Refused {
            part,
            refusal,
            form,
            variable: String::new(),
            file: None,
            edit: String::new(),
            volume: String::new(),
            placement: None,
            domain: None,
            subdomain: None,
            telemetry: Default::default(),
        },
    )
    .await
}

#[derive(Deserialize)]
pub struct CopiesForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    copies: String,
    #[serde(default)]
    auto_rollback: String,
}

/// `POST /{org}/apps/{app}/settings/copies`: how many copies, and whether
/// a failed release rolls back on its own. No new release.
pub async fn configure(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<CopiesForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let apps = state.apps();
    let view = match apps.get(membership.organisation_id, &name).await {
        Ok(view) => view,
        Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    let refusal = match form.copies.trim().parse::<u32>() {
        Ok(copies) => match view.row.settings.0.with_copies(copies) {
            Ok(settings) => {
                let mut input = settings.as_input();
                input.auto_rollback = Some(form.auto_rollback == "on");
                match apps
                    .configure(session.account_id, membership.organisation_id, &name, input)
                    .await
                {
                    Ok(_) => {
                        return Ok(redirect(&format!(
                            "/{slug}/apps/{name}/settings?done=saved"
                        )));
                    }
                    Err(AppsError::NotFound) => {
                        return Ok(redirect(&format!("/{slug}/apps?error=gone")));
                    }
                    Err(error) => refusal(&error),
                }
            }
            Err(error) => refusal(&AppsError::Spec(error)),
        },
        _ => Refusal::field(
            "copies",
            format!("Copies is a whole number from 1 to {MAX_COPIES}."),
        ),
    };
    refuse_setting(
        &state,
        &browser,
        &session,
        &membership,
        &name,
        "copies",
        refusal,
        None,
    )
    .await
}

/// Changes a domain from the app's Settings page using the domain service's policies.
pub async fn domain_settings(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<AppDomainForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    let app = state
        .apps()
        .get(membership.organisation_id, &name)
        .await
        .map_err(|error| PageError::from(anyhow::anyhow!(error)))?;
    let domains = state.domains();
    let result = async {
        if form.operation == "add" {
            return domains
                .add(session.account_id, &membership, &form.domain)
                .await
                .map(|_| ());
        }
        if form.operation == "subdomain" {
            return domains
                .set_app_subdomain(
                    session.account_id,
                    &membership,
                    &app.row.name,
                    &form.subdomain,
                )
                .await
                .map(|_| ());
        }
        let domain = domains
            .get(membership.organisation_id, &form.domain)
            .await?;
        if domain
            .app_name
            .as_deref()
            .is_some_and(|bound| bound != name)
            || domain
                .managed_app_name
                .as_deref()
                .is_some_and(|managed| managed != name)
        {
            return Err(crate::services::domains::DomainsError::NotFound);
        }
        match form.operation.as_str() {
            "check" => {
                let checked = domains
                    .check_now(session.account_id, &membership, &domain.name)
                    .await?;
                if checked.state == "verified" && checked.parent_domain.is_none() {
                    domains
                        .bind(session.account_id, &membership, &domain.name, &app.row.name)
                        .await?;
                }
            }
            "bind" => {
                domains
                    .bind(session.account_id, &membership, &domain.name, &app.row.name)
                    .await?;
            }
            "unbind" => {
                domains
                    .unbind(session.account_id, &membership, &domain.name)
                    .await?;
            }
            "move" => {
                domains
                    .bind(session.account_id, &membership, &domain.name, &form.target)
                    .await?;
            }
            _ => return Err(crate::services::domains::DomainsError::NotFound),
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => Ok(redirect(&format!(
            "/{slug}/apps/{name}/settings?edit=domains"
        ))),
        Err(crate::services::domains::DomainsError::Internal(error)) => Err(PageError::from(error)),
        Err(error) => {
            app_view(
                &state,
                &browser,
                &session,
                &membership,
                &name,
                "settings",
                (String::new(), String::new()),
                Refused {
                    part: "domains",
                    refusal: match form.operation.as_str() {
                        "subdomain" => Refusal::field("subdomain", error.to_string()),
                        "add" => Refusal::field("domain", error.to_string()),
                        _ => Refusal::banner(error.to_string()),
                    },
                    domain: (form.operation == "add").then_some(form.domain),
                    subdomain: (form.operation == "subdomain").then_some(form.subdomain),
                    ..Default::default()
                },
            )
            .await
        }
    }
}

#[derive(Deserialize)]
pub struct AppDomainForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    domain: String,
    operation: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    subdomain: String,
}

/// `POST /{org}/apps/{app}/settings/release`: one Settings item (`part`)
/// as a new release. Every part but `image` releases the image digest the
/// newest release runs; `image` takes a tag, or a whole reference, and
/// resolves it now.
pub async fn release_settings(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(posted): Form<Vec<(String, String)>>,
) -> PageResult {
    let posted = NewForm::from_pairs(posted);
    if !browser.form_is_genuine(&posted.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let (spec, copies) = newest_or_return!(&state, &membership, &name);
    let typed = posted.image.clone();
    let part = match posted.part.as_str() {
        "image" => "image",
        "exposure" => "exposure",
        "env" => "env",
        "check" => "check",
        "resources" => "resources",
        "command" => "command",
        "volumes" => "volumes",
        _ => "exposure",
    };
    let now = NewForm::from_spec(&spec, copies);
    let form = match part {
        "image" => NewForm {
            image: image_named(&spec.image, &posted.image),
            ..now
        },
        "env" => NewForm {
            env: posted.env,
            ..now
        },
        "check" => NewForm {
            check: posted.check,
            check_path: posted.check_path,
            ..now
        },
        "resources" => {
            let (memory, cpu) = super::resources::chosen(
                &posted.preset,
                &posted.shown_preset,
                &posted.memory,
                &posted.cpu,
            );
            NewForm { memory, cpu, ..now }
        }
        "command" => NewForm {
            command: posted.command,
            stop_signal: posted.stop_signal,
            stop_grace: posted.stop_grace,
            ..now
        },
        "volumes" => NewForm {
            volume_name: posted.volume_name,
            volume_path: posted.volume_path,
            volume_source: posted.volume_source,
            volume_size_gib: posted.volume_size_gib,
            volume_backup: posted.volume_backup,
            ..now
        },
        _ => NewForm {
            exposure: posted.exposure,
            port: posted.port,
            ..now
        },
    };
    let public = form.exposure == "public";
    let made = if part == "volumes"
        && (form.volume_name.trim().is_empty() || form.volume_path.trim().is_empty())
    {
        Err(Refusal::field(
            "volumes",
            "Give both a volume name and a path inside the container.",
        ))
    } else if public
        && state.config.entry.app_domains != crate::config::AppDomains::CustomOnly
        && state.entry().app_domain().is_none()
    {
        Err(Refusal::field(
            "exposure",
            "This instance gives apps no public address. Choose Private.",
        ))
    } else {
        form_spec(&form, Some(&spec), public).map(|(spec, _)| Change {
            copies: None,
            spec,
            detect_port: None,
            secrets: Vec::new(),
            same_image: part != "image",
        })
    };
    let made = match made {
        Ok(change) if part == "resources" => {
            let memory = match change.spec.memory_mib {
                0 => super::resources::DEFAULT_MEMORY_MIB,
                m => m,
            };
            let cpu = match change.spec.cpu_millis {
                0 => super::resources::DEFAULT_CPU_MILLIS,
                c => c,
            };
            match resource_ceiling(&state, &membership).await? {
                Some((most, _)) if memory > most => Err(Refusal::field(
                    "memory",
                    format!("The largest machine here gives one copy at most {most} MiB."),
                )),
                Some((_, most)) if cpu > most => Err(Refusal::field(
                    "cpu",
                    format!(
                        "The largest machine here gives one copy at most {} vCPU.",
                        super::resources::vcpus(most)
                    ),
                )),
                _ => Ok(change),
            }
        }
        other => other,
    };
    let refusal = match made {
        Ok(change) => match state
            .apps()
            .change(
                session.account_id,
                membership.organisation_id,
                &name,
                change,
            )
            .await
        {
            Ok(_) => {
                return Ok(redirect(&format!(
                    "/{slug}/apps/{name}/settings?done=released"
                )));
            }
            Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
            Err(error) => refusal(&error),
        },
        Err(refusal) => refusal,
    };
    let part = refusal
        .fields
        .keys()
        .map(|field| part_of(field))
        .find(|p| !p.is_empty())
        .unwrap_or(part);
    let Refusal { banner, fields } = refusal;
    refuse_setting(
        &state,
        &browser,
        &session,
        &membership,
        &name,
        part,
        Refusal {
            banner: if fields.is_empty() {
                banner
            } else {
                "Nothing was released. Check the field marked below.".into()
            },
            fields,
        },
        Some(match part {
            "image" => NewForm {
                image: typed,
                ..form
            },
            _ => form,
        }),
    )
    .await
}

#[derive(Deserialize)]
pub struct FileForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    file: String,
}

/// `POST /{org}/apps/{app}/settings/file`: the app's `grund.yaml`, edited
/// on the page, deployed as the API deploys one: the same parsing and
/// checks, the image resolved again, a release from grund.yaml.
pub async fn apply_file(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<FileForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let refusal = match state
        .apps()
        .deploy(
            session.account_id,
            membership.organisation_id,
            &name,
            DeployInput::File(form.file.clone()),
            ReleaseSource::File,
            "",
        )
        .await
    {
        Ok(_) => {
            return Ok(redirect(&format!(
                "/{slug}/apps/{name}/settings?done=released-file"
            )));
        }
        Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(AppsError::Spec(spec)) => {
            Refusal::field("file", format!("{}: {}.", spec.field, spec.problem))
        }
        Err(AppsError::ImageUnresolved(message) | AppsError::ImageUnsupported(message)) => {
            Refusal::field("file", format!("image: {message}."))
        }
        Err(error) => Refusal::banner(sentence(&error)),
    };
    app_view(
        &state,
        &browser,
        &session,
        &membership,
        &name,
        "settings",
        (String::new(), String::new()),
        Refused {
            part: "file",
            refusal: Refusal {
                banner: "Nothing was released. Check the file.".into(),
                ..refusal
            },
            form: None,
            variable: String::new(),
            file: Some(form.file),
            edit: String::new(),
            volume: String::new(),
            placement: None,
            domain: None,
            subdomain: None,
            telemetry: Default::default(),
        },
    )
    .await
}

fn schema_url(state: &State) -> String {
    format!("{}{SCHEMA_PATH}", state.config.public_origin().serialized)
}

/// `GET /{org}/apps/{app}/grund.yaml`: the newest release as a file to
/// save, for any member.
pub async fn file(
    AxumState(state): AxumState<State>,
    Member { membership, .. }: Member,
    Path((_, name)): Path<(String, String)>,
) -> Result<Response, PageError> {
    let apps = state.apps();
    let view = match apps.get(membership.organisation_id, &name).await {
        Ok(view) => view,
        Err(AppsError::NotFound) => return Ok(StatusCode::NOT_FOUND.into_response()),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    let releases = apps
        .releases(membership.organisation_id, &name)
        .await
        .map_err(|e| PageError::from(anyhow::anyhow!(e)))?;
    let Some(newest) = releases.first() else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/yaml; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"grund.yaml\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        render_file(
            &view.row.name,
            &newest.spec.0,
            &view.row.settings.0,
            &schema_url(&state),
        ),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct SecretForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    variable: String,
    #[serde(default)]
    value: String,
}

/// `POST /{org}/apps/{app}/secrets`: stores a value for a variable and
/// releases the newest release's image again with it. The page never
/// shows the value again.
pub async fn set_secret(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<SecretForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let (spec, _) = newest_or_return!(&state, &membership, &name);
    let variable = form.variable.trim().to_string();
    let change = Change {
        copies: None,
        spec,
        detect_port: None,
        secrets: vec![(variable.clone(), form.value)],
        same_image: true,
    };
    let refusal = match state
        .apps()
        .change(
            session.account_id,
            membership.organisation_id,
            &name,
            change,
        )
        .await
    {
        Ok(_) => {
            return Ok(redirect(&format!(
                "/{slug}/apps/{name}/settings?done=secret"
            )));
        }
        Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(AppsError::Spec(spec))
            if spec.field.starts_with("secrets")
                || spec.field == "secret"
                || spec.field.starts_with("env") =>
        {
            let field = if spec.field.ends_with(".value") {
                "value"
            } else {
                "variable"
            };
            Refusal::field(field, format!("{}.", capitalise(&spec.problem)))
        }
        Err(error) => Refusal::banner(sentence(&error)),
    };
    app_view(
        &state,
        &browser,
        &session,
        &membership,
        &name,
        "settings",
        (String::new(), String::new()),
        Refused {
            part: "secrets",
            refusal,
            form: None,
            variable,
            file: None,
            edit: String::new(),
            volume: String::new(),
            placement: None,
            domain: None,
            subdomain: None,
            telemetry: Default::default(),
        },
    )
    .await
}

#[derive(Deserialize)]
pub struct VariableForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    variable: String,
}

pub struct CredentialPage {
    pub title: String,
    pub value: Option<String>,
    pub message: &'static str,
    pub back: String,
}

/// Explicit owner/admin disclosure of a generated template credential only.
/// User-entered secret versions remain write-only; plaintext is never redirected.
pub async fn reveal_credential(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<VariableForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    use crate::services::apps::CredentialReveal;
    let result = state
        .apps()
        .reveal_template_credential(
            session.account_id,
            membership.organisation_id,
            &name,
            form.variable.trim(),
        )
        .await
        .map_err(|error| PageError::from(anyhow::anyhow!(error)))?;
    let (status, value, message) = match result {
        CredentialReveal::Value(value) => (
            StatusCode::OK,
            Some(value),
            "Only share this with apps you trust. This reveal was recorded. Other secret values remain write-only.",
        ),
        CredentialReveal::RateLimited => (
            StatusCode::TOO_MANY_REQUESTS,
            None,
            "At most five credential reveals per minute. Wait one minute and try again.",
        ),
        CredentialReveal::Unavailable => (
            StatusCode::NOT_FOUND,
            None,
            "No generated credential is available to your account. User-entered values stay write-only.",
        ),
    };
    let page = CredentialPage {
        title: format!("{name} · {}", form.variable),
        value,
        message,
        back: format!("/{slug}/apps/{name}"),
    };
    let mut response = signed_in_typed(
        &state,
        &browser,
        &session,
        Some(&membership),
        status,
        "Template credential",
        "apps",
        None,
        None,
        None,
        |_, _| crate::templates::compiled::pages::credential::render(&page),
    )
    .await?;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store, no-transform"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("same-origin"),
    );
    if status == StatusCode::TOO_MANY_REQUESTS {
        response.headers_mut().insert(
            header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("60"),
        );
    }
    Ok(response)
}

/// `POST /{org}/apps/{app}/secrets/remove`: a new release of the same
/// image that no longer reads a secret through `variable`. The stored
/// values stay, for the releases before.
pub async fn remove_secret(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<VariableForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let (mut spec, _) = newest_or_return!(&state, &membership, &name);
    spec.secrets.retain(|s| s.env != form.variable);
    let change = Change {
        copies: None,
        spec,
        detect_port: None,
        secrets: Vec::new(),
        same_image: true,
    };
    match state
        .apps()
        .change(
            session.account_id,
            membership.organisation_id,
            &name,
            change,
        )
        .await
    {
        Ok(_) => Ok(redirect(&format!(
            "/{slug}/apps/{name}/settings?done=secret-removed"
        ))),
        Err(AppsError::NotFound) => Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => {
            refuse_setting(
                &state,
                &browser,
                &session,
                &membership,
                &name,
                "secrets",
                Refusal::banner(sentence(&error)),
                None,
            )
            .await
        }
    }
}

#[derive(Deserialize)]
pub struct CsrfForm {
    #[serde(default)]
    csrf: String,
}

/// `POST /{org}/apps/{app}/restart`: explicitly roll a new release of the running image.
pub async fn restart(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    match state
        .apps()
        .restart(session.account_id, membership.organisation_id, &name)
        .await
    {
        Ok(_) => Ok(redirect(&format!(
            "/{slug}/apps/{name}/logs?done=restart-requested"
        ))),
        Err(AppsError::NotFound) => Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => {
            app_view(
                &state,
                &browser,
                &session,
                &membership,
                &name,
                "logs",
                (String::new(), sentence(&error)),
                Refused::default(),
            )
            .await
        }
    }
}

/// `POST /{org}/apps/{app}/updates/check`: explicitly refresh cached image availability.
pub async fn check_update(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    match state
        .apps()
        .check_update(membership.organisation_id, &name)
        .await
    {
        Ok(_) => Ok(redirect(&format!(
            "/{slug}/apps/{name}/settings?edit=image&done=update-checked"
        ))),
        Err(AppsError::NotFound) => Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => {
            refuse_setting(
                &state,
                &browser,
                &session,
                &membership,
                &name,
                "image",
                Refusal::banner(sentence(&error)),
                None,
            )
            .await
        }
    }
}

#[derive(Deserialize, Default)]
pub struct ApplyUpdateForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    base_release: String,
    #[serde(default)]
    base_digest: String,
    #[serde(default)]
    target_reference: String,
    #[serde(default)]
    target_digest: String,
    #[serde(default)]
    request_id: String,
}

/// `POST /{org}/apps/{app}/updates/apply`: release the explicitly approved image.
pub async fn apply_update(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<ApplyUpdateForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let result = match form.base_release.parse::<u32>() {
        Ok(base_release) => {
            state
                .apps()
                .apply_update(
                    session.account_id,
                    membership.organisation_id,
                    &name,
                    ApplyImageUpdate {
                        base_release,
                        base_digest: form.base_digest,
                        target_reference: form.target_reference,
                        target_digest: form.target_digest,
                        request_id: form.request_id,
                        source: ReleaseSource::Dashboard,
                    },
                )
                .await
        }
        Err(_) => {
            return refuse_setting(
                &state,
                &browser,
                &session,
                &membership,
                &name,
                "image",
                Refusal::banner("Nothing was updated. Check for updates again."),
                None,
            )
            .await;
        }
    };
    match result {
        Ok(_) => Ok(redirect(&format!(
            "/{slug}/apps/{name}/deployments?done=image-updated"
        ))),
        Err(AppsError::NotFound) => Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => {
            refuse_setting(
                &state,
                &browser,
                &session,
                &membership,
                &name,
                "image",
                Refusal::banner(sentence(&error)),
                None,
            )
            .await
        }
    }
}

/// `POST /{org}/apps/{app}/releases/{number}/rollback`.
pub async fn rollback(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name, number)): Path<(String, String, u32)>,
    Form(form): Form<CsrfForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    match state
        .apps()
        .rollback(
            session.account_id,
            membership.organisation_id,
            &name,
            number,
        )
        .await
    {
        Ok(_) => Ok(redirect(&format!(
            "/{slug}/apps/{name}/deployments?done=rolled-back"
        ))),
        Err(AppsError::NotFound) => Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => Ok(redirect(&format!(
            "/{slug}/apps/{name}/deployments?deploy_error={}",
            urlencode(&sentence(&error))
        ))),
    }
}

#[derive(Deserialize, Default)]
pub struct VolumeBackupForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    expected_version: i64,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    bucket: String,
    #[serde(default)]
    access_key_id: String,
    #[serde(default)]
    secret_access_key: String,
    #[serde(default)]
    idempotency_key: String,
}

fn volume_request_hash(version: i64, fields: &[&str]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(version.to_be_bytes());
    for field in fields {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.finalize().into()
}

/// Set an owner-controlled S3 destination; a configured destination is not
/// advertised as a recovery point until its contents have been restored.
pub async fn set_volume_backup(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name, id)): Path<(String, String, String)>,
    Form(form): Form<VolumeBackupForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (_, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if membership.role != "owner" {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let volume_id = match Uuid::parse_str(&id) {
        Ok(id) => id,
        Err(_) => {
            return Ok(redirect(&format!(
                "/{slug}/apps/{name}/settings?error=backup"
            )));
        }
    };
    let app = match state.apps().get(membership.organisation_id, &name).await {
        Ok(app) => app,
        Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    let request_hash = volume_request_hash(
        form.expected_version,
        &[
            &id,
            &form.endpoint,
            &form.bucket,
            &form.access_key_id,
            &form.secret_access_key,
        ],
    );
    let outcome = state
        .backups()
        .setup(
            membership.organisation_id,
            app.row.app_id,
            volume_id,
            form.expected_version,
            &form.endpoint,
            &form.bucket,
            &form.access_key_id,
            &form.secret_access_key,
            "",
            &form.idempotency_key,
            &request_hash,
        )
        .await;
    Ok(redirect(&format!(
        "/{slug}/apps/{name}/settings?edit=volumes&volume={id}&{}",
        if outcome.is_ok() {
            "done=backup-setup"
        } else {
            "error=backup"
        }
    )))
}

#[derive(Deserialize, Default)]
pub struct VolumeRestoreForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    snapshot: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    machine: String,
    #[serde(default)]
    expected_version: i64,
    #[serde(default)]
    idempotency_key: String,
}

/// Requests an asynchronous restore to a fresh app-owned directory or hosted
/// block volume; it cannot overwrite the source volume or a customer host path.
pub async fn restore_volume(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name, id)): Path<(String, String, String)>,
    Form(form): Form<VolumeRestoreForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (_, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if membership.role != "owner" {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let source = Uuid::parse_str(&id);
    let machine = Uuid::parse_str(&form.machine);
    let (Ok(source), Ok(machine)) = (source, machine) else {
        return Ok(redirect(&format!(
            "/{slug}/apps/{name}/settings?error=restore"
        )));
    };
    let app = match state.apps().get(membership.organisation_id, &name).await {
        Ok(app) => app,
        Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    let volume_id = Uuid::new_v5(&app.row.app_id, form.name.trim().as_bytes());
    let request_hash = volume_request_hash(
        form.expected_version,
        &[&id, &form.snapshot, &form.name, &form.path, &form.machine],
    );
    let outcome = state
        .backups()
        .request_restore(
            membership.organisation_id,
            app.row.app_id,
            source,
            &form.snapshot,
            volume_id,
            form.name.trim(),
            form.path.trim(),
            machine,
            form.expected_version,
            &form.idempotency_key,
            &request_hash,
        )
        .await;
    Ok(redirect(&format!(
        "/{slug}/apps/{name}/settings?edit=volumes&volume={id}&{}",
        if outcome.is_ok() {
            "done=restore-requested"
        } else {
            "error=restore"
        }
    )))
}

#[derive(Deserialize)]
pub struct UndoVolumeDeletionForm {
    #[serde(default)]
    csrf: String,
    expected_version: i64,
}

/// Restores an app-owned volume before its scheduled erasure.
pub async fn undo_volume_deletion(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name, id)): Path<(String, String, String)>,
    Form(form): Form<UndoVolumeDeletionForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if membership.role != "owner" {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let Ok(id) = Uuid::parse_str(&id) else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let app = match state.apps().get(membership.organisation_id, &name).await {
        Ok(app) => app,
        Err(AppsError::NotFound) => return Ok(StatusCode::NOT_FOUND.into_response()),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    let result = state
        .volumes()
        .restore(
            session.account_id,
            membership.organisation_id,
            app.row.app_id,
            id,
            form.expected_version,
        )
        .await;
    if matches!(
        &result,
        Err(crate::services::volumes::VolumesError::NotFound)
    ) {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    Ok(redirect(&format!(
        "/{slug}/apps/{name}/settings?edit=volumes&volume={id}&{}",
        if result.is_ok() {
            "done=volume-restored"
        } else {
            "error=restore-unavailable"
        }
    )))
}

#[derive(Deserialize, Default)]
pub struct VolumeChangeForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    expected_version: i64,
    #[serde(default)]
    machine: String,
    #[serde(default)]
    confirm_name: String,
}

/// Attachment changes and deletion never act on a stale or differently owned volume.
pub async fn change_volume(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name, id)): Path<(String, String, String)>,
    Form(form): Form<VolumeChangeForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    let Ok(id) = Uuid::parse_str(&id) else {
        return Ok(redirect(&format!(
            "/{slug}/apps/{name}/settings?error=volume"
        )));
    };
    let app = match state.apps().get(membership.organisation_id, &name).await {
        Ok(app) => app,
        Err(AppsError::NotFound) => return Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    use crate::services::volumes::{Operation, VolumesState};
    let operation = match form.action.as_str() {
        "attach" => Uuid::parse_str(form.machine.trim())
            .ok()
            .map(Operation::Attach),
        "detach" => Some(Operation::Detach),
        "delete" => {
            let row = state
                .volumes()
                .get(membership.organisation_id, app.row.app_id, id)
                .await;
            row.ok()
                .filter(|volume| volume.name == form.confirm_name.trim())
                .map(|_| Operation::Delete)
        }
        _ => None,
    };
    let result = match operation {
        Some(operation) => state
            .volumes()
            .mutate(
                session.account_id,
                membership.organisation_id,
                app.row.app_id,
                id,
                form.expected_version,
                operation,
            )
            .await
            .is_ok(),
        None => false,
    };
    Ok(redirect(&format!(
        "/{slug}/apps/{name}/settings?edit=volumes&{}",
        if result {
            "done=volume-changed"
        } else {
            "error=volume"
        }
    )))
}

#[derive(Deserialize)]
pub struct RestoreAppForm {
    #[serde(default)]
    csrf: String,
}

/// Restores a deleted app while its name and volumes remain reserved.
pub async fn restore_app(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<RestoreAppForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if membership.role != "owner" {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    match state
        .apps()
        .restore(session.account_id, membership.organisation_id, &name)
        .await
    {
        Ok(()) => Ok(redirect(&format!("/{slug}/apps?done=app-restored"))),
        Err(AppsError::NotFound) => Ok(StatusCode::NOT_FOUND.into_response()),
        Err(error) => Err(PageError::from(anyhow::anyhow!(error))),
    }
}

#[derive(Deserialize)]
pub struct DeleteForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    confirm: String,
    #[serde(default)]
    confirm_volume_count: Option<u32>,
}

/// `POST /{org}/apps/{app}/delete`, once its name is typed to confirm.
pub async fn delete(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((slug, name)): Path<(String, String)>,
    Form(form): Form<DeleteForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    if !manages(&membership) {
        return Ok(redirect(&format!("/{slug}/apps/{name}?error=not-allowed")));
    }
    if form.confirm.trim() != name {
        return refuse_setting(
            &state,
            &browser,
            &session,
            &membership,
            &name,
            "delete",
            Refusal {
                banner: "Nothing was deleted.".into(),
                ..Refusal::field("confirm", format!("Type {name} exactly to delete it."))
            },
            None,
        )
        .await;
    }
    match state
        .apps()
        .delete(AppDeletion {
            actor: session.account_id,
            organisation_id: membership.organisation_id,
            name: &name,
            confirm_volume_count: form.confirm_volume_count,
        })
        .await
    {
        Ok(_) => Ok(redirect(&format!("/{slug}/apps?done=deleted"))),
        Err(AppsError::NotFound) => Ok(redirect(&format!("/{slug}/apps?error=gone"))),
        Err(error) => Err(PageError::from(anyhow::anyhow!(error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recovery_window_shows_every_remaining_partial_day() {
        let now = Utc::now();
        assert_eq!(days_remaining(now + chrono::Duration::days(7), now), 7);
        assert_eq!(
            days_remaining(
                now + chrono::Duration::days(1) + chrono::Duration::seconds(1),
                now
            ),
            2
        );
        assert_eq!(days_remaining(now + chrono::Duration::seconds(1), now), 1);
        assert_eq!(days_remaining(now, now), 0);
    }

    #[test]
    fn a_tag_alone_replaces_the_tag_of_the_image_the_app_runs_and_a_whole_reference_is_taken_as_it_is()
     {
        for (now, given, named) in [
            (
                "traefik/whoami:v1.10.3",
                "v1.11.0",
                "traefik/whoami:v1.11.0",
            ),
            ("nginx", "1.27", "nginx:1.27"),
            (
                "localhost:5000/acme/shop:1",
                " 2 ",
                "localhost:5000/acme/shop:2",
            ),
            (
                "ghcr.io/acme/shop:1@sha256:0123",
                "2",
                "ghcr.io/acme/shop:2",
            ),
            ("traefik/whoami:v1.10.3", "nginx:1.27", "nginx:1.27"),
            ("traefik/whoami:v1.10.3", "acme/shop", "acme/shop"),
            (
                "traefik/whoami:v1.10.3",
                "traefik/whoami@sha256:00",
                "traefik/whoami@sha256:00",
            ),
            ("traefik/whoami:v1.10.3", "  ", ""),
        ] {
            assert_eq!(image_named(now, given), named, "{now} + {given}");
        }
    }

    #[test]
    fn an_image_reads_as_its_short_name_and_twelve_hex_of_its_digest() {
        assert_eq!(
            image_line(
                "docker.io/library/nginx:1.27@sha256:aa",
                "sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
            ),
            "nginx:1.27 · 200689790a0a"
        );
    }

    #[test]
    fn storage_form_accepts_only_explicit_hosted_capacity_in_range() {
        for (value, capacity) in [("", None), ("1", Some(1)), ("4096", Some(4096))] {
            let form = NewForm {
                image: "nginx:1.27".into(),
                volume_name: "data".into(),
                volume_path: "/data".into(),
                volume_size_gib: value.into(),
                ..Default::default()
            };
            assert_eq!(
                form_spec(&form, None, false).unwrap().0.volumes[0].size_gib,
                capacity
            );
        }
        for value in ["0", "4097", "1.5", "18446744073709551616"] {
            let form = NewForm {
                image: "nginx:1.27".into(),
                volume_name: "data".into(),
                volume_path: "/data".into(),
                volume_size_gib: value.into(),
                ..Default::default()
            };
            assert!(
                form_spec(&form, None, false)
                    .expect_err("capacity must be refused")
                    .fields
                    .contains_key("volume_size_gib"),
                "{value}"
            );
        }
        let form = NewForm {
            image: "nginx:1.27".into(),
            volume_name: "data".into(),
            volume_path: "/data".into(),
            volume_source: "/srv/data".into(),
            volume_size_gib: "10".into(),
            ..Default::default()
        };
        assert!(
            form_spec(&form, None, false)
                .expect_err("existing host paths cannot have hosted capacity")
                .fields
                .contains_key("volume_size_gib")
        );
    }

    #[test]
    fn a_change_keeps_the_ports_and_secrets_the_form_does_not_show() {
        let port = |name: &str, port, public| PortSpec {
            name: name.into(),
            port,
            protocol: Protocol::Http,
            public,
        };
        let base = AppSpec {
            image: "nats:2.10".into(),
            ports: vec![port("client", 4222, false), port("monitor", 8222, true)],
            secrets: vec![SecretEnv {
                env: "TOKEN".into(),
                secret: "token".into(),
            }],
            volumes: Vec::new(),
            command: Vec::new(),
            memory_mib: 0,
            cpu_millis: 0,
            env: Vec::new(),
            check: None,
            stop: StopSpec {
                signal: String::new(),
                grace_seconds: 0,
            },
        };
        assert_eq!(
            NewForm::from_spec(&base, 1).port,
            "8222",
            "the public port is the form's"
        );
        let form = NewForm {
            port: "9222".into(),
            ..NewForm::from_spec(&base, 1)
        };
        let (spec, detect) = form_spec(&form, Some(&base), false).expect("a spec");
        assert!(detect.is_none());
        assert_eq!(
            spec.ports,
            vec![port("client", 4222, false), port("monitor", 9222, false)]
        );
        assert_eq!(spec.secrets, base.secrets);
        let (spec, detect) = form_spec(
            &NewForm {
                port: String::new(),
                ..form
            },
            Some(&base),
            true,
        )
        .expect("a spec");
        assert_eq!(spec.ports, vec![port("client", 4222, false)]);
        assert_eq!(detect, Some(port("monitor", 8222, true)));
    }

    #[test]
    fn posted_rows_pair_up_in_order_and_a_row_left_empty_is_dropped() {
        let posted = [
            ("csrf", "t"),
            ("name", "api"),
            ("env_key", "A"),
            ("env_value", "1"),
            ("env_key", ""),
            ("env_value", ""),
            ("env_key", "B"),
            ("env_value", "x=y"),
            ("secrets_key", "TOKEN"),
            ("secrets_value", "s3cr3t"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let form = NewForm::from_pairs(posted.to_vec());
        assert_eq!(form.name, "api");
        assert_eq!(
            form.env,
            vec![("A".into(), "1".into()), ("B".into(), "x=y".into())]
        );
        assert_eq!(form.secrets, vec![("TOKEN".into(), "s3cr3t".into())]);
        assert_eq!(
            named(&[(String::new(), "orphan".into())]),
            Err("Row 1: give the value a name.".into())
        );
    }

    #[test]
    fn well_known_images_get_their_own_icon_wherever_they_come_from() {
        for (image, icon) in [
            ("nginx", "nginx"),
            ("nginx:1.27-alpine", "nginx"),
            ("nginxinc/nginx-unprivileged:stable", "nginx"),
            ("postgres:16", "postgres"),
            ("bitnami/postgresql:16", "postgres"),
            ("docker.io/library/redis:7", "redis"),
            ("nats:2.10", "nats"),
            ("clickhouse/clickhouse-server:24", "clickhouse"),
            ("mongo@sha256:0123", "mongo"),
            ("ghcr.io/acme/python:3.13-slim", "python"),
            ("quay.io/prometheus/prometheus", "prometheus"),
            ("rabbitmq:4-management", "rabbitmq"),
            ("node:22", "node"),
            ("minio", "minio"),
            ("quay.io/minio/minio:latest", "minio"),
        ] {
            assert_eq!(image_icon(image), icon, "{image}");
        }
    }

    #[test]
    fn other_images_get_docker_on_docker_hub_and_a_neutral_icon_elsewhere() {
        assert_eq!(image_icon("traefik/whoami:v1.11.0"), "image");
        assert_eq!(image_icon("myapp/worker:latest"), "docker");
        assert_eq!(image_icon("docker.io/traefik/whoami:v1.11.0"), "image");
        assert_eq!(image_icon("index.docker.io/library/busybox"), "docker");
        assert_eq!(image_icon("nodered/node-red"), "docker");
        assert_eq!(image_icon("ghcr.io/ours/api:v1.4.0"), "image");
        assert_eq!(image_icon("localhost:5000/shop"), "image");
        assert_eq!(image_icon(""), "image");
    }

    #[test]
    fn each_offered_image_has_its_own_approval_and_readers_cannot_submit_updates() {
        let app = AppIdentity {
            name: "shop".into(),
            base: "/team/apps/shop".into(),
            icon: "image",
            image: Some("acme/shop:1".into()),
            address: None,
            domains: Vec::new(),
            internal: None,
            word: "Live",
            tone: "ok",
            stack: None,
        };
        let update = ImageUpdateView::new(ImageUpdate {
            base_release: 7,
            current_image: "acme/shop:1".into(),
            current_digest: "sha256:base".into(),
            checked_at: Some(Utc::now()),
            state: UpdateState::Available,
            reason: "update_available".into(),
            candidates: vec![
                grund_domain::app::updates::UpdateCandidate {
                    reference: "acme/shop:1".into(),
                    digest: "sha256:tag".into(),
                    kind: CandidateKind::Tag,
                    label: "Same tag".into(),
                },
                grund_domain::app::updates::UpdateCandidate {
                    reference: "acme/shop:2".into(),
                    digest: "sha256:catalogue".into(),
                    kind: CandidateKind::Catalogue,
                    label: "Catalogue suggestion".into(),
                },
            ],
        });
        let items = Some(SettingItems {
            configured: Vec::new(),
            more: Vec::new(),
        });
        let edit = SettingsEdit::Image { image: "1".into() };
        let empty = std::collections::BTreeMap::new();
        let render = |manages| {
            crate::templates::compiled::pages::app_settings::render(&AppSettingsPage {
                app: &app,
                items: &items,
                edit: &edit,
                next: Some(8),
                manages,
                owner: manages,
                form: crate::templates::FormState {
                    csrf: "session-csrf",
                    errors: &empty,
                    banners: &empty,
                },
                options: SettingsOptions::default(),
                update: &update,
                completed_data_selections: &[],
            })
        };
        let html = render(true);
        assert_eq!(
            html.matches("action=\"/team/apps/shop/updates/apply\"")
                .count(),
            2
        );
        assert_eq!(html.matches("name=\"base_release\" value=\"7\"").count(), 2);
        assert_eq!(
            html.matches("name=\"base_digest\" value=\"sha256:base\"")
                .count(),
            2
        );
        for digest in ["sha256:tag", "sha256:catalogue"] {
            assert!(html.contains(&format!("name=\"target_digest\" value=\"{digest}\"")));
        }
        let ids: Vec<_> = html
            .split("name=\"request_id\" value=\"")
            .skip(1)
            .map(|rest| rest.split_once('"').unwrap().0)
            .collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        assert!(ids.iter().all(|id| Uuid::parse_str(id).is_ok()));
        let reader = render(false);
        assert!(!reader.contains("/updates/apply"));
        assert!(!reader.contains("/updates/check"));
        assert!(reader.contains("sha256:catalogue"));
    }

    #[test]
    fn stack_members_link_their_owner_without_offering_independent_settings() {
        let shell = AppShellPage {
            slug: "team".into(),
            tab: "settings".into(),
            tabs: Vec::new(),
            services: Vec::new(),
            app: AppIdentity {
                name: "shop-db".into(),
                base: "/team/apps/shop-db".into(),
                icon: "image",
                image: Some("postgres:18".into()),
                address: None,
                domains: Vec::new(),
                internal: None,
                word: "Deleted",
                tone: "muted",
                stack: Some(AppStack {
                    name: "shop".into(),
                    service: "db".into(),
                }),
            },
            waiting: Vec::new(),
            notice: String::new(),
            error: String::new(),
            manages: true,
        };
        let shell_html = crate::templates::compiled::pages::app::render(&shell);
        assert!(shell_html.contains("href=\"/team/stacks/shop\""));
        assert!(!shell_html.contains("?edit="));
        let items = Some(SettingItems {
            configured: vec![SettingItem {
                key: "image",
                title: "Image",
                icon: "layers",
                value: Some("postgres:18".into()),
            }],
            more: Vec::new(),
        });
        let completed_data_selections = vec!["data_volume: recovered-db".to_string()];
        let edits = [
            SettingsEdit::Image {
                image: "postgres:18".into(),
            },
            SettingsEdit::Copies {
                copies: "1".into(),
                auto_rollback: true,
            },
            SettingsEdit::Secrets {
                rows: Vec::new(),
                variable: String::new(),
            },
            SettingsEdit::Volumes {
                summary: volume_summary(Vec::new(), Utc::now()),
                name: String::new(),
                path: String::new(),
                selected: None,
                source: String::new(),
                size_gib: String::new(),
                backup: false,
            },
            SettingsEdit::File {
                content: None,
                rows: 0,
                href: String::new(),
            },
            SettingsEdit::Delete(volume_summary(Vec::new(), Utc::now())),
        ];
        let empty = std::collections::BTreeMap::new();
        let update = ImageUpdateView::new(ImageUpdate::not_checked(
            1,
            "postgres:18".into(),
            "sha256:base".into(),
        ));
        for owner in [false, true] {
            for edit in &edits {
                let html =
                    crate::templates::compiled::pages::app_settings::render(&AppSettingsPage {
                        app: &shell.app,
                        items: &items,
                        edit,
                        next: Some(2),
                        manages: true,
                        owner,
                        form: crate::templates::FormState {
                            csrf: "session-csrf",
                            errors: &empty,
                            banners: &empty,
                        },
                        options: SettingsOptions::default(),
                        update: &update,
                        completed_data_selections: &completed_data_selections,
                    });
                assert!(html.contains("postgres:18"));
                assert!(!html.contains("<form"));
                assert!(!html.contains("?edit="));
                assert_eq!(html.contains("data_volume: recovered-db"), owner);
            }
        }
        let connection = Some(TemplateConnection {
            environment: Vec::new(),
            credentials: vec![("PGPASSWORD".into(), Some("database-password".into()))],
            storage: String::new(),
        });
        for manages in [false, true] {
            let html = crate::templates::compiled::pages::app_overview::render(&AppOverviewPage {
                app: &shell.app,
                running: &None,
                releases: &[],
                update: &update,
                connection: &connection,
                manages,
                csrf: "session-csrf",
            });
            assert_eq!(
                html.contains("action=\"/team/apps/shop-db/credentials/reveal\""),
                manages,
            );
            assert!(!html.contains("/secrets"));
            if manages {
                assert!(html.contains("name=\"csrf\" value=\"session-csrf\""));
                assert!(html.contains("name=\"variable\" value=\"database-password\""));
            }
        }
        let listing = ListingView {
            name: shell.app.name.clone(),
            tone: "muted",
            copies: 1,
            icon: "image",
            image: "postgres:18".into(),
            address: None,
            internal: None,
            public: false,
            update_label: "Not checked",
            update_tone: "muted",
            stack: shell.app.stack.clone(),
        };
        let mut html = String::new();
        sedge_rt::Render::render(
            &crate::templates::compiled::components::AppRow {
                slug: "team",
                manages: true,
                app: &listing,
            },
            &mut html,
        );
        assert!(html.contains("href=\"/team/apps/shop-db\""));
        assert!(html.contains("href=\"/team/stacks/shop\""));
        assert!(!html.contains("?edit="));
        let mut standalone = listing;
        standalone.stack = None;
        let mut html = String::new();
        sedge_rt::Render::render(
            &crate::templates::compiled::components::AppRow {
                slug: "team",
                manages: true,
                app: &standalone,
            },
            &mut html,
        );
        for edit in ["image", "copies", "delete"] {
            assert!(html.contains(&format!("/team/apps/shop-db/settings?edit={edit}")));
        }
    }

    #[test]
    fn deleted_stack_members_restore_only_through_their_stack() {
        let list = AppSearch {
            q: String::new(),
            sort: "name".into(),
            view: "list".into(),
        };
        let page = AppsPage {
            slug: "team".into(),
            list_href: String::new(),
            grid_href: String::new(),
            all_href: String::new(),
            icons: Vec::new(),
            apps: Vec::new(),
            restorable: vec![
                RestorableApp {
                    name: "shop-db".into(),
                    status: "Retained".into(),
                    stack: Some(AppStack {
                        name: "shop".into(),
                        service: "db".into(),
                    }),
                },
                RestorableApp {
                    name: "standalone".into(),
                    status: "Retained".into(),
                    stack: None,
                },
            ],
            total: 2,
            list: &list,
            sorts: SORTS,
            notice: "",
            error: "",
            manages: true,
            csrf: "session-csrf",
        };
        let html = crate::templates::compiled::pages::apps::render(&page);
        assert!(html.contains("href=\"/team/stacks/shop\""));
        assert!(!html.contains("action=\"/team/apps/shop-db/restore\""));
        assert!(html.contains("action=\"/team/apps/standalone/restore\""));
    }
}
