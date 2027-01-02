# grund

grund takes an app from a bare machine to live for its users, on hardware
you own. This repository is grund itself: the server (dashboard, API and
background work), the orchestrator and the agent that runs on each machine.

grund.sh is live. This checkout's self-hosted instance runs the account,
machine, app deployment and own-machine storage paths described below.
Follow the deployment and data-backup instructions before depending on an
instance.

## Install the alpha CLI

Linux amd64 and arm64 downloads include the CLI, server and machine commands
in one static binary. **Alpha software: expect changes; back up data.**
Read the installer before running it:

```sh
curl -fsSLo install-grund.sh https://grund.sh/install
cat install-grund.sh
sh install-grund.sh
grund --version
grund auth login                           # hosted dashboard at https://app.grund.sh
```

It verifies SHA-256 before replacing `grund` in `~/.local/bin`, or
`/usr/local/bin` as root, without invoking sudo. Add the printed directory to
`PATH` if needed. `--bin-dir /absolute/path` chooses another directory;
`--version v0.0.0-alpha.3` pins a release. Without a version it resolves the
newest published release, including alpha prereleases. Download failures or
checksum mismatches leave the installed binary alone. Checksums rely on the
public registry's HTTPS; releases are not signed. macOS downloads are not
published yet.

For your own instance, `grund auth login https://grund.example.com` selects it.
An explicit address, `--instance` or `GRUND_INSTANCE` wins over the last
signed-in instance; only a fresh login falls back to the hosted dashboard.

Open the CLI's printed device link, check the code and choose **Approve**
within ten minutes. Signing in to the dashboard alone does not approve the
CLI. If email confirmation is required, confirm it, then return to the
original tab's **Back to sign in** link to keep the pending request.
If the code expires, start a fresh login.

## What is open, and what is paid

grund is open source. The self-hosted edition is free, and it is the real
product: deploying, releases, data, domains, and a whole team signing in
with passwords, with nothing held back to make the paid plans look better.
A few features on top are commercial. Their source is in `ee/`, where
it can be read. They are not in the public self-hosted build.

| | Where | License |
|---|---|---|
| Everything grund does, except the features below | everywhere but `ee/` | AGPL-3.0-only |
| The API contract, descriptors and clients | `proto/`, `crates/grund-descriptors`, `crates/grund-proto` | Apache-2.0 |
| Sign in with GitHub or Google (planned for the Homelab plan) | `ee/` | all rights reserved for now |
| Single sign-on with your own provider, audit log (planned for Business) | `ee/` | all rights reserved for now *(not built)* |

The hosted capacity provider and customer billing pages are supplied by
a separate private build. Neither is needed to self-host grund; this
checkout builds the public server, CLI and machine agent on their own.

Where things stand, plainly: nothing is for sale yet. The commercial
features in `ee/` are published so you can read them, but they are not
licensed for use and the public self-hosted build and image do not include
them. Commercial terms come when grund has a company to offer them; the
pricing on grund.sh is planned pricing. [LICENSE](LICENSE) says which
license covers what, and what the AGPL asks of you. Contributions are
welcome under Apache-2.0 with a sign-off ([CONTRIBUTING.md](CONTRIBUTING.md)).

## Self-hosting

Managed installation is available from `v0.0.0-alpha.5`; CLI and managed
server updates are available from `v0.0.0-alpha.6`. The no-argument local
flow below is available from alpha.10: alphas .5 through .9 still require
a domain or an existing-instance setup code.

Installation requires Linux, root and systemd. On Debian or Ubuntu releases
whose own repositories provide Docker Compose v2, the installer announces and
installs missing Docker tools from those repositories. Otherwise, install
Docker Engine and Docker Compose v2 first. grund does not run a third-party
installation script.

**Fresh Debian 13:** use alpha.11 or newer for automatic Docker setup.
Alpha.10 omitted the separate client package; if keeping that release,
install `docker.io`, `docker-cli` and `docker-compose` first.

### Start without a domain

```sh
sudo "$(command -v grund)" server install
```

Releases up to alpha.11 spell `grund server install`, `grund server
uninstall`, `grund server update` and `grund leave` as `grund install`,
`grund uninstall`, `grund update server` and `grund uninstall agent`, and
connect a machine with `grund install --url URL --code CODE`.

On a terminal, leave the domain question empty to run locally. Scripts
use that same local default without prompting; `--yes` also suppresses
prompts and animated output. `--verbose` shows technical details, and
`NO_COLOR` disables colour.

grund listens only at `http://localhost:8080`. HTTP itself has no TLS:
use the printed SSH forwarding command from another computer, then open
the one owner setup link. Finishing owner setup connects this machine
automatically. No DNS name or separate machine setup code is needed.
The summary prints the next check, `sudo grund doctor`.

To add HTTPS later, point a DNS name at this machine, make TCP 443
reachable, then run:

```sh
sudo "$(command -v grund)" server install --domain grund.example.com
```

That upgrades the local server to TLS without replacing its data,
instance keys, enrolled-machine identity or server image. The existing
agent keeps its loopback connection. The name is the dashboard's address,
not an app's.

### Start with a domain, or join an existing instance

The explicit domain path, also supported by alphas .5 through .9, is:

```sh
sudo "$(command -v grund)" server install --domain grund.example.com
sudo "$(command -v grund)" server setup-link
# Open the link, create the owner, and get a setup code on Machines.
sudo "$(command -v grund)" server install --domain grund.example.com --code CODE
grund auth login https://grund.example.com
```

`sudo grund join https://grund.example.com --code CODE` connects another
machine to an existing instance: it installs only what the machine runs,
not another server. `grund agent`
remains the foreground runner: it uses an existing registration, waits
for owner setup after a managed local install, or asks you to install or
join first on an unregistered machine.

Configuration is in `/opt/grund/.env`; the server image is pinned by its
verified release digest. The server and agent run under
`grund-server.service` and `grund-agent.service`. Reinstalling preserves
configuration, secrets, data and the server image; a different
`--version` is refused. The CLI and agent executables are separate, so
replacing the CLI does not change the next agent restart. `--no-vms`
skips Firecracker; arm64 supports container apps without it.
No app is deployed automatically. DNS, mail and scheduled backups are
not configured for you. Unmanaged configuration, changing an already-set
domain, and unsupported custom agent data-directory or `EnvironmentFile`
settings are refused instead of overwritten.

| Operation | Command |
|---|---|
| Inspect the managed services | `sudo systemctl status grund-server grund-agent` |
| Preview removing the dashboard's services | `sudo grund server uninstall --dry-run --json` |
| Stop and remove the dashboard's services | `sudo grund server uninstall --yes` |
| Disconnect this machine, keeping its identity | `sudo grund leave --yes` |
| Preview an update to this CLI only | `grund update --channel alpha --dry-run` |
| Replace this CLI after checksum/version verification | `grund update --channel alpha --yes` |
| Preview a managed server update | `sudo "$(command -v grund)" server update --channel alpha --dry-run` |
| Back up, preflight, migrate and update the server | `sudo "$(command -v grund)" server update --channel alpha --yes` |

`server uninstall` and `leave` retain `/opt/grund`, both server data volumes, machine identity
and workload disks. It does not revoke the retained machine automatically
or undo host networking. CLI/server updates do not directly replace agent
executables; explicitly enabled [machine following](#machines-following-their-instance)
updates compatible agents separately.

Updates preserve the installed release's channel by default. `stable`
excludes alphas; `alpha` includes final releases, ordered by numeric version.
`--version` selects an exact tag instead. Downgrades are refused.
Server updates require the canonical local database, named volumes and
managed key/password paths; only separate read-only TLS mounts are supported
as extra primary-service mounts. Unsupported topology is refused before downtime.
The updater stops writes and validates a root-only recovery set under
`/opt/grund/backups` before changing the image or running forward migrations.
It leaves a recovery journal after a cutover failure and never automatically
starts an older image against a migrated database. **Recovery replaces both
instance volumes and managed configuration together**; keep independent backups
and external TLS files. `grund server update --help` lists the supported scope.

To build from a checkout instead:

```bash
git clone https://git.kjuulh.io/grund/grund.git && cd grund
docker compose up -d --wait     # builds this checkout; then http://localhost:8080
GRUND_DOMAIN=grund.example.com docker compose up -d --wait     # or https, on 443
docker compose exec grund /grund setup-link                    # the owner's one-time link
```

That runs grund with PostgreSQL and NATS (wake-ups for background work).
The first account, the instance's owner, comes from `grund setup-link`: it
prints a link that works once, for an hour, and only while there is no
account, so the first sign-in needs no mail server and nobody else can
claim a fresh instance. Sign-up stays closed until then. Secrets are generated on first start into the
`grund-data` volume and kept. grund runs non-root in a read-only container,
and runs its migrations on every start. The first build takes a few
minutes. To run a published image instead, set `GRUND_IMAGE` and
`GRUND_PULL_POLICY=missing` in `.env`. Every setting is documented in
[.env.example](.env.example).

External PostgreSQL must have `wal_level=logical`, an available logical
replication slot and WAL sender, and `max_prepared_transactions` sized for
concurrent writes (100 in Compose). The writer needs replication permission,
permission to create a publication and access to `pg_control_system()`. Monitor
slot lag and unresolved prepared transactions. Do not manually roll back a
`grund:` transaction: some of its events may already be committed. Restart
the matching binary to complete interrupted decisions. After a database
promotion, verify the previous writer is excluded and acknowledged history
survived before authorizing a Mire writer transition. For TLS supply the
trusted server CA using `sslrootcert`.

This version is **not** a rolling upgrade from the `es_events` store. Stop
writers and complete a verified, fenced import before starting it on a
populated legacy database. Never start the old writer after native writes.

Startup migrations use separate database sessions with `statement_timeout=0`,
including extension and event-store migrations. Runtime query timeouts remain
controlled by `GRUND_DATABASE_STATEMENT_TIMEOUT`; migration sessions are closed
before requests are served.

To add a machine, use "Add machine" on the Machines page. The command it
gives installs grund and its agent on a Linux machine (root, systemd,
amd64 or arm64) and connects it. This instance serves the installer and its
own binary at `/install`; the code's command selects that binary explicitly.
A machine on another host needs HTTPS, below.

Machines shows each machine's app and instance counts and reserved CPU, memory
and disk against its allocatable capacity. Open one of your own machines to see
its placed instances and volumes, linked to their apps, its software and last
contact. `grund machine list` and `grund machine show MACHINE` expose the same
data. The runtime reserves 256 MiB and 250m CPU before placing apps. Older raw
capacity reports are normalized by the server; updated agents report the net
capacity explicitly.

Virtual machines reserve their whole guest CPU and memory on the parent, plus
128 MiB for the VM monitor; apps inside a VM reserve capacity on the guest,
not a second time on the parent. App and VM allocation share the same capacity
check: creating a VM on a cordoned or full machine is refused. A requested VM
stop keeps its reservation until the machine reports a terminal state.
Reservations also include draining app instances; unsized volumes and existing
host directories are marked unbounded, not zero.

Apps require cgroup v2, including inside a VM: CPU limits throttle, and memory
limits can OOM-kill an app. An older own-machine guest without cgroup v2 reports
apps unavailable; it needs an explicit guest-image update, not a silent restart.

Own-machine VM image replacement is an opt-in source-build capability, not part
of alpha.11. The instance operator must first deploy compatible Core readers and
pin a probe-capable image before enabling `GRUND_VM_UPDATES_ENABLED`; the default
is off. The owner then chooses **Update VM** on Machines and can cancel before
commit. It uses the same instance-wide rolling slot as agent updates, waits for
apps to become ready elsewhere, and refuses retained local app data. Only
protected enrollment identity is carried to the new root. A fresh boot must prove
the requested image and usable CPU and memory limits before the pin changes.
Rollback restores the previous root and pauses further machines. Until proof,
the guest is labelled **Legacy guest: update or restart required**.
Local stateful apps are not currently admitted on own-VM guests. VM updates do
not change that policy; their safety guard also protects existing retained data.

New agents also report whole-machine CPU, memory and data-filesystem usage
and uptime with their five-second heartbeat. These are measurements, separate
from reservations. Older agents show `Not reported`; samples older than
30 seconds show `stale`. There is no whole-machine usage history or network-traffic collection.
The detail page shows each app's disconnect policy: stateless instances become
eligible for replacement after its configured wait; apps with volumes stay
pinned. A replacement needs another eligible machine with capacity. A server
or database outage can restart the wait. Placement times do not imply readiness.

**App output and resource history.** New agents collect app stdout/stderr and
per-instance CPU and memory every ten seconds through their authenticated
connection. Data stays in this instance's database; no extra service is required.
Memory includes filesystem cache. Missing measurements are unknown, not zero.
Owners, admins and members can read their organisation's live apps.
In the dashboard, open an app's **Metrics** for hour/day/week charts against its
reservations, or **Logs** for search, instance/release/time filters and follow.

By default, each organisation retains up to 24 hours / 32 MiB of logs and seven
days / 24 MiB of measurements, whichever bound is reached first. Accounting charges
UTF-8 body bytes plus 384 bytes per log and 384 bytes per raw or rollup metric row.
Metrics keep ten-second detail for an hour, minute buckets through a day and
ten-minute buckets through a week, preserving weighted averages and maximum memory.
These are **not physical database-size limits**: replay receipts, MVCC, WAL,
replication and backup storage are additional. The settings and hard ceilings are in
[`grund serve --help`](#the-binary) and [.env.example](.env.example).

Collection is bounded and lossy, not an audit trail. Each machine buffers at most
16 MiB for offline delivery; pressure discards oldest batches. By default, batches
older than six hours are refused even if the spool has space. A machine disconnected
from its instance longer than that loses older buffered telemetry. Known delivery
gaps are labelled `not received (machine offline)`; unknown or evicted evidence is
not attributed to an outage. This does not mean the app stopped or emitted logs.
Rejected batches are counted in agent statistics. Lines are limited to 8 KiB and
marked when truncated. New or restarted containers have separate,
bounded capture; existing running containers keep combined output with periodic
truncation, not a strict size bound. Their next ordinary restart, deploy, image
update or rollback enables separate bounded capture; grund does not restart them
silently. Exact known app secret values are redacted before offline-delivery spooling
and sending. Local capture files remain raw, private machine data. Interleaved output,
especially legacy combined output, can retain secret fragments. Transformed secrets,
unknown credentials and personal data are not detected.

The log view keeps historical combined output labelled with its latest collected
time, not a universal capture cutover date. Owners and admins can choose
**Restart to enable**: the normal rolling path replaces one instance at a time,
waiting for health and drain before the next. A single-copy app warns about
possible interruption when a replacement cannot run alongside it. Stateful
workloads keep their machine and volume fencing.

A stopping copy leaves private DNS and new gate traffic at drain start. Its
private address, routes and outbound connections remain usable until its process
exits or its configured `stop.grace` expires, whichever comes first. It can finish
a database query or open another outbound connection during that grace.

**HTTPS.** With `GRUND_DOMAIN` set, grund terminates TLS itself on 443, with
no proxy in front. It orders the certificate by ACME from Let's Encrypt
(`GRUND_ACME_DIRECTORY` names another CA), proving the name with
TLS-ALPN-01 on 443 itself, so port 80 can stay closed. It keeps the
certificate in PostgreSQL, with the key sealed by the instance key, and
renews in the window the CA's renewal information (ARI) suggests. The
name's DNS must point at this machine, and 443 must be reachable from the
internet. If the CA is unreachable, grund keeps serving the certificate it
has and retries with backoff; `/health/ready` reports a `certificate` check
(minor) that turns degraded within 14 days of expiry. Your own certificate
works instead: set `GRUND_TLS_CERT_FILE` and `GRUND_TLS_KEY_FILE`
(re-read when they change). Plain http stays on 127.0.0.1:8080. Every
setting is in `grund serve --help` and [.env.example](.env.example).
grund's TLS, here, on its relays, between machines (iroh's QUIC) and in
its HTTPS and SMTP clients, offers TLS 1.3 and 1.2. Its key exchange
prefers the hybrid post-quantum X25519MLKEM768 and falls back to X25519,
with no C crypto library beyond ring (`crates/grund-crypto`).

**A relay on another host.** Machines behind different NATs need a relay
with a public address: `grund relay` on a host of its own, listed in the
instance's `GRUND_RELAYS`. Its certificate comes from the instance, which
orders it by ACME; the relay makes its key and answers TLS-ALPN-01 on its
own 443, and the key never leaves its host. Enroll it once:
`docker compose exec grund grund relays token relay.example.com` prints a
one-time token for that host, which the relay takes as
`GRUND_RELAY_ENROLLMENT_TOKEN` on its first start. From then on it signs
every call with a key of its own, kept in `GRUND_RELAY_DATA_DIR`.
`grund relays revoke relay.example.com` shuts it out. Every setting is in
`grund relay --help`.

An edge that loses its relay path waits until the relay answers again, then
closes its old endpoint before reconnecting with the same identity. It keeps
working direct machine streams open. Without a reachable relay or a direct
machine path, app traffic remains unavailable; a cached TLS certificate alone
does not mean the machine is reachable.

What compose deliberately does not do:

- **Scheduled backups.** No scheduled job protects the instance volumes.
  A managed server update takes a recovery set; checkout-managed deployments
  need their own backups. `docker compose down -v` deletes both volumes and
  every account with them. Back up both, and try a restore once.
- **Mail.** None is sent until `GRUND_SMTP_URL` is set: password reset
  and invitations wait in the outbox, and readiness says so. Set it and
  `GRUND_MAIL_FROM` for real users. To try grund without a mail server,
  `COMPOSE_PROFILES=mail` and `GRUND_SMTP_URL=smtp://mailpit:1025` add
  Mailpit, which catches every mail at http://localhost:8025 and delivers
  none.
- **Checkout updates.** Back up both instance volumes before `git pull` and
  `docker compose up -d`. These commands apply to checkouts, not to the
  installer-managed `/opt/grund` deployment.

### Machines following their instance

Machine build following is available from v0.0.0-alpha.8.
The feature-capable installer explicitly enables following and installs a
retained `grund-agent-updater.service`. Existing agents need one installer
rerun from a feature-capable instance; response fields alone cannot give a
legacy agent safe rollback.

This updater requires systemd. Hosted machines are updated by their hosting
provider, not by this updater; automatic hosted guest-image rollout is not
available yet.

Following replaces only `/usr/local/lib/grund/agent/grund`, not the CLI or
server. It targets the instance's exact public build, not the newest release.
The updater independently verifies artifacts from grund's fixed public registry;
checksums are not release signatures. An unpublished or unsupported build leaves
the current agent running. One machine is authorized at a time across the instance.
Health verification and durable finalize precede the next machine; verified
rollback pauses the rollout, and uncertain authorization retains its slot.

For unchanged app specs, restarting the agent preserves running apps. Missing
runtime observations are unknown, not proof that a process stopped. A running
container retains its last applied network identity while control-plane or
private-network configuration is unavailable; that temporary loss does not
recreate it.

On the machine:

```sh
sudo grund status            # the agent's build, last contact, following
sudo grund update            # this CLI, then the agent to the instance's build
sudo grund update --pause    # take no new updates from the instance
sudo grund update --resume
```

`grund update` on a machine adds no update path of its own. After updating
the CLI it waits for the agent's updater to take the instance's offer (it
asks every 10 seconds) and follows that attempt until it is committed or
rolled back. It never names a build: the instance's is the only target. It
says so and stops when nothing is offered within a minute (another machine
holds the instance's one update slot, or the rollout is paused), when the
agent already runs the instance's build, or when following is paused; a
rollback pauses it, and `--resume` lifts that. `--pause` stops new
authorization, not recovery of an attempt already under way.

On an installer-managed dashboard, its owner runs `sudo grund server
rollout status|pause|resume`; elsewhere an operator runs `/grund
agent-updates status|pause|resume` inside the server container. Do not restore an older coordinator database while following
is enabled: pause first, then reconcile machine journals and provider grants
before resuming. Automatic following is not a cross-system recovery protocol.

## The binary

One binary, `grund`, with subcommands: `serve` (the control plane),
`migrate`, `init` (generate the instance's secrets), `setup-link` (the
owner's one-time link, run with `serve`'s settings), `doctor` and `probe`
(a health check for the scratch image), `join` and `agent` (a machine),
`relay(s)` and `edge(s)`. The same binary is the client for people, scripts
and coding agents: see "The CLI" below.

`grund doctor` checks this computer: the CLI, its config, the instance
it is signed in to and, as root on a machine, the agent's own checks.
`grund-server doctor` (in compose: `docker compose exec grund /grund
doctor instance`) checks the instance. Both check without changing
anything, one line per check (`ok`, `warn`, `fail` or
`skip`, its name, what was seen, and a `fix:` line), or one JSON document
with `--json`. The exit code is 1 when any check fails. `grund serve --help` lists every setting with
its environment variable.

grund sends no anonymous usage reports. App logs and resource measurements go
to the instance each machine joined. CLI and server updates are explicit; install/update
commands contact the public release registry. Following machines also contact
that registry when their instance offers a different public build.
With `GRUND_ACCOUNT_EVENT_URL` and `GRUND_ACCOUNT_EVENT_TOKEN`,
an instance queues one account event after the owner's email is confirmed and
POSTs it to the operator's configured endpoint. The event includes the account
ID, username, address, sign-in method and registration/verification times;
the endpoint chooses what to retain or notify. Without both settings, nothing
is queued or sent. See [.env.example](.env.example).

- `GET /health/live` answers `{"status":"ok"}` and checks nothing.
- `GET /health/ready` answers 200 or 503 from the last dependency checks,
  with the build `revision` and each check's state.
- Everything grund manages belongs to an organisation. A self-hosted
  instance has one (`GRUND_ORGANISATIONS=single`, the default): the first
  account, made with the setup link, owns it, and everyone after joins by
  invitation. A fresh `multi` instance also starts with a setup link: its
  first owner owns both `admin` and a personal organisation. Later sign-ups
  get their own organisations while open signup is enabled. Reserved names,
  including `admin` and `grund`, cannot be claimed by an ordinary
  organisation create or rename.
- For manual sign-up approval on a `multi` instance, set `GRUND_SIGNUP_MODE=approval`.
  `/signup` collects just an email. Operator owners and admins can review
  requests at `/settings/signup-requests`. On the server, run
  `grund account-admin requests list`, then `grund account-admin requests accept EMAIL`.
  Tell the person to return to `/signup` with that email. Acceptance sends no
  mail, creates no account and grants no membership or hosted access. Password
  registration still requires email verification. For a new social account,
  use the approved address verified by the provider. Active organisation and
  hosted invitations bypass review. Owner setup and existing sign-ins are separate.
  `GRUND_SIGNUP_MODE=closed` disables ordinary registration.
- Existing accounts keep their verification links and can request new ones.
  They are not added to the allowlist. For accounts awaiting review from an
  older version, `grund account-admin requests` still lists usernames;
  `grund account-admin accept USERNAME` queues verification mail and
  `grund account-admin reject USERNAME` removes the waiting account.
  `GRUND_UNVERIFIED_ACCOUNT_TTL=0` (the default) keeps unverified accounts
  indefinitely. A positive value opts into automatic cleanup after that many hours.
- Pages: `/signup`, `/signup/owner` (the setup link), `/verify`, `/login`, `/reset`, `/` (which opens your
  organisation), `/{org}`, `/{org}/members`, `/{org}/settings`,
  `/{org}/settings/tokens`, `/{org}/settings/registries`, `/orgs/new`,
  `/invite`, `/settings/sessions`, and `/style-guide`, which renders every
  component with example data.
- The API is ConnectRPC (`proto/`, generated at build time; Connect, gRPC and
  gRPC-Web on the same routes). `grund.account.v1.AccountService` has
  `GetViewer`, `ListSessions` and `RevokeSession`;
  `grund.organisation.v1.OrganisationService` lists, creates, renames and
  deletes organisations and manages their members and invitations, with the
  same rules as the pages. It takes the dashboard's session cookie, from this
  origin only, a `grund auth login` session (`Authorization: Bearer
  grund_cli_…`), or a personal access token (see "Deploy from CI" below).
  `grund.token.v1`, `grund.registry.v1` and `grund.login.v1` (the CLI's
  device login, approved on `/device`) are in `proto/` beside the rest.
- Organisations can be renamed (the old name redirects members and stays
  reserved) and deleted by their owners. A deletion is a mire saga: billing
  answers first, and while it cannot be reached grund keeps asking.
- Billing is an optional external service (`proto/grund/billing/v1`).
  Without `GRUND_BILLING_URL`, every organisation is free and nothing is
  sent. When configured, grund queues organisation creation, rename and
  deletion in the durable outbox, and consults billing before completing a
  deletion. An unavailable billing service delays deletion; it never
  grants deletion by default. Enabling billing on an existing instance
  queues its live organisations for registration at startup with stable,
  destination-scoped event IDs. Configured billing requires an explicit
  `GRUND_BILLING_EPOCH` UUID: keep it across restarts of one ledger, change it
  with a new destination, and never reuse a retired epoch. Retired/unknown
  financial work is retained superseded, never forwarded to the new ledger;
  turning billing off holds pending financial work rather than discarding it.
  Upgrade every sender before switching epochs. Customer checkout, payment
  portal, discounts, machine usage and hourly metering are not
  part of the public build.
  `GRUND_BILLING_MODE` is `off` without that service and defaults to
  `sandbox` when it is configured; live mode requires `live` explicitly.
  Customer checkout in sandbox is disabled unless
  `GRUND_BILLING_SANDBOX_CHECKOUT=true` is set for testing. The production
  `app.grund.sh` origin refuses that sandbox test setting at startup.

```bash
curl -s -X POST -H 'Content-Type: application/json' -d '{}' \
  http://localhost:8080/grund.account.v1.AccountService/GetViewer
# {"code":"unauthenticated","message":"sign in first"}
```

## The CLI

`grund` does everything the dashboard does, over the same API:

```bash
grund auth login grund.example.com          # approve in the browser; a session, revocable on Sessions
grund app deploy -f grund.yaml --wait # every app the file declares; makes missing apps
grund app status shop --json          # health, copies ready of wanted, the rollout
grund app logs shop --follow --stream stderr
grund app metrics shop --range hour
grund app set shop image ghcr.io/acme/shop:2.1 --dry-run
grund app set shop copies 3
grund app rollback shop 4 --wait
grund machine add web-2               # prints the command to run on the new machine
grund domain add shop.example.net
grund domain check shop.example.net   # check setup and queue an eligible certificate retry
grund domain add example.com
grund domain verify example.com       # after adding the printed ownership TXT
grund domain app-domain example.com   # existing and future apps get <app>.example.com
grund domain subdomain shop storefront
grund auth token create --name ci --scope deploy --apps shop --json
```

Logs support literal `--search` and `--since` / `--until` collection times.
Both commands accept `--instance-id` and `--release` filters; global `--instance`
selects the server URL instead. `logs --follow --json` emits one response per
line and stops with Ctrl-C. `--help` lists the time formats and query limits.

On grund's hosted service, `grund machine offers` shows the available sizes
and your whole-VM allowance; `grund machine add NAME --hosted --size SIZE
--region REGION` saves a claim, including when capacity is waiting. Use
`grund machine remove NAME --yes` to request its safe return. These commands
use a public interface with a private provider implementation. A self-hosted
server without that service reports that hosted machines are only available
on grund's hosted service, rather than a raw RPC error. Ordinary `machine
add` still enrolls your own machine and never rents one.

- Nouns, singular, each with the same verbs (`list`, `show`, `create`,
  `delete`, `set`; `add`/`remove` to attach what exists elsewhere): `auth`,
  `org`, `app`, `stack`, `volume`, `machine`, `domain`, `member`,
  `notification`, `registry`. `grund --help` groups them.
- `--json` (or `-o json`, or `GRUND_OUTPUT=json`) on every command prints one
  JSON document: the protobuf JSON of the API's answer, or of a
  `grund.cli.v1` message (`proto/grund/cli/v1/cli.proto`). A failure prints
  `{"error": {"code", "message", "hint", "field", "reason"}}` on stderr and
  exits 1 failed, 2 usage or confirmation needed, 3 not signed in, 4
  permission denied, 5 not found, 6 conflict, 7 invalid, 8 unavailable, 9
  rollout failed.
- Nothing asks without a terminal: destructive commands need `--yes` then.
  Every command that changes the instance takes `--dry-run` except `domain
  verify` (ownership lookup) and `domain check` (an immediate setup check).
  `app deploy --dry-run` resolves its image and checks the proposed change
  without writing it; `app update --dry-run` only previews the cached selection.
  `app deploy --dry-run` also previews a missing app without creating it
  and reports structured desired-versus-live changes and the observed
  `expectedVersion`; `app deploy shop --expected-version N` refuses a
  stale single-app release. The API exposes the same through
  `AppService.PreviewDeploy`, `GetApp.version` and
  `DeployRequest.expected_version`.
  The instance validates the app file when it previews or deploys it, so a
  CLI older than its instance sends fields the instance added since; a
  refusal names the field, as `apps.web.ports[0].port`, before anything is
  created or scaled.
- A context is an instance, its credential and an organisation, by name.
  `grund auth login URL [--context NAME]` makes one and makes it current;
  `grund context list|use|show|rename|remove` manages them, and `--context
  NAME` (or `GRUND_CONTEXT`) picks one for a single command. They live in
  `~/.config/grund/config.yaml` (mode 0600; a file others can read is
  refused); an older `credentials.yaml` becomes one context per instance on
  first use and is kept as `credentials.yaml.old`. For CI use `GRUND_TOKEN`
  (a personal access token) with `GRUND_INSTANCE`. `--org SLUG` (or
  `GRUND_ORG`) overrides the context's organisation (`grund org use`), then
  the token's, then your only one. Flags work before or after the noun.
- At a terminal (stdin and stderr are terminals, text output, no `CI` or
  `GRUND_NO_INPUT`) grund helps: a command missing an app, machine, domain,
  stack, member, organisation or context name offers a filterable list and
  then prints the full command it ran; `app deploy --wait` shows its copies
  coming up live; `app logs --follow` opens a pager (space pauses, `/`
  filters, `q` quits). Scripts, pipes and `--json` get none of that: a
  missing argument is a usage error, as before.
- `grund api PROCEDURE` calls any procedure of the instance's API with the
  context's credential, for what no command covers yet: `grund api list`
  names them; `-f key=value` builds the request (`{org}` is the
  organisation) or `--input FILE|-` gives it whole. It grants nothing the
  API does not already allow.
- Bundles, for computers that should fetch nothing: on a connected
  computer, `grund bundle create [--version TAG] [--arch amd64|arm64]`
  writes one release's grund files (the executable, SHA256SUMS,
  release.txt, compose.yaml, image-digest.txt, the agent installer) and the
  archives a machine install pins (restic; Firecracker on amd64) into one
  tar file. `--from-bundle FILE` on `grund update`, `join` and `server
  install|update` installs from it, each file checked against its
  SHA-256. With `offline: true` in the config file (or `GRUND_OFFLINE=1`)
  grund fetches no release and asks for a bundle; calls to your instance
  still go out. Still fetched from the network today: the dashboard's
  server image (from its registry, by digest), the container runtime a
  machine fetches when it first runs an app, and the apps' own images.
- `grund completion bash|zsh|fish|elvish|powershell` prints a shell
  completion script.
- For agents: `grund describe --json` is the whole command tree with types,
  defaults, examples, output schemas and error codes, generated from the
  code; [schema/cli.json](schema/cli.json) is this commit's. `grund schema
  output <command>` gives one output's JSON Schema. `grund skill install`
  writes a SKILL.md for Claude Code (`grund skill print` for others), and
  `grund mcp` serves the commands as MCP tools over stdio (`claude mcp add
  grund -- grund mcp`).
- Versioned releases publish Linux amd64 and arm64 binaries with
  `SHA256SUMS`. An instance that serves its installer also exposes its own
  architecture's binary at `/install/grund-linux-<arch>`.

**App image updates are available from v0.0.0-alpha.7.** The dashboard shows
cached status; an app's Settings has explicit Check and Update actions.
The same operations are in the CLI:

```sh
grund app updates shop --check
grund app update shop --dry-run
grund app update shop --wait
```

A check compares the app's tag with its running image and may show a labelled
template suggestion when the repository matches. It does not prove template
origin or a newer software version. Update makes a release of the selected
content without replacing your settings; it does not follow a tag that moves
after the check. Multiple choices require `--candidate` or `--digest`.
Stale checks and in-progress rollouts are refused. There are no scheduled checks
or automatic app updates. Back up app data first: image rollback is not data restore.

Domains and an app's Settings show one current status and only the DNS records
still needed, with copy buttons. **Details** holds the setup observations,
check and retry times, and failed-attempt count; it opens on failure. Move,
Unbind and Remove are in each domain's actions menu. `grund domain` shows the
same concise status; use `grund domain --details` for diagnostics.
Setup pages refresh while waiting and stop when HTTPS is working.
**Check now** queues a fresh check without bypassing a certificate authority's
retry deadline.

For organisation app addresses, verify a parent such as `example.com`, then
choose **Use for app addresses** in its actions menu on Domains. Point
`*.example.com` at the configured edge shown for an address still awaiting DNS.
Existing and future apps get `<app>.example.com`; an owner or admin can choose another single-label name
in app Settings or with `grund domain subdomain`. Collisions are refused,
and unbinding is an opt-out until explicitly restored. DNS control labels
are reserved; `api`, `www` and `admin` remain usable on your own parent.
Each assigned hostname uses its own HTTP-01 certificate. Wildcard DNS does
not require a wildcard certificate, DNS-01 or DNS-provider credentials.

### Operator-authorised alternate ingress

`GRUND_ALTERNATE_INGRESS` (or `grund serve --alternate-ingress`) accepts
**one** JSON object with `organisation_id` (the actual owning organisation UUID),
`domain` (one exact custom-domain name), and `addresses` (1–16 literal IPv4/IPv6
strings). It is unset by default. This grants the setup checker destinations,
not edge enrollment, TXT ownership, app binding or application access.

The checker obtains the owner from the stored bound domain, never a request
header. Every observed A/AAAA address still belongs to the normal edge address
set or that exact owner's exact-domain grant; empty answers, more than 16
addresses and any extra address fail before probing. A parent, child, another
organisation or a CNAME pointing at the granted name cannot inherit the grant.
This avoids turning a private ingress into a general Grund edge.

To activate, first land and deploy this change with the grant unset. Obtain the
real owner UUID from the instance's organisation record; set the single JSON
grant in the server process configuration only after reviewing its exact name
and the A/AAAA answers from the checker's configured resolver
(`GRUND_DNS_RESOLVER`, otherwise the system resolver). Grant only those intended
literal IPs, not an assumed gateway address. Leave `GRUND_EDGES` unchanged.
Arrange DNS and forwarding separately: the server probes each observed IP
directly on ports 80 and 443, without a proxy, so a VPN-only ingress admits
the server's actual network source. Public certificate-authority HTTP-01
validators still need public DNS and reachable port-80 challenge responses;
private DNS answers alone do not establish that path.
Keep HTTP-01 probe bytes intact and TLS end-to-end: the checker pins addresses,
verifies the HTTPS chain and hostname, and never follows redirects. A verified
HTTPS response may redirect to an application's login page.
Use Domains → **Check now**, then inspect DNS, reachability and HTTPS details.
Removing the grant restores normal-edge-only checks; it does not remove a
binding, certificate, gateway route or application session.

This setting does not configure VPNs, DNS, forwarding, identity-provider access
or certificate-authority reachability. No production activation or live probe
is established by adding this opt-in.

### CLI telemetry

The client commands (`grund app …`, `grund auth …`, `grund system …` and the
rest; not `grund serve` or the agent) can send OpenTelemetry traces through
[nospan](https://github.com/kjuulh/nospan). It is **off** unless
`OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) is set:
without it there is no thread, no connection and no change in output.

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com:4318 grund app list
```

`TRACEPARENT` joins an existing trace (a CI job's, say) without turning export
on. `OTEL_SERVICE_NAME` and `OTEL_RESOURCE_ATTRIBUTES` override the resource;
`OTEL_SDK_DISABLED=true` or `NOSPAN_CAPTURE=off` turn recording off or down.
An unreachable collector adds at most about 100 ms to the exit.

Each invocation is one span named by its command path (`grund app list`),
with child spans for each API call (named by its RPC, such as
`grund.app.v1.AppService/ListApps`, with the HTTP status), each progress
step, each release download (its public URL), and each child process (named
by its executable, with its exit code). Child processes get `TRACEPARENT`, so
instrumented tools nest below. `grund up` hands over to `grund-up`: its span
ends, marked as exec'd, and `grund-up` continues the same trace.

Recorded, redacted by default: the command path, the **names** of the flags
given (`--org`, not its value), the exit code, a stable `error.type` (the
error code, such as `unauthenticated`), the error message after nospan scrubs
credentials and tokens from it (a connection error names the instance address,
as it does on stderr), and process details (executable name and path, pid,
argument count, whether it is interactive). Never recorded: flag values,
positional arguments, tokens, request or response bodies, environment values,
and stdout or stderr.

## Deploy from CI

CI runs the CLI with a personal access token:

```bash
GRUND_INSTANCE=https://grund.example.com GRUND_TOKEN=$GRUND_TOKEN \
  grund app deploy shop -f grund.yaml --note "$CI_COMMIT_SHA" --wait --json
```

1. Under Organisation, API tokens (or `grund auth token create`), make a token.
   It is shown once: keep it in your CI's secrets, here as `GRUND_TOKEN`. It
   starts with `grund_pat_` so secret scanners can find a leaked one. grund
   stores only its SHA-256.
2. Each build deploys the image it just pushed, from the repository's
   `grund.yaml` or from flags (`--image`, `--port`, `--env`).

A deploy token limited with `--apps shop` can exercise its deploy-scope
app operations only on that named app and read its bound domains. It cannot
bind or verify domains. CI or a release provider can pass
`DeployRequest.external_release` (forest organisation, destination,
project, intent UUID and artifact UUID) with an expected stream version:
the same key and request replay the original numbered release; a different
artifact/spec or forest owner is refused. Domain binding and a public
origin readiness check are separate from making a release.

The CLI is a client of the API; without it, `Deploy` takes the same:

```bash
curl --fail-with-body -sS https://grund.example.com/grund.app.v1.AppService/Deploy \
  -H "Authorization: Bearer $GRUND_TOKEN" -H 'Content-Type: application/json' \
  -d '{"organisation": "acme", "name": "shop", "note": "'"$CI_COMMIT_SHA"'",
       "spec": {"image": "ghcr.io/acme/shop:'"$CI_COMMIT_SHA"'",
                "ports": [{"name": "http", "port": 8080, "public": true}]}}'
```

Or send the repository's `grund.yaml` instead of a spec:

```bash
jq -n --rawfile file grund.yaml --arg note "$CI_COMMIT_SHA" \
  '{organisation: "acme", name: "shop", grundYaml: $file, note: $note}' |
curl --fail-with-body -sS https://grund.example.com/grund.app.v1.AppService/Deploy \
  -H "Authorization: Bearer $GRUND_TOKEN" -H 'Content-Type: application/json' -d @-
```

A `grund.yaml` declares one or more apps; a deploy takes the one it names:

```yaml
# yaml-language-server: $schema=https://grund.example.com/schema/grund.json
apps:
  shop:
    image: ghcr.io/acme/shop:2026-09-26.1
    copies: 2
    ports:
    - name: http
      port: 8080
      public: true
    env:
      DATABASE_URL: postgres://shop@db.grund.internal:5432/shop
    secrets:
      DATABASE_PASSWORD: db-password
    check:
      http: /healthz
```

Every instance serves the file's JSON Schema at `/schema/grund.json`
([schema/grund.json](schema/grund.json) in this repository). Editors that
read the first line's `$schema` (VS Code with the YAML extension, and other
editors using yaml-language-server) complete and check the file. In the
dashboard, an app's Settings has its newest release as this file, to copy,
download, or edit and apply. An unknown key is refused with its line,
column and path.

Declared ports on IPv4-only apps are forwarded onto their private IPv6
addresses even without a readiness check. Without `check`, a running process
is considered ready; configure an HTTP or TCP check to verify that it answers.

Apps reach external TCP and UDP services through the machine's agent.
Outbound TCP is acknowledged only after the upstream connection succeeds,
so clients can fall back to IPv4 when the machine cannot reach IPv6.

### Stacks

In the dashboard, open **Stacks → Create stack**. Paste a stack file or load
a basic, web + PostgreSQL + Redis, or app + Caddy example. **Preview** validates
the complete file and shows services, resources, storage and machine selection
without creating anything. Review it, then choose **Create stack**; **Edit file**
returns to the editor. Owners and admins create stacks. A name already used by
a stack is refused, not treated as an update.

The web/data example passes generated connection URLs as `DATABASE_URL` and
`REDIS_URL` to an nginx image service; replace that image with your application
to use them. Passwords are generated through the existing templates catalogue,
not embedded in the file. Enter custom secret values only after previewing;
refused forms never return those values. Use the stack's actions menu to edit,
restart, roll back, delete or restore it. Editing keeps the original name and
refuses a version changed since the editor was opened.

A stack owns several services on one existing capable machine or VM; it
creates neither a VM nor a shared localhost namespace. Private services remain
organisation-private, not isolated from other stacks. Agents must support stacks.
`placement.kind: hosted` is refused; stacks cannot request hosted machine rental.
Stateful templates can use an existing hosted machine after its host, lease,
free-disk and volume-slot preflight passes; no prior data volume is required.
Use top-level `stack` with `name` and `services` instead of `app`: at most ten
services and 1 MiB of raw YAML per file. The same [file schema](schema/grund.json) describes both.
Services use app fields or a catalogue `template`. A whole env value such as
`${{ database.url }}`, with `depends_on: [database]`, delivers an encrypted
connection binding without copying credentials into the file.
Prefix a whole expression with an extra `$` (`$${{ database.url }}`) to deliver it literally.

`stack.public` selects HTTP or h2c ports; all other ports stay private:

```yaml
stack:
  name: sight-dev
  public:
    - {service: gateway, port: grpc}
    - {service: queue, port: http}
  services:
    gateway:
      image: example/gateway:1
      ports: [{name: grpc, port: 50051, protocol: h2c}]
    queue:
      image: example/queue:1
      ports: [{name: http, port: 8080, protocol: http}]
```

Each service has at most one public target: domains and the edge select an app,
not a port within it. Duplicate targets and a second port on the same service
are refused before deployment. The original single-object form
`public: {service: gateway, port: grpc}` remains supported with its stack address.
Multiple public services use their own backing-app addresses; bind each custom
domain with `grund domain bind <domain> <app>`, using the service's `appName`
from `grund stack status sight-dev --json`. Bindings stay on that app across stack
releases. In custom-only mode, deploy privately first, verify and bind each
domain, then deploy with `stack.public`.
If placement changes during binding, the call returns `aborted` with reason
`placement_changed` without committing the binding; retry the whole bind request.

For `template: seaweedfs` in a service named `storage`, its consumer declares
`depends_on: [storage]` and uses these environment entries:

```yaml
S3_ENDPOINT: ${{ storage.url }}
S3_ACCESS_KEY_ID: ${{ storage.access_key_id }}
S3_SECRET_ACCESS_KEY: ${{ storage.secret_access_key }}
S3_REGION: ${{ storage.region }}
S3_BUCKET: uploads
```

Create the bucket explicitly and use path-style S3 addressing. Credential
bindings use the producer release's pinned secret versions; previews and
stack files do not contain their values. These S3 key/region outputs are
refused for other producers.

```sh
grund stack deploy -f grund.yaml --dry-run
grund stack deploy -f grund.yaml --wait
grund stack restart shop --wait
grund stack logs shop --service web --follow
grund stack metrics shop --service database --range hour
```

The instance validates the stack file when it previews or deploys it, so a CLI
older than its instance sends fields and template `settings` the instance added
since; a refusal names the field, as `stack.services.db.settings.logical_replication`.
`--service web` updates only that service and refuses hidden sibling changes.
Removing a service also needs its explicit `--confirm-remove NAME`; omission
never purges data. Stack deletion drains and fences writers before the existing
[data-recovery window](#app-volumes-on-your-own-machines) begins. If stopping takes
longer than 30 minutes, status shows `operation_deadline`; stopping continues
without restarting services or deleting their data. A returning machine does not
shorten the recovery window. **A singleton stateful restart briefly interrupts
that service.** Rollback pins images and secret versions, not database contents.
Automatic compensation reuses a matching current release and drains its failed
successor instead of starting another copy beside it. Services already replaced
still need a new rollback release. Use `restart: exclusive` for singleton services
that cannot start while their previous process is running.
Change backing apps through their stack; `grund stack --help` lists lifecycle
commands and protected secret input.

Strict rolling services require positive `release.max_surge`; there is no stop-first fallback.
A failed first deployment retains its owned data without starting a deletion deadline.
Accepting Restore cancels child and volume deletion deadlines before waiting for capacity.
To replay a request, reuse both `--idempotency-key` and the original `--expected-version`.
To retry deletion as a new attempt, use a new key and the stack's current version.

A verified backup restores into a new volume of the same backing app, without
switching its writer. After restore status is `completed`, set
`data_volume: data-restored` under that template service, using the actual new
volume name, then deploy the stack file. PostgreSQL, Redis and SeaweedFS keep
their canonical data mount path and generated credential versions. Selection
requires an existing ready same-app volume on the stack's machine; a typo
cannot create an empty disk. The source remains retained. Restored capacity
and backup policy are preserved; `volumes.data.backup` can explicitly request
daily backup for the selected volume. Image services cannot use `data_volume`.
Recovery guidance includes the YAML quoting required by volume names such as `null`.


### Data templates

Deploy app → Template offers PostgreSQL, Redis, SeaweedFS and ClickHouse when
a connected machine has working storage and enough resources. Each creates
an app-owned data volume and generated credentials stored as app secrets.
They run one copy. PostgreSQL, Redis and SeaweedFS use TCP readiness, not a
data transaction; ClickHouse uses `/ping` gated by authenticated queries.

| Template | Default hosted capacity | Data mount |
|---|---|---|
| PostgreSQL 17 (`postgres`) or 18 (`postgres-18`) | 10 GiB | `/var/lib/postgresql/data` |
| Redis | 1 GiB | `/data` |
| SeaweedFS | 10 GiB | `/data` |
| ClickHouse | 10 GiB | `/var/lib/clickhouse` |

Own machines, including self-hosted instances, use local directories without
a capacity quota or automatic backup. Hosted templates request daily snapshots;
a request is not a verified recovery point. Hosted snapshots are crash-consistent
and same-site only, not protection against whole-site loss. Hosted capacity
is fixed; resizing is not supported. Redis syncs disk writes about once a second,
so abrupt power loss can lose recent writes.

**Persistent NATS is opt-in in stacks.** `template: nats` remains stateless.
Add `settings: {jetstream: true}` to mount an owned `/data` volume and require
a generated authentication token. Consumers use `depends_on: [bus]` and
`NATS_URL: ${{ bus.url }}`; the authenticated URL is delivered as a secret.
JetStream gets half the service memory (128 MiB at the 256 MiB default) and
the volume capacity as its file-store bound (1 GiB on own machines).
The own-machine bound limits JetStream, not the underlying directory.
Startup refuses a missing or unwritable mount, credential or store bound;
readiness requires JetStream's `/healthz?js-enabled-only=true`.
This is one server, not a replicated queue or a verified backup. Stream
retention and per-stream limits remain the consumer's responsibility.
Once enabled, a retained service cannot disable persistence and discard its mount.

```yaml
stack:
  name: sight
  services:
    bus:
      template: nats
      settings: {jetstream: true}
```

**ClickHouse is private only**, with HTTP on 8123 and native TCP on 9000.
Use `template: clickhouse`; consumers declare `depends_on: [warehouse]`
and `CLICKHOUSE_URL: ${{ warehouse.url }}` for an authenticated HTTP URL
including the generated username, password and `grund` database.
The normal URL cannot manage users, roles, settings profiles or quotas.
For bootstrap work, `settings: {admin: true}` on the ClickHouse service opts
in to a **separate privileged credential**, absent by default. A bootstrap
service declares `depends_on: [clickhouse]` and explicitly binds
`CLICKHOUSE_ADMIN_URL: ${{ clickhouse.admin_url }}` in its `env`.
Ordinary consumers keep `${{ clickhouse.url }}` with unchanged, non-admin
rights; the admin credential is never delivered to them automatically.

Its default service memory is 1024 MiB; `max_server_memory_usage` is 75% of
the selected service memory (768 MiB by default), leaving runtime headroom.
Background pools, query concurrency and caches are reduced for trial workloads;
this is not a large-ingest sizing promise. `/ping` succeeds only after an
authenticated `SELECT 1` against `grund`; failed periodic queries remove
readiness within approximately three seconds.
ClickHouse uses the same own-machine local-volume backup policy as other
data templates: no automatic backup. Hosted snapshot requests remain
crash-consistent, not application-consistent or verified restores.
No clustering, replication or public database access is configured.

PostgreSQL stops with a fast shutdown (SIGINT, 120 s grace): open sessions,
such as an app's pool, are ended rather than waited for, so a restart is a few
seconds and leaves a clean data directory. A stack deployed before this keeps
SIGTERM until its db service is next changed or refreshed.

**Upgrading PostgreSQL** is a change of template within the family: deploy the
stack with `template: postgres-18` where it said `template: postgres`. The data
volume, credentials and connection URL stay. The new container upgrades the
cluster in place with `pg_upgrade --copy` before it listens, and keeps the 17
cluster beside it for 7 days; it refuses, changing nothing, when the volume has
too little free space for that copy. Deploying `template: postgres` again rolls
back to that kept cluster, without anything written on 18. The upgrade needs
the 17 binaries the PostgreSQL 17 template keeps on its volume since this
release, so restart a db deployed earlier once first. Changing to another
family, or to an image service, is refused. Take and verify a backup before
upgrading; the runbook is in grund-docs, `docs/postgres-upgrade.md`.

**Logical replication is opt-in on PostgreSQL 18**, for an app that reads its
own WAL (a CDC or outbox consumer). Omitted, the database is unchanged.

```yaml
    db:
      template: postgres-18
      settings: {logical_replication: true, max_slot_wal_keep_size: 4 GiB}
```

The server runs with `wal_level=logical`, 10 replication slots and 10 WAL
senders. `max_slot_wal_keep_size` (64 MiB to 1024 GiB) bounds the WAL one slot
may hold back; it defaults to 2 GiB, or a quarter of a smaller hosted volume.
A slot that falls further behind is invalidated (`wal_status = 'lost'`), and
the app re-creates it. The first start with the option grants the app's role
(`grund`) `REPLICATION` and `CREATE` on its database, once per volume, so it
can create publications and slots. Turning it on or off is a new release and a
restart. Turned off while slots remain, the database still starts: it keeps
`wal_level=logical` and the 2 GiB default limit, and logs a warning naming
the slots. Slots are never dropped for you; drop each with
`SELECT pg_drop_replication_slot('name')`, and the next restart lowers
`wal_level`. Backups copy slots
with the volume; a restored volume has them as of the snapshot, so the app
drops and re-creates its slots after a restore. grund has no template metrics:
watch retained WAL per slot with `SELECT slot_name, wal_status,
pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn) FROM pg_replication_slots`.
The runbook is in grund-docs, `docs/postgres-logical-replication.md`.

On every start PostgreSQL restores its template host-auth rule and any missing
default configuration files. This does not repair database files or make a
snapshot database-consistent; test a restored copy before relying on it.

The app overview shows connection settings and the environment variables
to set in another app. Secrets are separate per app. Owners and admins can
explicitly reveal and copy grund-generated template credentials: each successful
reveal is audited without its value, limited to five per actor and organisation
per minute. User-entered values, including replacements, remain write-only.
Changing `POSTGRES_PASSWORD` does not rotate an existing database's password;
change the password inside PostgreSQL and update its consumers explicitly.
SeaweedFS provides one private S3 endpoint and one access/secret key pair that
can create buckets and manage all objects in that instance. Clients use
path-style addressing and region `us-east-1`; create the bucket explicitly.

Native SeaweedFS APIs listen only on container loopback. Grund forwards the
declared S3 port 8333 to its private service address; auxiliary HTTP/gRPC APIs
are not forwarded.

The former `minio` template key is removed, with no alias or automatic data
conversion. Existing apps using their own MinIO image are unchanged.

### App volumes on your own machines

An app with a volume runs as one copy, pinned to the machine holding its
directory. A release stops that copy before starting the next; an offline
machine makes the app wait rather than writing somewhere else. Volumes are
available on your own machines. Declare named mounts in `grund.yaml`:

```yaml
apps:
  photos:
    image: example/photos:1
    volumes:
      data:
        path: /data
        backup: daily
      media:
        path: /var/media
        source: /srv/photos
```

With no `source`, the agent makes an app-owned directory in its data directory.
It survives releases and agent restarts. Deleting its volume or app stops use
immediately; the owner can restore the same identity and data before the
configured purge deadline (seven days by default; `GRUND_VOLUME_DELETE_WINDOW`
in hours). Deleted apps remain visible to owners on Apps. After the deadline,
grund requests physical erasure; an offline machine may not acknowledge it
until it reconnects. Use `grund app deleted` and `grund app restore
photos`, or `grund volume undelete photos data` for an individually
deleted volume. An existing `source` binds a customer-owned host directory,
only if the machine owner's local agent policy allows it. grund never erases
that host directory. Storage uses the host filesystem and its existing
permissions and encryption; there is no volume size quota. Keep independent
backups of the machine.

Replacing a managed volume directory is refused, even when its name is
unchanged. A Fleet guest upgrade can carry existing directories only with
Fleet's private, boot- and placement-bound carry attestation. Before any
workload or storage worker starts, the agent verifies every existing owner,
directory identity and complete content digest, then durably consumes the
handoff once. Interrupted consumption resumes only the identical recorded
transition. This is not an operator rebind command or permission to adopt
unregistered directories; ordinary machines without a handoff keep the same
ownership guards.

Creating another app with the same name during recovery is refused with
`name_reserved_for_restore`. The API, dashboard and CLI messages show the
recorded dates in UTC, for example `15 Oct 2026 19:04:03 UTC`. The API's
`ErrorReason.deleted_at` and `ErrorReason.purge_after` retain exact timestamps
as protobuf Timestamps (RFC 3339 in JSON). A live app
with that name still gives `name_taken`; another organisation can use the same
name.

An organisation owner or admin can end recovery early for a volume already
pending deletion, including one on a deleted app, with `grund volume purge
photos data --reason 'owned synthetic app cleanup' --yes` (or ConnectRPC
`PurgeVolumeNow` with its current `expectedVersion`). This irreversible request
records the actor, reason and time and starts the same physical-erasure workflow
as deadline expiry. `deleting` is not proof the disk is gone: the volume leaves
the listing only after the machine or hosted storage backend confirms erasure.
Members cannot purge, and unrelated apps or organisations cannot select a
volume. The seven-day default remains unchanged for all other volumes.
Use `--dry-run` to preview the exact scoped purge request and audit reason
without erasing data or sending `PurgeVolumeNow`; omit it and confirm (or pass
`--yes`) only when the preview names the intended volume.

Every ancestor of an existing host directory must be root-owned and not
writable by non-root users; a user-writable home directory cannot be a source.
The source directory itself keeps its existing owner and permissions. This
prevents replacing its path after the agent checks it but before it is mounted.

`backup: daily` only requests backups; it does not protect data until an owner
configures an HTTPS S3-compatible destination and a verified recovery point
appears in Settings → Volumes. The agent encrypts backups with restic; the
destination credentials and repository password are sealed in grund, and the
repository password can be exported for independent recovery. Restore creates
a *new* managed volume on a chosen own machine, never overwriting the source.
Use `grund volume list photos`, `grund volume show photos data`,
`grund volume backups photos data status`, `grund volume backups photos data
points`, or `grund volume restore --help`. On deletion grund retains its
backup credentials and point catalog until the purge deadline so a restored
app can resume backup; it removes them after purge, not the external S3 data.
Remove obsolete S3 data yourself. The backup does not include grund's own
PostgreSQL or data volumes (see Self-hosting).

### Hosted block volumes (operator-enabled build)

An instance with a hosted storage backend accepts a fixed block size in GiB
instead of an own-machine directory or host path:

```yaml
apps:
  photos:
    image: example/photos:1
    copies: 1
    volumes:
      data:
        path: /data
        size_gib: 200
        backup: daily
```

One app may use up to four hosted drives, all on one eligible machine; do not
mix block and own-machine mounts or combine `size_gib` with `source`. The
generic public server includes this file/API contract but **not** a hosted
storage backend: it rejects hosted creation rather than mounting an empty
directory. On an operator-enabled instance, signed mounts require a fresh,
exact host acknowledgement for that volume, machine lease and drive slot.
The app waits when the acknowledgement or checked ext4 device is missing.
Host-local bytes survive releases and a fenced lease-end detach, but moving
to a different physical host requires a paused data-volume migration or an
explicit restore into a new volume from a completed snapshot. Losing an
unbacked-up host loses its data; `backup: daily` is a request, not a
successful recovery point. Hosted provider snapshots do not use the
customer's own-machine S3 destination.

Fresh hosted filesystems carry a provision-time `GRUND-FRESH-v1` ext4 label.
Before the first app starts, its agent assigns the root to the image's numeric
user and group with mode `0700`, then clears that label. Only an empty root
or one containing just an empty `lost+found` can be initialized. Populated
volumes and unmanaged host paths keep their owners and permissions; an
unmarked volume that the image cannot access is refused, not chowned.

### Other app placement

For apps without volumes, copies spread over machines, one per machine first;
a copy on a machine that stays unreachable for 2 minutes (`reschedule_after`)
starts on another. On the Machines page, owners and admins label machines
(`zone=a`, `disk=ssd`) and take one out of service before maintenance: its
copies move, each started and ready elsewhere before it stops. An app's
`placement` picks machines by label and kind, and spreads over a label's
values before machines:

```yaml
    placement:
      labels: {disk: ssd}
      spread_by: zone
```

A copy on a machine that no longer matches moves the same way. One with
nowhere to go keeps running, and the app says what it waits for
("Waiting for a machine labelled disk=ssd.").

`Deploy` answers with the new release once its image is resolved to a
digest; the rollout then runs on its own. `GetApp` shows it
(`app.rollout.state` is `ROLLOUT_STATE_SUCCEEDED` or `ROLLOUT_STATE_FAILED`).
An error answers with a non-2xx status and a JSON body whose `code` says
why (`unauthenticated`, `not_found`, `invalid_argument`,
`failed_precondition`), so `--fail-with-body` fails the job.

What a token can do:
- It acts as the account that made it, in its own organisation only: any
  other organisation is `not_found`. It never does more than that account's
  role allows today, so a member's token can read apps but not deploy, and
  leaving the organisation leaves the token powerless.
- Its scope is chosen when it is made. `deploy` (the default) may call
  `CreateApp`, `GetApp`, `ListApps`, `Deploy`, `ListReleases`, `Rollback`,
  `Scale`, `ConfigureApp`, `SetSecret` and explicit app-image checks/updates.
  `full` may also change stacks, delete apps and manage machines, custom domains,
  members, invitations and registry logins. Stack changes need a full organisation
  token, with one exception: a deploy token whose `--apps` list covers every
  current backing app, plus removed apps still live or retaining replicas or volumes,
  of an existing stack may redeploy that stack (a release bot's grant). A removed,
  deleted app with no replicas or retained volumes no longer needs coverage; re-adding
  it still does. It cannot create stacks, add or remove services, set
  launch secrets or refresh templates. App-limited tokens can read a stack only
  when their allowlist covers those backing apps; organisation-wide deploy tokens
  read every stack but change none. `release`, made only by an owner or admin
  (`grund forest connect --org <org> --env <env>` makes one and prints the
  `forest destination create` command that holds it), may only call
  `PreviewStack`, `DeployStack`, `GetStack`, `ListStacks` and
  `GetCurrentToken`: it creates and updates stacks, adds services and confirms
  removals, and names secrets in the stack file, but never sends secret values,
  deletes, restarts or rolls back stacks, or reaches apps, volumes, members,
  machines, domains or billing. No scope reaches the account, sessions,
  tokens, or creating, renaming and deleting organisations: those get
  `permission_denied`.
- A `DeployStack` carrying `owner` (Forest organisation, project, destination,
  release, commit) is a declarative release: it creates a missing stack in the
  token's organisation (`no eligible machine in org <org>` creates nothing),
  updates it otherwise, replays the same `forest:<destination>:<intent>` key,
  and changes nothing when the stored file is the same. The first release
  records the owner, adopting a hand-made stack unchanged; another owner, or an
  artifact `organisation` other than the token's, is `permission_denied`.
  Dashboard edits stay allowed; the next release overwrites them, and the
  stack pages, editor and `grund stack list` mark the stack as managed.
- Pruning, as Flux `prune: true`. After a release, `PruneStacks` with the
  destination's full inventory (`stacks`) deletes the stacks that owner
  holds and the list no longer names; an empty inventory is refused, and a
  release token prunes only stacks it owns. A stack released with
  `owner.prune: false` is kept. `grund stack prune --owner <project>
  --destination <d>` (owners and admins) deletes every stack of an owner.
  A pruned stack's services that have volumes are kept as orphans, with no
  purge deadline, until an owner runs `grund stack purge-orphan <stack>`.
  The stack itself is kept without a deadline too: a later release of it by
  the same owner recreates it and reattaches those volumes. A manual
  `stack delete` keeps the volume delete window and needs `stack restore`.
- A release removes the services its file omits, except one whose current
  definition says `prune: false`, which is kept as it is. A removed service
  of a managed stack that has volumes stops, and its volumes stay, shown as
  orphaned in `stack status` and on the stack page, until an owner runs
  `grund stack purge-orphan <stack> <service>`; a release that adds the
  service back reattaches them.
- It expires after 7, 30, 90 or 365 days, chosen when it is made. Owners and
  admins see and revoke every token of the organisation, members their own.
  A revoked or expired token is `unauthenticated` from the next call.
- An organisation holds at most 100 live tokens.

### Private images

Under Organisation, Registries, an owner or admin saves a login for a
registry host (`ghcr.io`, `registry.gitlab.com`, `docker.io` for Docker
Hub, `registry.example.com:5000`): a username and a password or, better, a
token that can only read packages. Then every image on that host is
resolved and pulled with it: grund uses it to turn the tag into a digest
when you deploy, and a machine is handed it, over its signed control link,
only to pull the image of one of your apps placed on it. The password is
stored sealed, is never shown again, and is never written into a release,
an event, a machine's desired state or a log. Saving a host again replaces
its login; removing it makes pulls from that host anonymous again. An
organisation holds logins for at most 20 hosts. Without a login, a private
image is refused when you deploy, with a message that names the host.

### Organisation secrets

An owner or admin stores secrets once for the whole organisation, under
Organisation, Secrets, or with `grund secret set NAME --org ORG` (the value
on stdin or `--from-file PATH`, never an argument). A stack service's
`secrets: {VAR: name}` takes its backing app's own secret of that name
first, else the organisation's, so a new stack needs no launch values for
them; a name neither has is refused before anything is created. Each
release pins the version it took; setting a new value adds a version that
the next release pins, and a rollback takes the newest. Members list names,
versions and who set them; nobody reads a value back. A secret a live
release uses can be neither renamed nor deleted, and `grund secret prune`
keeps its pinned versions. Sets, renames, deletions, prunes and references
are audited without values.

Values are envelope-encrypted: a data key per version, wrapped by a
key-encryption key derived from the instance key (`GRUND_SECRET_KEY` or
`GRUND_SECRET_KEY_FILE`), the key that already seals app secrets, so there is
nothing new to configure and the database never holds it. Each row records
the fingerprint of the key that wrapped it; under a different instance key it
refuses to open rather than reading garbage.

## Layout

```
crates/grund/          the binary; tests/accepttest/ (the contract over the wire)
crates/grund-server/   the control plane: config, services, pages, API, background work
crates/grund-server/templates/  compiled .html.sedge pages and components, and .txt.sedge mail
crates/grund-store/    PostgreSQL: migrations, event-sourced write paths, read models
crates/grund-domain/   aggregates, events and pure decisions; no I/O
crates/grund-config/   shared grund.yaml, YAML and validated values; no event store or server runtime
crates/grund-crypto/   shared TLS crypto provider and client config; no listeners or certificate generation
crates/grund-descriptors/  API descriptors and the shared proto file list (needs protoc)
crates/grund-proto/    typed messages and services generated from those descriptors
ee/grund-ee/           the commercial features, plugged in through one Extension seam (--features ee)
tools/comment-policy/  the CI check that Rust comments are docs on public items only
compose.yaml           the self-hosted instance
compose.dev.yaml       development and test infrastructure on fixed local ports
Dockerfile             builds the image from source (compose); Dockerfile.prebuilt packages CI's binary
check.sh               the static binary in a read-only scratch container, against the accepttests
```

The design documents, threat model and agent notes live in
[grund/grund-docs](https://git.kjuulh.io/grund/grund-docs) (private).

Pages and mail compile from typed Sedge templates at build time; page models and
form errors are Rust values. There is no runtime template loader. Changing a
template rebuilds `grund-server`.

Signed-in pages move between each other without a full reload: sedx (in the
sedge repository) fetches the next page and morphs it in, keeping the sidebar,
focus and typed input. Every page is still a complete page without JavaScript.

## Develop and verify

```bash
docker compose -f compose.dev.yaml up -d      # PostgreSQL, NATS, Mailpit on fixed local ports
cargo run -p grund -- serve --database-url postgres://grund:grund@127.0.0.1:55410/grund --dev-mode true

cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run -q -p comment-policy
cargo test --workspace --locked               # unit, store (real PostgreSQL) and accepttests
./check.sh                                    # plus the accepttests against the scratch image
```

The accepttests spawn the real binary against real PostgreSQL, NATS and
Mailpit. Point them at a running instance with `GRUND_ACCEPT_URL` (and
`GRUND_ACCEPT_MAILPIT_URL` for the flows that read mail).

## Releases

Tags on the `v0.0.0-alpha.N` line publish alpha prereleases. The tag workflow
waits for the normal CI gates, checks static amd64/arm64 full binaries and
standalone clients, runs the arm64 commands under QEMU, and exercises the final
amd64 full binary against real PostgreSQL and NATS before packaging those bytes
into a multiarch image. The runtime check also verifies that `grund auth status`
rejects an invalid credential through the live API. Extra architecture and
standalone-client builds run one at a time after the normal gates and native
runtime check succeed.
A green pull-request pipeline does not exercise these tag-only builds.
It publishes the immutable generic package at
`https://git.kjuulh.io/api/packages/grund/generic/grund/<tag>/`
(`grund-linux-amd64`, `grund-linux-arm64`, `grund-cli-linux-amd64`,
`grund-cli-linux-arm64`, `SHA256SUMS`, `compose.yaml`, `agent-install.sh`,
the source `release.txt`, and `image-digest.txt`). The `grund-cli-linux-<arch>`
downloads contain only the client; server and agent commands use the full binary.
Existing package files and image tags have to match; a conflict never
overwrites a release. The public Gitea release is created last, and is what
the installer's release list resolves. There is no mutable `latest` package
or image.

`v0.0.0-alpha.1` and `v0.0.0-alpha.2` are unpublished tags. The first exposed
an annotated-tag identity mismatch; the second stopped at a missing Git
dependency in its clean runtime check. Neither published binaries or a
Gitea release. Release attribution peels annotated tags to the source
commit; `tools/test-release.py` covers it and refuses a different checkout.

Pushes to `main` still publish the commit-addressed amd64 image and machine
artifacts at `main-<commit>`. Neither a release tag nor this public
repository's CI deploys a hosted instance.
