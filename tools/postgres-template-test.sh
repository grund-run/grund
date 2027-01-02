#!/bin/sh
# Runs the catalogue PostgreSQL start scripts as the template runs them, as
# root in the pinned PostgreSQL 18 image (CI step postgres-template), on a
# fresh data directory: default, logical replication on with a slot, off
# again with the slot kept, then off after the slot is dropped.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
app=${POSTGRES_TEMPLATE_DIR:-$here/../crates/grund-domain/src/app}
work=$(mktemp -d)
script="$work/start.sh"
{ cat "$app/postgres-start.sh"; printf 'eval "$GRUND_POSTGRES_SERVE"\n'; } > "$script"
# The template's own PGDATA, not the image's (postgres:18 sets its own).
export POSTGRES_USER=grund POSTGRES_DB=grund PGDATA=${GRUND_TEST_PGDATA:-/var/lib/postgresql/data/pgdata}
export POSTGRES_PASSWORD=template-test PGPASSWORD=template-test PGCONNECT_TIMEOUT=2
mkdir -p "$(dirname "$PGDATA")"
GRUND_POSTGRES_SERVE=$(cat "$app/postgres-serve.sh")
export GRUND_POSTGRES_SERVE
pid=

fail() { printf 'FAIL: %s\n' "$*" >&2; [ ! -f "$work/log" ] || cat "$work/log" >&2; exit 1; }
q() { psql -X -w -v ON_ERROR_STOP=1 -At -h 127.0.0.1 -U grund -d grund -c "$1"; }
expect() { got=$(q "$1") || fail "$1"; [ "$got" = "$2" ] || fail "$1: expected '$2', got '$got'"; }

start() {
    if [ "$1" = on ]; then
        export GRUND_POSTGRES_LOGICAL_REPLICATION=on
    else
        unset GRUND_POSTGRES_LOGICAL_REPLICATION
    fi
    /bin/sh -ec "$(cat "$script")" > "$work/log" 2>&1 &
    pid=$!
    tries=0
    until pg_isready -q -h 127.0.0.1 -t 1; do
        kill -0 "$pid" 2>/dev/null || fail "PostgreSQL exited during start ($1)"
        tries=$((tries + 1))
        [ "$tries" -lt 240 ] || fail "PostgreSQL did not listen ($1)"
        sleep 0.25
    done
}

stop() {
    kill -INT "$pid"
    wait "$pid" || true
}

start off
expect "SHOW wal_level" replica
q "SELECT pg_create_logical_replication_slot('x', 'pgoutput')" 2>/dev/null &&
    fail "a database without the option created a logical slot"
q "CREATE TABLE orders (id int PRIMARY KEY); ALTER ROLE grund NOREPLICATION" >/dev/null
stop
echo "ok   default: wal_level=replica, logical slots refused"

start on
expect "SELECT string_agg(name || '=' || setting, ',' ORDER BY name) FROM pg_settings WHERE name IN ('wal_level', 'max_replication_slots', 'max_wal_senders', 'max_slot_wal_keep_size')" \
    "max_replication_slots=10,max_slot_wal_keep_size=2048,max_wal_senders=10,wal_level=logical"
expect "SELECT rolreplication FROM pg_roles WHERE rolname = current_user" t
q "CREATE PUBLICATION mire FOR TABLE orders" >/dev/null
expect "SELECT slot_name FROM pg_create_logical_replication_slot('mire_sagas', 'pgoutput')" mire_sagas
q "INSERT INTO orders VALUES (1)" >/dev/null
changes=$(q "SELECT count(*) FROM pg_logical_slot_peek_binary_changes('mire_sagas', NULL, NULL, 'proto_version', '1', 'publication_names', 'mire')")
[ "$changes" -gt 0 ] || fail "the slot decoded no changes"
stop
echo "ok   on: wal_level=logical, role granted, publication and slot created"

start off
grep -q "WARNING: logical replication is off, but replication slots exist: mire_sagas" "$work/log" ||
    fail "no warning naming the kept slot"
expect "SHOW wal_level" logical
expect "SELECT slot_name FROM pg_replication_slots" mire_sagas
q "SELECT pg_drop_replication_slot('mire_sagas')" >/dev/null
stop
echo "ok   off with a slot: started, kept wal_level=logical, warned"

start off
expect "SHOW wal_level" replica
! grep -q WARNING "$work/log" || fail "warned without slots"
stop
echo "ok   off after dropping the slot: wal_level=replica"

# A service on a scratch copy: its serve step starts with the password step,
# and its secret differs from the one the cluster was made with.
GRUND_POSTGRES_SERVE=$(cat "$app/postgres-password.sh" "$app/postgres-serve.sh")
export POSTGRES_PASSWORD=copied-secret PGPASSWORD=copied-secret
start off
grep -q "set the grund role's password to this service's secret" "$work/log" ||
    fail "a copy made with another password kept it"
expect "SELECT count(*) FROM orders" 1
stop
start off
! grep -q "role's password" "$work/log" || fail "reset the password again on a restart"
PGPASSWORD=template-test q "SELECT 1" >/dev/null 2>&1 && fail "the old password still signs in"
stop
echo "ok   a copy made with another password: reset once to the service's secret"
rm -rf "$work"
