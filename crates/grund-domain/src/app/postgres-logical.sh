keep=${GRUND_POSTGRES_MAX_SLOT_WAL_KEEP_SIZE:-2048}
case $keep in
    '' | *[!0-9]*) fail "GRUND_POSTGRES_MAX_SLOT_WAL_KEEP_SIZE must be a whole number of MiB" ;;
esac
role=${POSTGRES_USER:-postgres}
if [ -s "$PGDATA/PG_VERSION" ] && [ "$(cat "$stash/logical.role" 2>/dev/null)" != "$role" ]; then
    work="$stash/logical"
    rm -rf "$work"
    install -d -o postgres -g postgres -m 0700 "$work"
    printf 'local all all trust\n' > "$work/hba"
    chown postgres:postgres "$work/hba"
    rm -f "$PGDATA/postmaster.pid"
    gosu postgres pg_ctl -D "$PGDATA" -l "$work/log" -w -t 3600 start \
        -o "-c listen_addresses= -c unix_socket_directories=$work -c hba_file=$work/hba" >/dev/null ||
        { cat "$work/log" >&2; fail "PostgreSQL did not start to grant logical replication"; }
    granted=0
    gosu postgres psql -h "$work" -U "$role" -d postgres -XAtq -v ON_ERROR_STOP=1 \
        -v role="$role" -v db="${POSTGRES_DB:-$role}" <<'SQL' && granted=1
ALTER ROLE :"role" WITH REPLICATION;
GRANT CREATE ON DATABASE :"db" TO :"role";
SQL
    gosu postgres pg_ctl -D "$PGDATA" -m fast -w -t 3600 stop >/dev/null
    [ "$granted" = 1 ] || fail "could not grant $role REPLICATION for logical replication"
    printf '%s\n' "$role" > "$stash/logical.role"
    rm -rf "$work"
    log "granted $role REPLICATION and CREATE on its database for logical replication"
fi
exec /usr/local/bin/docker-entrypoint.sh postgres -c 'listen_addresses=*' \
    -c wal_level=logical -c max_replication_slots=10 -c max_wal_senders=10 \
    -c "max_slot_wal_keep_size=${keep}MB"
