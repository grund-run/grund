role=${POSTGRES_USER:-postgres}
password_file="$stash/password.sha256"
if [ -s "$PGDATA/PG_VERSION" ] && [ -n "${POSTGRES_PASSWORD:-}" ]; then
    wanted=$(printf %s "$POSTGRES_PASSWORD" | sha256sum | cut -d' ' -f1)
    if [ "$(cat "$password_file" 2>/dev/null)" != "$wanted" ]; then
        work="$stash/password"
        rm -rf "$work"
        mkdir -m 0700 "$work"
        printf 'local all all trust\n' > "$work/hba"
        chown postgres:postgres "$work" "$work/hba"
        rm -f "$PGDATA/postmaster.pid"
        gosu postgres pg_ctl -D "$PGDATA" -l "$work/log" -w -t 3600 start \
            -o "-c listen_addresses= -c unix_socket_directories=$work -c hba_file=$work/hba -c wal_level=logical" >/dev/null ||
            { cat "$work/log" >&2; fail "PostgreSQL did not start to set the $role role's password"; }
        reset=0
        gosu postgres psql -h "$work" -U "$role" -d postgres -XAtq -v ON_ERROR_STOP=1 -v role="$role" <<'SQL' && reset=1
\getenv password POSTGRES_PASSWORD
ALTER ROLE :"role" WITH PASSWORD :'password';
SQL
        gosu postgres pg_ctl -D "$PGDATA" -m fast -w -t 3600 stop >/dev/null
        rm -rf "$work"
        if [ "$reset" = 1 ]; then
            printf '%s\n' "$wanted" > "$password_file"
            log "set the $role role's password to this service's secret: the data directory was made with another one (a copy, a restore or a rotated secret)"
        else
            log "WARNING: could not set the $role role's password to this service's secret; clients using it cannot sign in"
        fi
    fi
fi
