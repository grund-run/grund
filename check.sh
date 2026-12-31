#!/usr/bin/env bash
# Verify grund exactly as it ships: the static musl binary built in the CI
# image, packaged by Dockerfile.prebuilt into a read-only scratch container,
# asserted with the same accepttests (crates/grund/tests/accepttest) CI runs.
#
# Needs docker, and the development infrastructure (compose.dev.yaml), which
# this script starts. A script because it is docker orchestration; every
# assertion lives in the Rust accepttests.
set -euo pipefail
umask 022
cd "$(dirname "$0")"

img=grund:check
name=grund-check
port=${PORT:-8497}
rust_image=rust:1.98.1-alpine3.24
db=

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  if [ -n "$db" ]; then
    docker compose -f compose.dev.yaml exec -T postgres psql -U grund -d postgres \
      -c "DROP DATABASE \"$db\" WITH (FORCE)" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "infrastructure (compose.dev.yaml)"
docker compose -f compose.dev.yaml up -d --wait >/dev/null
network=grund-dev_default
echo "  ok   postgres, nats, mailpit"

echo "cargo (host)"
cargo fmt --all --check
cargo run --locked -q -p comment-policy
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
echo "  ok   fmt, comment policy, clippy and tests"

echo "static binary ($rust_image, as CI builds it)"
# Forward the host's job limit into Alpine; Docker does not inherit it and a
# release build otherwise exceeds the development machine's memory.
docker run --rm -v "$PWD":/src -w /src \
  -v grund-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/src/target/musl -e OWNER="$(id -u):$(id -g)" \
  -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
  "$rust_image" sh -c 'apk add --no-cache -q musl-dev binutils protobuf-dev ca-certificates \
    && cargo build --locked --release -p grund; status=$?; chown -R "$OWNER" target/musl; [ $status -eq 0 ] \
    && ! readelf -d target/musl/release/grund | grep -q NEEDED \
    && cp /etc/ssl/certs/ca-certificates.crt target/musl/ca-certificates.crt && chown "$OWNER" target/musl/ca-certificates.crt'
mkdir -p .image/var/lib/grund .image/links && ln -sfn grund .image/links/grund-server
cp target/musl/release/grund .image/grund
cp target/musl/ca-certificates.crt .image/ca-certificates.crt
echo "  ok   statically linked ($(du -h .image/grund | cut -f1))"

echo "image"
docker build -q -f Dockerfile.prebuilt -t "$img" .image >/dev/null
echo "  ok   scratch image builds ($(docker images "$img" --format '{{.Size}}'))"

cleanup
# The hosted-style container starts on a fresh database each run: setup-link
# can claim its first owner without touching a developer's own accounts.
db="grund_check_$(openssl rand -hex 6)"
docker compose -f compose.dev.yaml exec -T postgres psql -U grund -d postgres \
  -c "CREATE DATABASE \"$db\"" >/dev/null
echo "runtime (read-only, as deployed)"
docker run -d --name "$name" --read-only --cap-drop ALL --network "$network" \
  -p "127.0.0.1:$port:8080" \
  -e GRUND_PUBLIC_URL="http://127.0.0.1:$port" \
  -e DATABASE_URL="postgres://grund:grund@postgres:5432/$db" \
  -e GRUND_SECRET_KEY="$(openssl rand -hex 32)" \
  -e GRUND_NATS_URL=nats://nats:4222 \
  -e GRUND_SMTP_URL=smtp://mailpit:1025 \
  -e GRUND_WORK_POLL_INTERVAL=1 -e GRUND_HEALTH_INTERVAL=1 \
  -e GRUND_LOGIN_ATTEMPTS_PER_ADDRESS=0 -e GRUND_MAIL_REQUESTS_PER_ADDRESS=0 \
  -e GRUND_ENROLL_ATTEMPTS_PER_ADDRESS=0 \
  -e GRUND_SIGNUP_MIN_FILL_SECONDS=0 -e GRUND_SIGNUPS_PER_DAY=0 -e GRUND_SIGNUP_MAILS_PER_DAY=0 \
  -e GRUND_ORGANISATIONS=multi \
  "$img" >/dev/null
GRUND_ACCEPT_URL="http://127.0.0.1:$port" ./accept-bootstrap.sh docker exec "$name" /grund
docker exec "$name" /grund-server probe --address 127.0.0.1:8080
echo "  ok   /grund-server runs the instance's commands"
# The timing test alone after the rest, as CI runs it (.woodpecker/ci.yaml).
timing_test=accepttest::login::an_unknown_account_and_a_wrong_password_get_the_same_answer_in_the_same_time
if ! { GRUND_ACCEPT_URL="http://127.0.0.1:$port" GRUND_ACCEPT_MAILPIT_URL=http://127.0.0.1:58410 \
    cargo test --locked -p grund --test tests -- --skip "$timing_test" \
  && GRUND_ACCEPT_URL="http://127.0.0.1:$port" GRUND_ACCEPT_MAILPIT_URL=http://127.0.0.1:58410 \
    cargo test --locked -p grund --test tests -- --exact "$timing_test"; }; then
  docker logs "$name"
  exit 1
fi

echo
echo "all checks passed"
