#!/bin/sh
set -eu

# The native CI build stages the amd64 artifact once for all tag gates.
# ARM has its own target directory and read-only cache; the library producer
# never stages a binary or release payload.
[ "$#" -eq 1 ] || { echo "usage: release-build.sh {arm64|cli-arm64|cache-arm64}" >&2; exit 2; }
mode="$1"
case "$mode" in arm64|cli-arm64|cache-arm64) ;; *) echo "unknown release build: $mode" >&2; exit 2;; esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
export GRUND_REVISION="$(git rev-parse "${CI_COMMIT_SHA}^{commit}")"
if [ "$mode" = cache-arm64 ]; then
    case "${CI_PIPELINE_EVENT:-}" in
        push|manual) ;;
        *) echo "cache production requires a push or manual event" >&2; exit 1;;
    esac
    [ -z "${CI_COMMIT_TAG:-}" ] && [ "$(git rev-parse HEAD)" = "$GRUND_REVISION" ] \
        || { echo "cache production requires an untagged matching checkout" >&2; exit 1; }
else
    python3 tools/release.py prepare
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/scratch/tag-release/target-$mode}"
export CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0
export RUSTC_WRAPPER=sccache SCCACHE_DIR="${SCCACHE_DIR:-$HOME/.cache/sccache}"
export SCCACHE_CACHE_SIZE="${SCCACHE_CACHE_SIZE:-2G}"
export RUSTUP_TOOLCHAIN=1.98.1-x86_64-unknown-linux-musl
export GRUND_VERSION="${CI_COMMIT_TAG:-}"
# A rerun reproduces the same immutable package, including attribution.
export GRUND_BUILD_TIME="$(git show -s --format=%cI "$GRUND_REVISION")"

# cli-arm64 runs beside arm64: its own tooling directory, so the two never
# download or unpack zig into the same place at once.
tooling="${GRUND_RELEASE_TOOLING:-$root/scratch/tag-release/tooling}"
mkdir -p "$tooling"
# Cargo build scripts and sccache's compiler probe run outside the repo root.
# Resolve the cli-arm64 override before adding tooling to PATH.
tooling=$(CDPATH= cd -- "$tooling" && pwd)
if [ ! -f "$tooling/zig.tar.xz" ]; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz \
        -o "$tooling/zig.tar.xz"
fi
printf '%s  %s\n' d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea \
    "$tooling/zig.tar.xz" | sha256sum -c -
tar -xJf "$tooling/zig.tar.xz" -C "$tooling"
export PATH="$tooling/zig-linux-x86_64-0.13.0:$tooling/cargo/bin:$PATH"
host=$(rustc -vV | sed -n 's/^host: //p')
if ! "$tooling/cargo/bin/cargo-zigbuild" --version 2>/dev/null | grep -qx 'cargo-zigbuild 0.22.1'; then
    # Reuse the installed tool, not its otherwise unbounded build directory.
    CARGO_TARGET_DIR="$tooling.target" \
        cargo install --locked --target "$host" --version 0.22.1 --root "$tooling/cargo" cargo-zigbuild
    rm -rf "$tooling.target"
fi
rustup target add aarch64-unknown-linux-musl
# Mire links OpenSSL unconditionally: take Alpine's signed aarch64 static build.
sysroot="$root/scratch/tag-release/sysroot-$mode"
rm -rf "$sysroot"
apk add --quiet --root "$sysroot" --arch aarch64 --initdb --no-scripts \
    --keys-dir /usr/share/apk/keys/aarch64 --repositories-file /etc/apk/repositories \
    openssl-dev openssl-libs-static
export AARCH64_UNKNOWN_LINUX_MUSL_OPENSSL_DIR="$sysroot/usr" OPENSSL_STATIC=1
# Rust's linker retains Cortex-A53's erratum fix, absent in Zig's driver.
linker="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
test -x "$linker"
if [ "$mode" = cli-arm64 ]; then
    # The client alone, beside the full binary: its own target directory, as
    # both are named grund.
    RUSTFLAGS="-C linker=$linker" cargo zigbuild --locked --release -p grund-cli --features standalone --bin grund --target aarch64-unknown-linux-musl
    cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/grund" scratch/tag-release/dist/grund-cli-linux-arm64
    python3 tools/release.py verify-cli-arm64
elif [ "$mode" = cache-arm64 ]; then
    # Seed reusable dependencies without building the final application binary.
    RUSTFLAGS="-C linker=$linker" cargo zigbuild --locked --release -p grund --lib --target aarch64-unknown-linux-musl
else
    RUSTFLAGS="-C linker=$linker" cargo zigbuild --locked --release -p grund --bin grund --target aarch64-unknown-linux-musl
    cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/grund" scratch/tag-release/dist/grund-linux-arm64
    python3 tools/release.py verify-arm64
fi
