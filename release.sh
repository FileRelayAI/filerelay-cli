#!/bin/sh
# Build the CLI release archives and SHA256SUMS from the current checkout. Publishes nothing.
# Needs a macOS host with both Apple rustup targets, plus Docker for Linux and Windows.
# Every archive carries the MIT license and third-party notices for linked code.
# Usage: ./release.sh [OUTPUT_DIR]   (default: dist)
set -eu

root=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${1:-$root/dist}"
out=$(cd "${1:-$root/dist}" && pwd)
cd "$root"
toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
work=$root/target/release-assets
rm -rf "$work/stage"
rm -f "$out"/filerelay-*.tar.gz "$out"/filerelay-*.zip "$out/SHA256SUMS" "$out/BUILD-INFO"

# Cargo.lock crates first, so an unreviewed license stops the run before the builds.
cargo install cargo-about --locked --version 0.9.3 --features cli --root "$work/tools"
notices=$work/THIRD-PARTY-NOTICES.txt
# cargo-about only warns, and exits 0, when a license file no longer matches about.toml.
about_log=$work/cargo-about.log
"$work/tools/bin/cargo-about" generate --locked --fail about.hbs -o "$notices" 2>"$about_log" || { cat "$about_log" >&2; exit 1; }
cat "$about_log" >&2
if grep -q 'failed to validate' "$about_log"; then
  echo 'A license file pinned in about.toml changed. Review it before releasing.' >&2
  exit 1
fi

section() { # title file
  printf '\n================================================================================\n%s\n================================================================================\n\n' "$1" >> "$notices"
  cat "$2" >> "$notices"
}

stage() { # target binary-path file-name
  mkdir -p "$work/stage/$1"
  cp "$2" "$work/stage/$1/$3"
  chmod 755 "$work/stage/$1/$3"
}

# Fixed ownership and no macOS metadata, so the builder's account is not published.
archive() { # target
  cp LICENSE "$notices" "$rust_std" "$work/stage/$1/"
  COPYFILE_DISABLE=1 tar --no-xattrs --uid 0 --gid 0 --uname root --gname root \
    -czf "$out/filerelay-$1.tar.gz" -C "$work/stage/$1" filerelay LICENSE "${notices##*/}" "${rust_std##*/}"
}

# Remap the builder's home directory out of panic messages and C __FILE__ strings.
for target in aarch64-apple-darwin x86_64-apple-darwin; do
  RUSTFLAGS="--remap-path-prefix=$HOME=/build" CFLAGS="-ffile-prefix-map=$HOME=/build" \
    CARGO_TARGET_DIR="$work/macos" cargo build --release --locked --target "$target"
  stage "$target" "$work/macos/$target/release/filerelay" filerelay
done

container() { # docker-platform image script
  docker run --rm --platform "$1" -v "$root:/src:ro" -v "$work/docker:/target" \
    -v "$work/docker/registry-${1#linux/}-${2##*-}:/usr/local/cargo/registry" -w /src \
    -e CARGO_TARGET_DIR=/target -e RUSTUP_TOOLCHAIN="$toolchain" "$2" sh -euc "$3"
}

# Native musl builds in Alpine; the other architecture runs under emulation.
for pair in aarch64:arm64 x86_64:amd64; do
  target=${pair%:*}-unknown-linux-musl
  container "linux/${pair#*:}" "rust:$toolchain-alpine" "
    apk add --no-cache build-base >/dev/null
    cargo build --release --locked --target $target
    binary=/target/$target/release/filerelay
    if readelf --program-headers \$binary | grep -q INTERP || readelf --dynamic \$binary | grep -q NEEDED; then
      echo 'Linux release binary must be statically linked.' >&2
      exit 1
    fi
  "
  stage "$target" "$work/docker/$target/release/filerelay" filerelay
done

target=x86_64-pc-windows-gnu
container linux/arm64 "rust:$toolchain-bookworm" "
  apt-get update >/dev/null
  apt-get install --no-install-recommends -y gcc-mingw-w64-x86-64 nasm cmake >/dev/null
  rustup target add $target
  cargo build --release --locked --target $target
  cp /usr/share/doc/mingw-w64-common/copyright /target/mingw-w64-copyright
"
stage "$target" "$work/docker/$target/release/filerelay.exe" filerelay.exe

# The runtimes linked into the binaries, which Cargo.lock does not list.
section 'musl C library (Linux binaries)' notices/musl-COPYRIGHT
section 'mingw-w64 runtime (Windows binary)' "$work/docker/mingw-w64-copyright"
rust_std=$work/THIRD-PARTY-NOTICES-rust-std.html
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$rust_std"

for built in "$work"/stage/*-apple-darwin "$work"/stage/*-linux-musl; do
  archive "${built##*/}"
done
cp LICENSE "$notices" "$rust_std" "$work/stage/$target/"
(cd "$work/stage/$target" && zip -q -X "$out/filerelay-$target.zip" filerelay.exe LICENSE "${notices##*/}" "${rust_std##*/}")

(cd "$out" && shasum -a 256 filerelay-*.tar.gz filerelay-*.zip > SHA256SUMS)
dirty=
[ -z "$(git -C "$root" status --porcelain -- .)" ] || dirty=' with uncommitted changes'
printf 'version %s\ncommit %s%s\nrust %s\n' \
  "$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)" "$(git -C "$root" rev-parse HEAD)" "$dirty" "$toolchain" > "$out/BUILD-INFO"
cat "$out/SHA256SUMS" "$out/BUILD-INFO"
