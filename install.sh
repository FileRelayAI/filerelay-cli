#!/bin/sh
set -eu

fail() {
  printf 'FileRelay install: %s\n' "$*" >&2
  exit 1
}

fetch() {
  if http_code=$(curl -fsSL -w '%{http_code}' -o "$2" "$1"); then
    return 0
  else
    curl_exit=$?
  fi
  if [ "$http_code" = 404 ]; then
    fail "Release file not found (HTTP 404): $1
The CLI may not be published yet, or FILERELAY_VERSION names a release that does not exist. Nothing was installed or changed.
Until then, use the dashboard, REST API or MCP server: https://www.filerelay.ai/developers"
  fi
  fail "Download failed (curl exit $curl_exit, HTTP $http_code): $1
Nothing was installed or changed. Run the installer again."
}

main() {
  case "$(uname -s)" in
    Darwin) os=apple-darwin ;;
    Linux) os=unknown-linux-musl ;;
    *) fail 'Supported platforms: macOS and Linux (Windows through WSL).' ;;
  esac
  case "$(uname -m)" in
    arm64|aarch64) arch=aarch64 ;;
    x86_64|amd64) arch=x86_64 ;;
    *) fail 'Supported architectures: arm64 and x86_64.' ;;
  esac

  command -v curl >/dev/null 2>&1 || fail 'curl is required.'
  if command -v sha256sum >/dev/null 2>&1; then
    checksum_tool=sha256sum
  elif command -v shasum >/dev/null 2>&1; then
    checksum_tool=shasum
  else
    fail 'sha256sum or shasum is required.'
  fi

  base_url=${FILERELAY_DOWNLOAD_BASE_URL:-https://github.com/FileRelayAI/filerelay-cli/releases}
  version=${FILERELAY_VERSION:-latest}
  case "$version" in
    latest) release_url=${base_url%/}/latest/download ;;
    *)
      case "$version" in
        cli-v*) tag=$version ;;
        *) tag=cli-v$version ;;
      esac
      case "$tag" in
        *[!a-zA-Z0-9._-]*) fail 'Invalid version pin.' ;;
      esac
      release_url=${base_url%/}/download/$tag
      ;;
  esac
  install_dir=${FILERELAY_INSTALL_DIR:-${HOME:?HOME or FILERELAY_INSTALL_DIR is required}/.local/bin}
  archive=filerelay-$arch-$os.tar.gz
  tmp_dir=$(mktemp -d)
  staged=
  trap 'rm -rf "$tmp_dir"; if [ -n "$staged" ]; then rm -f "$staged"; fi' 0
  trap 'exit 1' 1 2 3 15

  fetch "$release_url/$archive" "$tmp_dir/$archive"
  fetch "$release_url/SHA256SUMS" "$tmp_dir/SHA256SUMS"
  expected=$(awk -v archive="$archive" '$2 == archive { count++; hash=$1 } END { if (count == 1) print hash }' "$tmp_dir/SHA256SUMS")
  case "$expected" in
    ''|*[!a-fA-F0-9]*) fail 'Missing or invalid SHA-256 checksum.' ;;
  esac
  [ "${#expected}" -eq 64 ] || fail 'Invalid SHA-256 checksum.'
  if [ "$checksum_tool" = sha256sum ]; then
    actual=$(sha256sum "$tmp_dir/$archive" | awk '{ print $1 }')
  else
    actual=$(shasum -a 256 "$tmp_dir/$archive" | awk '{ print $1 }')
  fi
  expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
  [ "$actual" = "$expected" ] || fail 'SHA-256 checksum mismatch.'

  tar -xzf "$tmp_dir/$archive" -C "$tmp_dir" filerelay
  [ -f "$tmp_dir/filerelay" ] && [ ! -L "$tmp_dir/filerelay" ] || fail 'Archive has no regular filerelay binary.'
  mkdir -p "$install_dir"
  [ ! -d "$install_dir/filerelay" ] || fail 'Install destination is a directory.'
  staged=$(mktemp "$install_dir/.filerelay.XXXXXX")
  cp "$tmp_dir/filerelay" "$staged"
  chmod 755 "$staged"
  mv -f "$staged" "$install_dir/filerelay"
  staged=
  printf 'Installed FileRelay to %s/filerelay\n' "$install_dir"
  printf 'If needed, add it to your PATH: export PATH="%s:$PATH"\n' "$install_dir"
}

main
