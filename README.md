# FileRelay CLI

Send and receive files from the terminal with [FileRelay](https://www.filerelay.ai). Create upload requests, share expiring download links, review audit history and manage webhooks.

## Install

On macOS or Linux, including WSL:

```sh
curl -fsSL https://www.filerelay.ai/cli/install.sh | sh
```

This installs to `~/.local/bin`. Set `FILERELAY_INSTALL_DIR` or `FILERELAY_VERSION` on `sh` to change the directory or pin a release. For Windows, download the zip from [GitHub Releases](https://github.com/FileRelayAI/filerelay-cli/releases). The Windows build has not been tested on Windows, and the macOS binaries are not notarized.

## Build

Install [rustup](https://rustup.rs/). This checkout pins Rust 1.99.0 in [rust-toolchain.toml](rust-toolchain.toml). Build from the repository root.

```sh
cargo build --release --locked
./target/release/filerelay --help
```

To install the command on your Cargo PATH, run `cargo install --path . --locked`. On Windows, the local build produces `target\release\filerelay.exe`. The examples below assume `filerelay` is on your PATH.

## Log in

```sh
filerelay login
filerelay whoami
```

Login opens the FileRelay dashboard in your browser. Compare the short match code shown in the terminal and browser before approving the connection. The approved key is named for the device and can be revoked in FileRelay Settings.

For SSH sessions and containers, use `filerelay login --no-browser`, open the printed URL yourself, compare the match code, then paste the one-time approval code into the terminal.

The key belongs to the workspace you approve. Switching workspaces in the browser leaves the key unchanged. Credentials are scoped to the full server origin. The CLI uses the operating system credential store. If that store is unavailable, it warns and saves the credential in a private plaintext file under your home directory. Set `FILERELAY_CREDENTIAL_DIR` to choose a private, absolute file-storage path explicitly.

```sh
filerelay logout
```

Logout removes the local credential. If the credential was in the private file and the operating system store is unavailable, logout removes the file and says the store was not checked. Logout does not revoke the server key, so revoke the named key in FileRelay Settings when you want to disable it.

## Choose a server

The default server is `https://www.filerelay.ai`. Select another HTTPS origin with `--server` or `FILERELAY_SERVER`. Plain HTTP is accepted only for an explicit `127.0.0.1` port, for local tests.

```sh
filerelay --server https://files.example.com login
FILERELAY_SERVER=https://files.example.com filerelay whoami
```

## Commands

Use your own paths and the IDs returned by FileRelay. The examples show independent operations. The revoke and remove commands invalidate a package and unregister a webhook respectively.

```sh
# Create an upload request and inspect it
filerelay request create --expiry 604800 --max-files 10 --max-bytes 1073741824 --max-total-bytes 5368709120
filerelay request get 123

# Send files, inspect a package, make a download link and receive files
filerelay send invoice.pdf details.csv
filerelay package list
filerelay package get PKG-0001
filerelay package grant PKG-0001
filerelay package grant PKG-0001 1800
mkdir -p downloads
filerelay receive PKG-0001 --output ./downloads
filerelay receive https://www.filerelay.ai/d/GRANT_TOKEN --output ./downloads
filerelay audit PKG-0001
filerelay package revoke PKG-0001

# Manage webhook endpoints
mkdir private-secrets
chmod 700 private-secrets
filerelay webhook add https://hooks.example.com/filerelay --secret-file private-secrets/webhook.key
filerelay webhook list
filerelay webhook remove 123
```

`request create` prints JSON; the upload link is its `url` field. Receiving a download link needs no login, while receiving by package ID does.

The output directory for `receive` must already exist. Downloads do not overwrite existing files. Each file gets its real name only once it is complete. An interrupted download can leave a hidden `.filerelay-*.part` file, which is safe to delete. Unsafe names, reserved names, and case-insensitive duplicate names are refused.

`package grant` creates a bearer link that anyone holding it can use. The default and maximum lifetime is one hour. Package retention can shorten the effective expiry.

Webhook registration requires a new secret-file path inside an existing private directory. The CLI protects the file before registering, saves the one-time signing secret there, and never prints the secret. If FileRelay rejects the registration, the CLI removes the empty file. On Windows, give the directory access only to your account instead of using `chmod`.

File bytes stream directly between the CLI and storage. Progress and the pending package ID go to standard error. Successful package data goes to standard output. Keep printed upload-request and download-link URLs private because anyone holding one may use it.

Every source file for `send` must be readable and nonempty before a package is created. Duplicate basenames are rejected before upload. The CLI asks FileRelay to finalize the package once all uploads have succeeded.

Files of up to 100 MiB must start uploading within 15 minutes of the start of `send`, because their upload links cannot be renewed. They are sent before larger files. On a slow connection, split a large batch of such files into several sends.

Package list and audit return one bounded page. There is no automatic pagination.

## Retry and recovery

When a mutation may have reached the server but the response is lost or invalid, the CLI asks whether to retry. Type `retry` to replay the identical request with the same idempotency key. Press Enter, provide different input, or close standard input to stop. Replay is available within the same process for up to 24 hours. Starting a new command creates a new idempotency key.

If an operation stops with an unknown outcome, inspect the package list, audit history, or dashboard before running it again. A send failure can leave a package pending. Uploads have no saved checkpoint or cross-process resume, and storage transfers do not retry automatically. A download may keep files that finished before a later failure.

## Development checks

Install [cargo-audit](https://crates.io/crates/cargo-audit) once with `cargo install cargo-audit --locked --version 0.23.0`. Run `bin/ci` from a POSIX shell for the full check, or run individual commands from the repository root.

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo audit
```

`cargo test` runs black-box checks against a disposable local service and isolated credential files. These checks do not establish interoperability with production storage or native credential-store behavior.

## Release builds

[release.sh](release.sh) builds archives and checksums locally. It requires macOS with both Apple Rust targets, Docker with cross-architecture support, and the system archive tools. Use an empty output directory. The script replaces previous archives and checksum files in that directory.

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
out=$(mktemp -d)
./release.sh "$out"
cat "$out/BUILD-INFO"
(cd "$out" && shasum -a 256 -c SHA256SUMS)
```

Check the version and clean commit in `BUILD-INFO` before distributing the archives. Each archive includes runtime and dependency notices. The script does not publish a release.

[install.sh](install.sh) downloads a published macOS or Linux archive from [GitHub Releases](https://github.com/FileRelayAI/filerelay-cli/releases) and verifies it against `SHA256SUMS`. The checksums detect damaged downloads. A trusted release source is still required.

For service and API documentation, visit [FileRelay Developers](https://www.filerelay.ai/developers).

The FileRelay CLI is licensed under the MIT License. See [LICENSE](LICENSE).
