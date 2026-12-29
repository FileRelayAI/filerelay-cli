# FileRelay CLI

This repository builds the `filerelay` Rust client. Keep it usable from a standalone checkout. The Rust version is pinned in `rust-toolchain.toml`. Commit `Cargo.lock` with dependency changes.

- Run `bin/ci` before opening a pull request. See [development checks](README.md#development-checks) for prerequisites and individual commands.
- Exercise command behavior through the real binary in `tests/cli_login.rs`. Use loopback services, disposable files and an isolated `FILERELAY_CREDENTIAL_DIR`. Never use personal credentials in tests.
- Keep API keys, approval codes, webhook secrets and signed storage URLs out of logs and fixtures. Use synthetic values for tests. Preserve origin isolation, explicit retry and download safety checks.
- Keep the command help and README in sync when changing commands or flags.
- Build release archives using `./release.sh`. Keep third-party notices and checksums with the release. Publishing requires explicit approval.
