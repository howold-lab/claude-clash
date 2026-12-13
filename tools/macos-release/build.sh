#!/bin/zsh
# Release build of the main binary in this repository (no bundling; see release.sh).
set -e
ROOT=${0:A:h:h:h}
cd "$ROOT"
cargo build --manifest-path vendor/clash-verge-service-ipc/Cargo.toml --release \
  --features standalone,client,guard-channel --bin clash-verge-service --bin clash-verge-service-install
pnpm exec tauri build --no-bundle
ls -la target/release/clash-verge
