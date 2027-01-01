#!/usr/bin/env bash
set -euo pipefail
# Run only inside the pinned builder. No host credentials or Docker socket mounted.
mkdir -p /build
tar -xf /input/source.tar -C /build
cd /build/socketfi-source
rustup target add wasm32v1-none --toolchain 1.91.0
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --release --target wasm32v1-none -p socketfi-account -p socketfi-factory -p socketfi-tenant-account
# Test fixture is built only for validation and is never copied into release artifacts.
cargo build --locked --release --target wasm32v1-none -p socketfi-tenant-account-fixture
cargo test --locked --workspace
cargo test --locked -p socketfi-factory --test wasm_lifecycle -- --include-ignored
cargo test --locked -p socketfi-factory --test tenant_lifecycle --test tenant_account_lifecycle -- --include-ignored
cp target/wasm32v1-none/release/socketfi_account.wasm /output/
cp target/wasm32v1-none/release/socketfi_factory.wasm /output/
rustc --version > /output/rustc-version.txt
cargo --version > /output/cargo-version.txt
cp target/wasm32v1-none/release/socketfi_tenant_account.wasm /output/
