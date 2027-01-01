.PHONY: build test test-wasm build-tenant-fixture test-tenant-wasm fmt fmt-check lint clean

build:
	cargo build --locked --release --target wasm32v1-none -p socketfi-account -p socketfi-factory -p socketfi-tenant-account

test: build build-tenant-fixture
	cargo test --locked --workspace

test-wasm: build
	cargo test --locked -p socketfi-factory --test wasm_lifecycle -- --ignored

# Test-only ABI fixture, not a deployable production wallet implementation.
build-tenant-fixture:
	cargo build --locked --release --target wasm32v1-none -p socketfi-tenant-account-fixture

test-tenant-wasm: build build-tenant-fixture
	cargo test --locked -p socketfi-factory --test tenant_lifecycle --test tenant_account_lifecycle -- --include-ignored

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --locked --workspace --all-targets -- -D warnings

clean:
	cargo clean
