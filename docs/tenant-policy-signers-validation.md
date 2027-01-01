# Policy-signer validation — 2027-01-01

Local release builds and tests ran from an isolated worktree based on `743a402`.
This change also records the previously local tenant account/factory implementation.

- `cargo build --locked --release --target wasm32v1-none --workspace`: passed.
- `cargo test --locked --workspace -- --include-ignored`: 50 passed, no failures
  or ignored tests. Includes real account/factory WASM lifecycle tests, hosted
  compatibility, and policy-signer authorization on both network identities.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: passed.
- Release-tool Python checks: 15 passed; shell syntax and whitespace checks passed.

Local WASM SHA-256 digests:

| Artifact | Digest |
| --- | --- |
| Hosted account | `1a9b05a9493045ac092445f36542e0693c457d4daeeb2a2d97e854c7ad6448e1` |
| Factory | `e63c9916e1388f291d36c39552c86e604e59f0d5d4e43c834e962f2eb1e484d0` |
| Tenant account | `40c9d7a5262e6bc6ebd4efa9717a718f999169e57fc3fb352de9a7112fcc9a4d` |

These are local artifacts, not canonical release attestations. No factory upgrade,
role grant, PUBLIC operation or existing-wallet migration was performed. Run the
verified release workflow, review its artifacts, and complete the governed TESTNET
upgrade and explicit signer grant before enabling the matching API configuration.
The fixture WASM is test-only and must not be approved for deployment.
