# Tenant factory validation — 2026-12-28

Base contract revision: `743a4027a6d999274049f93a7be35e566101e018`.
Changes are local and uncommitted. This record is not a deployment attestation.

## Results

| Check | Result |
| --- | --- |
| Workspace library tests | 28 passed, zero failed: account 11, factory 12, shared 2, governance 3 |
| Existing hosted account/factory WASM lifecycle | 2 passed, zero failed |
| Tenant factory WASM lifecycle | 3 passed, zero failed; synthetic non-wallet constructor fixture |
| Release-profile WASM build | Account, factory and test fixture passed |
| Strict Clippy | Workspace/all targets passed with `-D warnings` |
| Rust formatting | Passed |
| Release tooling | 11 Python tests passed; builder shell syntax passed |

The seven new factory unit tests cover authorization, immutable policy revisions,
bounded origin policies, suspension/authority/code invalidation, creation
commitments, TESTNET-only registration and mismatched proofs. The three tenant
WASM tests cover exact deployment authorization, native Stellar-owner authorization,
rollback on constructor/policy mismatch, canonical registration, cross-tenant nonce
isolation, expiry, replay rejection and unchanged existing-account policy after
suspension.

The fixture deliberately does not verify owner/BLS signatures or authorize assets.
These results must not be described as tenant-account security acceptance. Live
RPC, fee/resource benchmarking, real tenant passkeys/mobile origins, deployment,
API/SDK/indexer integration and independent audit were not performed.

## Reproduction

See [tenant factory documentation](tenant-factory.md) for the ABI and remaining
account requirements. Equivalent local checks from the repository root:

```sh
cargo test --locked --workspace --lib
make test-wasm
make test-tenant-wasm
make fmt-check
make lint
```

This run used an isolated tracked-source copy at
`/tmp/socketfi-factory-tenants-20261228` and cached artifacts under
`/tmp/socketfi-enterprise-review-20261228/target`, with `--offline --locked`.
No dependency versions were upgraded. Cargo.lock adds only the workspace fixture.

Local release-profile artifacts tested (SHA-256):

```text
socketfi_factory.wasm
8234b9cea3e0488dbe389998fc4804d056fb104d88f6a1c25e3e3681de0d1b2b

socketfi_account.wasm
2738daff2d81d519fd132c6b59f31354dd0447f062a98be8ad35a8c38bbabe81
```

These hashes identify local test artifacts, not an approved canonical release.
Build production artifacts from reviewed, committed source using the repository's
release-provenance process. Never publish the constructor fixture as wallet code.

## Execution notes

- Initial macro compilation required keeping generated Soroban wrappers in the
  same module as the original contract/client.
- Offline full lockfile regeneration encountered an already-pinned yanked
  dependency; retaining the existing lockfile resolved the workspace fixture
  without updating dependency versions.
- The first WASM test run used an earlier artifact after an ABI revision; rebuilt
  artifacts passed. The final native Stellar test uses host recording because
  the SDK's `MockAuth` callback helper expects contract addresses.
- Cargo cache unpacking required host filesystem access. Source changes were
  staged and tested in `/tmp` before applying a file-scoped, checksum-checked
  update to the contract repository.
- Full ordered command evidence is in the local iOS development run
  `docs/runs/2026-12-28-factory-tenant-implementation.md` in `socketfi-ios`.

The canonical builder now explicitly builds/runs the tenant fixture tests, and the
release manifest records that gate. Output selection still copies only the real
account and factory WASMs. The pinned-container build and remote CI were not run.

No commit, push, tenant activation or deployment was part of this task.
