# SocketFi

**SocketFi** is modular smart account infrastructure built on Soroban (Stellar). It enables applications to provide embedded, self-custodial accounts with passkeys, Stellar and EVM signers, targeted BLS recovery, guardian emergency controls, programmable sessions, and native Soroban authorization.

## Overview

SocketFi provides reusable contracts and libraries for:

- Deterministic smart account deployment
- Passkey, Stellar, and EVM account signers
- Soroban `CustomAccountInterface` authorization
- Scoped and expiring session policies
- Targeted aggregate-BLS binding recovery
- Emergency pause controls
- Multi-binding management and global session invalidation
- Factory-published, account-authorized upgrades
- Shared types, validation, storage, and cryptographic helpers

Each package has a focused responsibility and remains composable with the rest of the protocol.

## Architecture

### Factory Contract

The Factory is responsible for:

- Deploying and initializing new Account contracts
- Supporting deterministic account deployment
- Registering canonical SocketFi accounts
- Storing the latest approved Account WASM hash and version
- Managing protocol-level deployment and upgrade configuration

The Factory may publish an approved Account implementation, but it does not silently replace an account's code. Adoption of an upgrade remains subject to Account authorization.

### Account Contract

The Account is the primary smart account implementation. It provides:

- Concurrent Passkey, Stellar Ed25519, and EVM secp256k1 owner authentication
- Soroban-native `__check_auth` integration
- Authenticated contract invocations and multi-operation execution
- Scoped session authorization
- Multiple concurrent sessions
- Individual and global session revocation
- Targeted binding addition, same-type rotation, and self-removal
- Two-binding peer recovery and targeted aggregate-BLS recovery
- Emergency pause and controlled unpause
- Guardian management
- Owner-authorized upgrades and versioned migrations

An Account starts with one owner binding and can later hold one Passkey, one Stellar Ed25519 signer, and one EVM signer at the same time. Sessions are delegated authorizations and do not replace owner bindings.

### Shared Library

The Shared package contains reusable protocol functionality, including:

- Contract interfaces
- Shared types and errors
- Authentication and authorization helpers
- Passkey, Stellar, EVM, and BLS-related types
- Token and invocation helpers
- Serialization and hashing helpers
- Storage utilities
- Common validation logic

### Upgrade Library

The Upgrade package provides reusable upgrade and migration utilities, including:

- Upgrade authorization helpers
- Approved-WASM validation
- Contract version management
- Migration guards
- Storage compatibility patterns
- Upgrade and migration events

## Contract Relationships

```mermaid
flowchart TD
    F["Factory Contract"] -->|"deploys and registers"| A["Account Contract"]
    F -->|"publishes approved WASM"| A
    A -->|"uses"| S["Shared Library"]
    F -->|"uses"| S
    A -->|"uses"| U["Upgrade Library"]
    F -->|"uses"| U
```

## Key Features

### Multi-Signer Accounts

An Account can be initialized with one supported owner-signing method:

- **Passkey** — WebAuthn P-256 authentication
- **Stellar signer** — ed25519 authentication
- **EVM signer** — secp256k1 authentication compatible with EVM account

Signer proof of possession is verified before a signer is installed. Binding changes are targeted: a signer can rotate or remove only its own slot, two other bindings can recover one inaccessible slot, and BLS recovery can replace only one slot.

### Native Soroban Authorization

The Account implements Soroban's `CustomAccountInterface`. Authenticated invocations pass through `__check_auth`, which:

- Selects the appropriate authentication method
- Confirms that the submitted signer is active
- Validates authorization contexts
- Enforces pause and session restrictions
- Verifies the supplied signature
- Refreshes Account instance storage TTL on successful use

### Programmable Sessions

Session policies allow an Account to delegate narrowly scoped transaction authority without repeatedly requesting the owner signature.

A policy can define constraints such as:

- Authorized delegate
- Allowed contracts and functions
- Expiration ledger
- Spend limits
- Usage limits
- Account session epoch

Each session is stored under its own policy ID, so multiple sessions can remain active concurrently. Creating one session does not revoke existing sessions.

Sessions can be invalidated through:

- Individual policy revocation
- Policy expiration
- Exhausted spend or usage limits
- Global session-epoch changes
- Binding rotation or removal
- Targeted binding recovery

Session events can be indexed off-chain to provide history, pagination, and account activity views without maintaining an unbounded on-chain session list.

### Binding Recovery

Recovery replaces one unavailable or compromised binding while preserving every unrelated binding.

The recovery design uses:

- BLS recovery public keys with proof of possession
- A stored aggregated BLS recovery key
- A domain-separated recovery payload
- A replacement-signer proof of possession
- An aggregate BLS recovery signature
- Session-epoch invalidation after successful recovery

When all three owner types are present, the two non-target bindings can instead
recover the target together. Recovery preserves the Account address, assets,
unrelated bindings, RP-ID configuration, guardians, and recovery authority.

### Emergency Protection

Guardians can help protect a compromised Account through:

- Emergency pause
- Guardian approval for unpause
- Delayed guardian removal

While paused, normal Account operations and delegated session use are restricted according to the Account's authorization rules.

### Upgradeability

SocketFi uses an opt-in upgrade model:

1. The Factory publishes an approved Account WASM hash and version.
2. The Account compares its installed version with the approved version.
3. Every active Account binding authorizes adoption.
4. The Account updates its WASM.
5. A versioned migration runs when state changes are required.

Sessions must not be allowed to authorize Account upgrades. Existing storage keys and encoded types must remain backward-compatible unless an explicit migration safely transforms them.

## Account Lifecycle

### Deployment

1. A user or application selects an Account signer.
2. The signer proves possession of the relevant private key or passkey.
3. Guardian BLS keys and proofs of possession are provided.
4. The Factory deterministically deploys the Account.
5. The Account validates and stores its initial configuration.
6. The Factory registers the deployed Account.

### Normal Authorization

1. An application constructs a Soroban transaction.
2. The Account receives Soroban authorization contexts.
3. `__check_auth` validates the contexts and Account state.
4. The selected authentication method verifies the signature.
5. Soroban executes the authorized invocation atomically.

### Session Authorization

1. An active Account binding authorizes creation of a session policy.
2. The policy is stored under a unique policy ID.
3. The delegate signs an invocation using that session.
4. The Account validates the policy, epoch, expiry, scope, and limits.
5. The invocation executes only when every policy constraint succeeds.

### Binding Management and Recovery

- **Addition** requires every active binding plus proof of possession from the new binding.
- **Rotation** replaces one binding with a same-type key and requires that binding plus replacement proof of possession.
- **Removal** requires the binding being removed and is rejected when it would leave the account without an owner.
- **Peer recovery** replaces one binding only when both other binding types approve and the replacement proves possession.
- **BLS recovery** replaces one binding through the independent aggregate recovery authority and replacement proof of possession.

Rotation, removal, recovery, and migration increment the session epoch. Addition
preserves existing sessions because every current binding approved it.

## Workspace Structure

```text
socketfi/
├── account/
├── factory/
├── shared/
├── upgrade/
├── Cargo.toml
├── LICENSE
└── README.md
```

## Development

### Requirements

The workspace pins Rust **1.91.0**, Soroban SDK **25.3.1**, and the
`wasm32v1-none` target. Rustup reads `rust-toolchain.toml`; `Cargo.lock` fixes
transitive dependency versions. Commit all workspace/package manifests and the
root lockfile together. A Stellar CLI is not required for local builds/tests.

### Build and Test

Run from this repository root:

```bash
make build       # optimized account + factory WASMs; no deployment
make test        # workspace unit tests
make test-wasm   # builds both WASMs, then runs local host integration tests
make fmt-check
make lint
```

The WASMs are written to:

- `target/wasm32v1-none/release/socketfi_account.wasm`
- `target/wasm32v1-none/release/socketfi_factory.wasm`

Individual package tests use `cargo test --locked -p socketfi-account` or
`cargo test --locked -p socketfi-factory`. The WASM lifecycle test is intentionally
ignored by ordinary `cargo test`: run `make test-wasm` to execute it against the
compiled artifacts. It runs entirely in a local Soroban host with synthetic keys,
without RPC access, wallet funding, or chain deployment.

See [the RP-ID release checklist](docs/rpid-release.md) before releasing these
account and factory changes together.

For signed repository provenance and independent reproduction, see
[Verified contract releases](docs/verified-releases.md).

## Security Model

SocketFi's security depends on the combined enforcement of:

- Proof of possession during signer registration
- Domain-separated signed payloads
- Authorization-context validation
- One to three owner bindings, with at most one Passkey, one Stellar signer, and one EVM signer
- Strict session scope and lifetime checks
- Session exclusion from privileged lifecycle operations
- Global session invalidation after rotation or recovery
- Aggregate BLS proof-of-possession validation
- Emergency pause controls
- Delayed guardian removal
- Owner authorization for upgrades
- Versioned and storage-compatible migrations
- Soroban's atomic transaction execution

Smart contract software is inherently risky. Production deployments should use reproducible builds, independent security audits, protected Factory administration, monitored upgrade releases, and comprehensive property and integration tests.

## Design Principles

- **Self-custody** — Account ownership is enforced by user-controlled signing methods.
- **Modularity** — Contracts and libraries have focused responsibilities.
- **Least privilege** — Sessions receive only the authority required for their intended task.
- **Recoverability** — peer or aggregate-BLS recovery can restore one binding without changing the Account address.
- **Explicit upgrades** — The Factory publishes approved versions; Accounts authorize adoption.
- **Composability** — Accounts use Soroban-native authorization and can interact with the broader Stellar ecosystem.
- **Determinism** — Deployment, authentication payloads, and authorization behavior are reproducible.
- **Maintainability** — Shared libraries reduce duplication and keep validation consistent.

## Events and Indexing

Contracts should publish structured events for important state transitions, including:

- Account deployment
- Session creation and revocation
- Global session-epoch changes
- Binding addition, rotation, removal, and targeted recovery
- Pause and unpause
- Guardian addition and removal
- Upgrade and migration

Events improve observability and enable account history, session management, analytics, and alerting. On-chain storage remains authoritative for authorization decisions.

## Notes

The authoritative multi-binding authorization matrix, challenge encoding, ABI
changes, and release requirements are documented in
[`docs/multi-binding-auth.md`](docs/multi-binding-auth.md).

- Account deployment is permissionless unless the Factory explicitly applies a deployment policy.
- Each Account stores the Factory address used for approved-version discovery.
- The Factory registry identifies canonical SocketFi deployments.
- An Account can support multiple concurrent session policies.
- Sessions cannot perform signer rotation, recovery, guardian administration, or upgrades unless explicitly and safely designed otherwise.
- Account storage TTL is refreshed through successful externally reachable execution paths.
- Recovery never clears unrelated bindings and does not require the target binding.
- Upgrading does not rerun the constructor.

## License

Licensed under the Apache License 2.0. See [LICENSE](LICENSE) for details.

## Custom-RP tenant provisioning (factory phase)

The factory has an additive, governed tenant policy and deployment interface.
Hosted account creation is unchanged. See [tenant factory provisioning](docs/tenant-factory.md)
for the ABI, authorization model, tests and change map. Custom-RP deployment still
requires the next tenant-aware account implementation; the test constructor fixture
is not a wallet and must never be approved for production.

### Tenant-bound accounts

The dedicated `socketfi-tenant-account` package adds account-local RP and origin
policy without changing the hosted constructor. See [tenant account guide](docs/tenant-account.md)
and [validation evidence](docs/tenant-account-validation.md). TESTNET and PUBLIC
use identical account code and BLS verification; only provisioning authority differs.
