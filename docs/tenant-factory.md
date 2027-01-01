# Tenant factory provisioning

Initial implementation 2026-12-28 against base `743a402`; updated 2027-01-01.
The tenant-aware account implementation is now included. Production activation
still requires the reviewed contract release, configuration and deployment.
See [policy signers](tenant-policy-signers.md) for the shared provisioning path.

The existing `create_account`, `get_pop_challenge`, hosted RP storage, hosted
account constructor and `get_latest_account_wasm` behavior remain unchanged.
The new path uses a separate implementation catalog and a new constructor ABI.
Do not approve the existing account WASM for this path: it does not implement
the tenant constructor, policy getter or on-chain origin checks.

## Trust and ownership

- SocketFi governance approves production tenants, policy revisions and tenant
  account implementations. Approval means the provisioning service has checked
  domain ownership, native-app associations and the required business review.
  The contract stores hashes, not domain-validation evidence or KYC documents.
- Authorized policy signers can create tenants and revise active tenant policies
  through the same operation on either network. TESTNET automation and PUBLIC
  business review are enforced by the provisioning service. Legacy TESTNET
  registrar methods remain only for migration compatibility.
- Each tenant has a deployment authority. Every creation requires that authority's
  Soroban authorization of the exact creation challenge, in addition to the
  initial owner's proof. Relayers may submit; API project labels are not authority.
- Registration does not confer control over an existing account. Suspension,
  policy publication, authority rotation and code revocation affect future
  deployment only. The factory never calls an existing account to rewrite policy.

Tenant IDs are nonzero 32-byte stable identifiers. Names such as SocketFi or Oynk
are off-chain labels. Independent TESTNET and PUBLIC state must be provisioned.
Tenant operations validate both the configured network label and SHA-256 of the
actual network passphrase. There is no caller-selectable development bypass.

## Public methods

The old `FactoryTrait` remains the hosted/governance interface. Additive tenant
methods are exported by the inherent `FactoryContract` implementation and are
included in the generated Soroban client/spec.

| Method | Authorization and effect |
| --- | --- |
| `set_policy_signer(policy_signer, expected_revision, active, approvals)` | Admin plus quorum grants; admin can revoke; every change advances role revision |
| `get_policy_signer(policy_signer)` | Public role status and revision |
| `provision_tenant(policy_signer, signer_revision, tenant_id, expected_revision, authority, policy)` | Active policy signer creates a tenant or updates policy; existing authority, code and active status must be preserved |
| `set_tenant_code(wasm, expected_revision, approved, approvals)` | Admin plus voter threshold; creates/revokes an entry in the independent tenant-code catalog. Expected revision starts at zero. Every change increments code revision |
| `publish_tenant_policy(tenant_id, expected_revision, authority, policy, approvals)` | Admin plus voter threshold; creates version 1 or publishes the next immutable version and activates it. Existing authority must match; use the authority-change operation separately |
| `set_testnet_registrar(registrar?, approvals)` | Admin plus voter threshold; only actual TESTNET. `None` disables self-service registration |
| `register_test_tenant(tenant_id, authority, policy)` | Configured registrar authorization; only TESTNET; tenant must not already exist |
| `set_tenant_active(tenant_id, expected_revision, active, approvals)` | Admin can suspend; reactivation additionally requires voter threshold. Always advances tenant revision |
| `set_tenant_authority(tenant_id, expected_revision, authority, approvals)` | Admin plus voter threshold; rotates the deployer and advances tenant revision |
| `get_tenant_code(wasm)` | Public approved/revision lookup; `None` is not approval |
| `get_tenant(tenant_id)` | Public deployment authority, revision, current policy version and status |
| `get_tenant_policy(tenant_id, version)` | Public immutable policy snapshot lookup |
| `get_account_tenant(account)` | Public compact canonical attribution lookup; hosted accounts return `None` |
| `get_tenant_challenge(request)` | Validates current eligibility and returns the exact owner/BLS/deployment challenge |
| `create_tenant_account(request, proofs)` | Revalidates eligibility, requires deployment authority and owner proof path, deploys matching tenant WASM, validates policy/factory getters, then registers and emits events atomically |

Governance uses the existing current voter threshold (rounded-up 75%, at least
three configured voters). These provisioning approvals use direct authenticated
calls; they are not the seven-day implementation-upgrade voting workflow.
The approved code must be reviewed before these approvals are supplied.

## Policy and storage

Wire types are in `shared/src/tenant.rs`.

`TenantPolicy` contains schema version **1**, `rp_id_hash`, one to eight
`origin_hashes`, and the approved `account_wasm` hash. Origin hashes must be unique,
nonzero and sorted in ascending byte order. They are SHA-256 of exact approved
origin strings, not RP strings. RP hash must be nonzero. Canonical domain and
platform-origin validation belongs in the trusted provisioning service before
approval. Hashes do not themselves prove domain ownership.

Schema 1 requires the future account to reject cross-origin embedding. It permits
multiple approved web/native origins; it does not permit wildcard matching or a
mobile bypass. HTTPS and Android app-certificate origins need their own enrollment
validation. Native iOS requires the appropriate domain/app association. Contract
origin checks validate signed client data in the tenant-aware account implementation.

Each published policy gets a monotonically increasing version and policy hash.
Old versions are readable but cannot be selected for new creation after publication
of the next version. All status/authority/policy changes advance tenant revision.
Policy snapshots in already-created accounts stay unchanged.

Persistent keys are namespaced `TenantRecord`, `TenantPolicy`, `TenantCode` and
`TenantAccount`. No tenant list is placed in instance storage. Account attribution
stores only tenant ID, policy version/hash and implementation hash, avoiding a
second origin-list copy per account in the factory. Registrar configuration uses
instance storage. Existing bounded TTL helpers maintain persistent records;
archived entries require restoration. Missing policy/code records fail closed.

`TenantNonce(tenant_id, nonce)` uses temporary storage and lasts through the signed
expiry ledger. Different tenants can use the same nonce. Nonce reservation occurs
before external authorization and deployment; any failure rolls it back with the
rest of the invocation. Existing hosted replay records are unchanged.

## Exact commitments and proof responsibilities

All tuple encodings below use Soroban XDR; domain strings are raw bytes, with no
JSON serialization or client-selected encoding:

```text
policy_hash = SHA256(
  "SOCKETFI_TENANT_POLICY_V1" ||
  XDR((network_id, factory, tenant_id, policy_version, policy))
)

creation_challenge = SHA256(
  "SOCKETFI_TENANT_CREATE_V1" ||
  XDR((network_id, factory, request, policy_hash, code_approval_revision))
)
```

`TenantCreationRequest` contains tenant ID, policy version, tenant revision,
exactly one typed initial owner, ordered BLS public keys, guardians, nonce and
expiry. Owner variants are Passkey, Stellar (public key plus G-address), and EVM.
The expiry uses the existing maximum creation window and ledger-boundary behavior.

Proofs contain the matching owner variant and BLS key/PoP pairs. The factory checks
variant consistency, count bounds and that submitted BLS keys exactly equal the
committed ordered keys. Deployment authority uses
`require_auth_for_args((creation_challenge,))`. Stellar ownership additionally
requires its address to authorize the same challenge. The account constructor
must validate the Stellar address/public-key relationship, passkey/EVM proof,
all BLS proofs and guardian validity before storing state, as the hosted account
constructor already does for its own path.

The account address uses this challenge as the factory deployment salt. Changing
policy, owner, recovery keys, guardians, nonce or expiry changes the challenge.
Authority/status changes invalidate the requested tenant revision. Code
revocation blocks creation; reapproval advances code revision and changes the
challenge, so old owner/deployer proofs do not become valid again.

## Tenant account integration

The tenant account must implement:

```text
__constructor(init: TenantAccountInit)
get_tenant_policy() -> TenantPolicySnapshot
get_factory() -> Option<Address>
```

Initialization includes factory, challenge, complete request/proofs and the trusted
policy snapshot. The factory checks the two getters after construction before
canonical registration. A getter match is an ABI/configuration check, not proof
that an arbitrary implementation safely enforces origin or ownership. Governance
must approve only reviewed implementations.

The real implementation is now `socketfi_tenant_account.wasm`; see
[tenant-account.md](tenant-account.md) for initialization, origin checks and
immutable V1 policy semantics. `TenantAccountInit` includes `code_revision`, and
the factory explicitly authorizes the exact constructor challenge/address.
The test-only fixture remains unsuitable for deployment as a wallet.

## Events and integration

New event topics: `Tenant/Policy`, `Tenant/State`, `Tenant/Code`, `Tenant/Registrar`
and `Tenant/Account`. Policy events include the versioned snapshot; account events
include compact attribution. Existing `Account/Creation` and account-registration
events are also emitted after successful tenant creation. The original canonical
registration boolean remains supported.

SDK/API code must resolve approved policy, generate these exact XDR commitments,
collect deployment authority authorization, run ceremonies under the right RP and
submit the new entrypoint. Backend/indexer checks should resolve trusted factory
registration, not trust an arbitrary account's self-reported tenant label. Hosted
accounts have no tenant-attribution record and must not be silently relabeled.
No API, console, indexer, native app or deployed configuration changed in this phase.

## Local verification

```sh
make test
make build
make test-wasm
make test-tenant-wasm
make fmt-check
make lint
```

`make test-tenant-wasm` explicitly builds a TEST-ONLY constructor fixture in addition
to the real account/factory. Its integration tests run actual factory WASM and
check exact deployment authorization, rollback, policy-handshake mismatch,
registration, nonce replay and existing-policy continuity after suspension. They
do not verify the future tenant account's cryptographic or origin enforcement.
Like the pre-existing lifecycle tests, they use an unlimited local host budget;
they are not resource/fee benchmarks or live-network acceptance.

Unit coverage includes governance, registrar authorization, actual network checks,
immutable policy versions, stale revisions, suspension, authority rotation,
code approval, canonical bounded origins and creation intent changes. Release
acceptance still needs the real account implementation, real owner proofs, bounded
cost tests, independent review and coordinated TESTNET/API/SDK integration.

## File change map

| File | Change |
| --- | --- |
| `shared/src/tenant.rs`, `shared/src/lib.rs` | Add typed versioned policy, request/proof, initialization, attribution and error ABI |
| `factory/src/tenants.rs` | Policy storage, validation, hashing, eligibility checks and tenant events |
| `factory/src/contract.rs`, `factory/src/lib.rs` | Add exported provisioning/deployment/getter methods; retain old entrypoints |
| `factory/src/tenant_tests.rs` | Tenant governance/configuration/commitment regression tests |
| `factory/tests/tenant_lifecycle.rs` | Explicitly selected WASM lifecycle checks |
| `factory/tests/fixtures/tenant-account/` | Deliberately non-wallet ABI fixture |
| `Cargo.toml`, `Cargo.lock`, `Makefile` | Register fixture and explicit test build/run targets; no dependency version upgrades |
| `scripts/build-contracts.sh`, `scripts/release.py` | Run tenant WASM checks in the canonical builder; record the check while exporting only real account/factory WASMs |
| `README.md`, this document | Explain scope, ABI, rollout requirements and verification |

This source change is not an approval to upgrade/deploy a factory, publish an SDK,
activate a tenant or change existing user accounts.
