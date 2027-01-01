# Tenant-bound smart accounts

Tenant accounts use `socketfi_tenant_account.wasm`. The existing
`socketfi_account.wasm` retains its hosted constructor and authentication behavior.
Both implementations compile the same binding, delegation, guardian and recovery
source. Deploying the tenant implementation requires the tenant-enabled factory
and a separately approved tenant code entry; do not change the hosted latest-code
pointer to this artifact.

## Initialization and authority

The constructor takes one `TenantAccountInit` value: factory, code approval
revision, creation challenge, request, proofs and immutable policy snapshot.
The factory authenticates tenant deployment authority and, for an initial Stellar
owner, native Stellar authorization over the same challenge. It verifies the live
tenant revision, activation, approved code, expiry and unused nonce.

Before deploying, the factory explicitly authorizes `__constructor(challenge)`
for the deterministically derived new account. The account requires that factory
authorization, checks its own derived address, validates the policy structure,
and independently recomputes both policy and creation commitments. These checks
do not call back into the deploying factory. The constructor then verifies owner
proofs, Stellar public-key/address correspondence, BLS proofs and guardian bounds
using the shared account initializer. Any failure rolls back deployment, policy
storage, nonce reservation and canonical registration together.

An unrelated factory can deploy its own infrastructure; the SDK/API must verify
canonical registration against the expected network and configured factory.
A policy getter by itself never establishes trusted provenance.

## Web and mobile passkeys

Each tenant account stores one RP ID hash and one to eight exact SHA-256 origin
hashes. Hash the decoded origin's exact UTF-8 bytes, without a trailing slash or
URL normalization at signing time. Provisioning must validate and canonicalize
origins before approval. Web origins and the platform's native origin can coexist
in the allowlist; mobile use is not an exemption from origin checking.

Tenant verification requires:

- Complete, valid UTF-8 JSON, at most 4,096 bytes and 16 nesting levels.
- Exactly one `type`, `challenge` and `origin`; `type` is `webauthn.get`.
- The exact Base64URL, unpadded challenge and an approved decoded origin.
- Absent or false `crossOrigin`; `topOrigin` is unsupported, even when null.
- Matching RP hash, user presence and verification, and a complete 37-byte
  authenticator header with valid assertion/backup flags.
- A valid P-256 signature over the original authenticator and client-data bytes.

Field decoding uses pinned `serde-json-wasm` 1.0.1 without floating-point code.
An allocation-free grammar guard validates unknown JSON fields too, because the
library intentionally skips their primitive grammar. Extensions are not granted
any authorization meaning. Unicode escapes are decoded for comparison; the signed
JSON is never rewritten. No monotonic signature-counter claim is made for synced
passkeys.

The same checks protect creation, `__check_auth`, existing-owner approvals,
passkey enrollment, same-type rotation, two-other-binding recovery and targeted
BLS recovery. BLS or peer approval cannot install a passkey outside the stored RP
and origin policy. Removing/recovering a binding keeps the other bindings and
their existing epoch/replay rules.

The provisioning service must separately verify DNS/domain ownership, web origin
eligibility and native application association. On-chain origin matching does not
verify an AASA file, Android Digital Asset Links, or whether a device is genuine.
Custom-RP browser ceremonies must run on an eligible business origin; substituting
an RP in the existing SocketFi-domain OAuth page is insufficient.

## Existing accounts, upgrades and domain loss

Existing hosted accounts are not converted by this change. Their storage keys,
constructor arguments, signing checks and migration behavior remain compatible.
Tenant V1 deliberately has no policy or code migration endpoint:
`get_migration_required` returns `(false, None)` and `migrate` cannot adopt the
hosted latest-WASM pointer. Never publish the tenant WASM as a hosted upgrade.

Publishing a new tenant policy affects future accounts only. Suspending a tenant
or revoking approved deployment code prevents new deployments; it does not freeze
existing account signing. The account reads its local snapshot, with no factory
lookup during authorization. Missing tenant state fails closed.

Domain loss remains a deployment decision: BLS recovery can replace a passkey
within the existing RP/origin policy, not move it to another domain. An accessible
Stellar/EVM binding provides an alternative signing path. Supporting explicit,
owner-authorized RP migration and tenant-specific code upgrades requires a later
protocol change and review. Do not promise domain-independent passkey recovery
or upgradeability in this version.

## Local validation and release

`make test`, `make test-wasm`, and `make test-tenant-wasm` exercise units, hosted
WASMs, factory plumbing and the real tenant wallet. The fixture in
`factory/tests/fixtures/tenant-account` is intentionally not a wallet and is never
a production release artifact. Lifecycle tests use local deterministic fixtures;
native transaction authorization is supplied by the test host, while owner/BLS
cryptography executes in the actual account WASM.

`scripts/build-contracts.sh` builds three production artifacts and runs both
tenant suites. Canonical release evidence still requires a clean committed source
checkout, the pinned container builder, independent reproducibility verification
and a retained manifest. Local release-profile binaries do not meet that standard
by themselves. Network fee simulation, deployment and business-domain browser/
native acceptance are additional release gates.

The local default-budget test covers two and three BLS recovery nodes. The same
challenge hash-to-G2 is calculated once, while every node's pairing proof is still
verified independently. Five nodes exceed the SDK host's default CPU limit; the
existing logical maximum remains five, but four/five-node deployment must not be
advertised as supported under that default limit. Simulate the complete request
against the target network's actual limits and enforce a fee ceiling before signing.
