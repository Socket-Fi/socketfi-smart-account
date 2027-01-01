# Tenant account local validation — 2026-12-28

Source baseline: `743a4027a6d999274049f93a7be35e566101e018` plus the previously
uncommitted tenant factory changes. Changes remain local and uncommitted.

Validated in an isolated copy of current source, with the pinned Cargo lockfile:

- 35 workspace library tests passed.
- 2 hosted factory/account WASM regressions passed.
- 3 tenant factory/fixture WASM tests passed.
- 6 real tenant-account lifecycle tests passed; each runs under both TESTNET and
  PUBLIC identities, using the same account binary and security checks.
- Creation covers passkey/EVM proofs, native Stellar owner approval, independent
  BLS proofs, incorrect factory/policy commitment, missing deployment authority,
  mismatched tenant/version, invalid proofs and replay rollback.
- Authorization covers local origin policy, add/rotate, targeted BLS recovery,
  two-other-binding recovery and continued signing after tenant suspension.
- Strict Clippy (`--workspace --all-targets -- -D warnings`) passed.
- Formatting, release shell syntax and 15 Python release-tooling tests passed.
- Release-profile WASMs built locally. No network deployment or live signing.

Default local host-budget creation after caching the identical BLS message point:

| BLS keys | CPU instructions | Memory bytes |
| --- | ---: | ---: |
| 2 | 67,100,989 | 7,462,469 |
| 3 | 92,089,584 | 7,618,097 |

These are fixture measurements, not a network fee quote. Five BLS keys exceed the
SDK default CPU budget. Logical key bounds remain identical (2–5) on both networks;
production configuration must pass actual-network simulation. No signature check
was removed and no budget limit was increased to make acceptance pass.

Local artifact hashes (not canonical release provenance):

- `socketfi_account.wasm`: `82b970a35f3b6ed2b8944f3975e451a0775ca8871bf4e6d16b3551b48a5305d5`
- `socketfi_factory.wasm`: `1df672ca1eb999fd99a146e7470d4ed7438d2c22e1608856f7a330b01c11b46e`
- `socketfi_tenant_account.wasm`: `4d855136e77318d4fb8f712e5493b2fc074cf145a34c3e08898026de4378c3ea`

The initial generic JSON parser built natively but produced forbidden float WASM
instructions. It was replaced with pinned `serde-json-wasm` plus a strict bounded
JSON grammar guard. Real WASM tests also exposed the need for explicit constructor
invoker authorization; the factory now grants only the exact creation challenge
at the derived account address.

Remaining release gates: clean committed source, pinned-container reproducible
builds/attestations, reviewed TESTNET deployment configuration, actual RPC fee/
resource simulation, business-domain web/native acceptance and independent review.
No MAINNET readiness claim is made. No commit, push, deploy or phone install occurred.
