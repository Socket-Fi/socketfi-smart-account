# Restricted tenant policy signers

Both networks use the same role and provisioning ABI. The factory does not encode
business-review workflows or decide when the service may automatically submit.

| Method | Authorization and effect |
| --- | --- |
| `set_policy_signer(policy_signer, expected_revision, active, approvals)` | Admin plus voter quorum grants/re-grants; admin alone can revoke. Every change increments the role revision. |
| `get_policy_signer(policy_signer)` | Returns active state and revision; no secret material. |
| `provision_tenant(policy_signer, signer_revision, tenant_id, expected_revision, authority, policy)` | Requires an active signer's exact authorization and role revision. Creates a tenant or publishes a new immutable policy version. |

For existing tenants, the call requires the exact tenant revision and rejects
authority changes, account-code changes, no-op updates, and suspended tenants.
Account-code approval, upgrades, suspension/reactivation, authority rotation and
policy-signer grants remain separate administrative/governance operations. There
is no implicit admin privilege granted to a policy signer.

The signer is trusted to verify project access, domain ownership, origin policy
and any required production approval before signing. The contract receives hashes,
not DNS evidence or KYC data. A compromised policy signer can provision new tenants
and revise active tenants' policies for **future** wallets, so protect and monitor
it accordingly. It cannot rewrite existing policy snapshots or existing accounts.

The API automatically signs verified TESTNET requests with a restricted key.
PUBLIC review/signing stays an explicit protected workflow. On-chain authorization
rules are identical; the actual network remains bound to contract configuration,
policy commitments and authorization signatures.

## Migration

No existing storage key or record layout changes. New role records use a separate
`TenantPolicySigner(Address)` key and include a revision. Revocation/re-granting
invalidates pending authorizations through the revision parameter.

`register_test_tenant` and `set_testnet_registrar` remain deprecated compatibility
entry points. Drain and reconcile their pending transactions, switch clients to
`provision_tenant`, then disable the old registrar. An upgrade does not implicitly
grant the registrar a policy-signer role. Removing the old ABI is a separate release.

This release also checkpoints the previously local tenant-aware account/factory
implementation required by these roles. Review the full diff against the repository
base, not only the new role methods. Local builds/tests are not a live deployment
or independent security audit; use the canonical release process before upgrading.
