//! Versioned wire types for factory tenant provisioning. Tenant accounts must
//! implement the single-argument constructor and policy getter before deployment.
use soroban_sdk::{contracterror, contracttype, xdr::ToXdr, Address, Bytes, BytesN, Env, Vec};

use crate::key_types::{BlsKeyWithPoP, EvmSignature, PasskeySignature};

pub const TENANT_POLICY_VERSION: u32 = 1;
pub const MAX_TENANT_ORIGINS: u32 = 8;
pub const TENANT_POLICY_DOMAIN: &[u8] = b"SOCKETFI_TENANT_POLICY_V1";
pub const TENANT_CREATION_DOMAIN: &[u8] = b"SOCKETFI_TENANT_CREATE_V1";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum TenantError {
    InvalidPolicy = 1000,
    NotFound = 1001,
    StaleRevision = 1002,
    Inactive = 1003,
    CodeNotApproved = 1004,
    InvalidNetwork = 1005,
    RegistrarUnavailable = 1006,
    GovernanceRequired = 1007,
    Overflow = 1008,
    InvalidCreation = 1009,
    NonceUsed = 1010,
    InvalidExpiry = 1011,
    AccountPolicyMismatch = 1012,
    PolicySignerUnavailable = 1013,
}

/// Hashes are provisioned by a trusted registrar after domain/app verification.
/// Origin hashes are SHA-256 of exact approved origin strings, sorted by bytes.
/// V1 rejects cross-origin embedding; no wildcard or implicit origin fallback.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantPolicy {
    pub schema_version: u32,
    pub rp_id_hash: BytesN<32>,
    pub origin_hashes: Vec<BytesN<32>>,
    pub account_wasm: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantRecord {
    pub authority: Address,
    pub revision: u64,
    pub policy_version: u32,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantCodeApproval {
    pub approved: bool,
    pub revision: u64,
}

/// Revision advances on every grant/revocation, invalidating outstanding grants.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantPolicySigner {
    pub active: bool,
    pub revision: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantPolicySnapshot {
    pub tenant_id: BytesN<32>,
    pub policy_version: u32,
    pub policy_hash: BytesN<32>,
    pub policy: TenantPolicy,
}

/// Compact canonical attribution; the immutable policy is stored once per version.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantAccountRegistration {
    pub tenant_id: BytesN<32>,
    pub policy_version: u32,
    pub policy_hash: BytesN<32>,
    pub account_wasm: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantStellarOwner {
    pub public_key: BytesN<32>,
    pub address: Address,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TenantOwner {
    Passkey(BytesN<65>),
    Stellar(TenantStellarOwner),
    Evm(BytesN<20>),
}

#[contracttype]
#[derive(Clone)]
pub enum TenantOwnerProof {
    Passkey(PasskeySignature),
    Stellar,
    Evm(EvmSignature),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantCreationRequest {
    pub tenant_id: BytesN<32>,
    pub policy_version: u32,
    pub tenant_revision: u64,
    pub owner: TenantOwner,
    pub bls_keys: Vec<BytesN<96>>,
    pub guardians: Vec<Address>,
    pub nonce: BytesN<32>,
    pub live_until_ledger: u32,
}

#[contracttype]
#[derive(Clone)]
pub struct TenantCreationProofs {
    pub owner: TenantOwnerProof,
    pub bls_keys: Vec<BlsKeyWithPoP>,
}

/// Dedicated tenant-account constructor ABI: __constructor(init).
/// The account must verify all owner/BLS proofs against challenge and enforce
/// the snapshot on every passkey path. A matching getter is not a code audit.
#[contracttype]
#[derive(Clone)]
pub struct TenantAccountInit {
    pub factory: Address,
    pub code_revision: u64,
    pub challenge: BytesN<32>,
    pub request: TenantCreationRequest,
    pub proofs: TenantCreationProofs,
    pub snapshot: TenantPolicySnapshot,
}

pub fn validate_policy_shape(e: &Env, policy: &TenantPolicy) -> Result<(), TenantError> {
    let zero = BytesN::from_array(e, &[0; 32]);
    if policy.schema_version != TENANT_POLICY_VERSION
        || policy.rp_id_hash == zero
        || policy.account_wasm == zero
        || policy.origin_hashes.is_empty()
        || policy.origin_hashes.len() > MAX_TENANT_ORIGINS
    {
        return Err(TenantError::InvalidPolicy);
    }
    let mut previous: Option<BytesN<32>> = None;
    for origin in policy.origin_hashes.iter() {
        if origin == zero || previous.as_ref().is_some_and(|p| *p >= origin) {
            return Err(TenantError::InvalidPolicy);
        }
        previous = Some(origin);
    }
    Ok(())
}

pub fn policy_digest(
    e: &Env,
    factory: &Address,
    id: &BytesN<32>,
    version: u32,
    policy: &TenantPolicy,
) -> BytesN<32> {
    let mut payload = Bytes::from_slice(e, TENANT_POLICY_DOMAIN);
    payload.append(
        &(
            e.ledger().network_id(),
            factory.clone(),
            id.clone(),
            version,
            policy.clone(),
        )
            .to_xdr(e),
    );
    e.crypto().sha256(&payload).into()
}

pub fn creation_digest(
    e: &Env,
    factory: &Address,
    request: &TenantCreationRequest,
    policy_hash: &BytesN<32>,
    code_revision: u64,
) -> BytesN<32> {
    let mut payload = Bytes::from_slice(e, TENANT_CREATION_DOMAIN);
    payload.append(
        &(
            e.ledger().network_id(),
            factory.clone(),
            request.clone(),
            policy_hash.clone(),
            code_revision,
        )
            .to_xdr(e),
    );
    e.crypto().sha256(&payload).into()
}
