//! Tenant provisioning is additive: it never changes the hosted RP or hosted WASM.
use crate::account_factory;
use socketfi_access::access::authenticate_admin;
use socketfi_shared::{
    constants::{MAX_BLS_KEYS, MAX_GUARDIANS, MIN_BLS_KEYS},
    tenant::*,
    ttl::bump_persistent,
};
use soroban_sdk::{
    contractclient, contractevent, contracttype, Address, Bytes, BytesN, Env, Symbol, Vec,
};

#[contracttype]
#[derive(Clone)]
pub(crate) enum TenantKey {
    TenantRecord(BytesN<32>),
    TenantPolicy(BytesN<32>, u32),
    TenantCode(BytesN<32>),
    TenantNonce(BytesN<32>, BytesN<32>),
    TenantAccount(Address),
    TestnetRegistrar,
    TenantPolicySigner(Address),
}

#[contractevent(topics = ["Tenant", "Policy"])]
pub struct TenantPolicyEvent {
    pub tenant_id: BytesN<32>,
    pub record: TenantRecord,
    pub snapshot: TenantPolicySnapshot,
}

#[contractevent(topics = ["Tenant", "State"])]
pub struct TenantStateEvent {
    pub tenant_id: BytesN<32>,
    pub record: TenantRecord,
}

#[contractevent(topics = ["Tenant", "Code"])]
pub struct TenantCodeEvent {
    pub wasm: BytesN<32>,
    pub approved: bool,
    pub revision: u64,
}

#[contractevent(topics = ["Tenant", "Registrar"])]
pub struct TenantRegistrarEvent {
    pub registrar: Option<Address>,
}

#[contractevent(topics = ["Tenant", "PolicySigner"])]
pub struct TenantPolicySignerEvent {
    pub policy_signer: Address,
    pub state: TenantPolicySigner,
}

pub(crate) fn read_policy_signer(e: &Env, policy_signer: &Address) -> Option<TenantPolicySigner> {
    let key = TenantKey::TenantPolicySigner(policy_signer.clone());
    let value = e.storage().persistent().get(&key);
    if value.is_some() {
        bump_persistent(e, &key);
    }
    value
}

#[contractevent(topics = ["Tenant", "Account"])]
pub struct TenantAccountEvent {
    pub account: Address,
    pub registration: TenantAccountRegistration,
}

#[allow(dead_code)]
#[contractclient(name = "TenantAccountClient")]
pub trait TenantAccount {
    fn get_tenant_policy(env: Env) -> TenantPolicySnapshot;
    fn get_factory(env: Env) -> Option<Address>;
}

pub(crate) fn network(e: &Env) -> Result<Symbol, TenantError> {
    let configured =
        account_factory::read_expected_network(e).ok_or(TenantError::InvalidNetwork)?;
    let passphrase: &[u8] = if configured == Symbol::new(e, "TESTNET") {
        b"Test SDF Network ; September 2015"
    } else if configured == Symbol::new(e, "PUBLIC") {
        b"Public Global Stellar Network ; September 2015"
    } else {
        return Err(TenantError::InvalidNetwork);
    };
    let expected: BytesN<32> = e.crypto().sha256(&Bytes::from_slice(e, passphrase)).into();
    if e.ledger().network_id() != expected {
        return Err(TenantError::InvalidNetwork);
    }
    Ok(configured)
}

pub(crate) fn govern(e: &Env, approvals: &Vec<Address>) -> Result<(), TenantError> {
    network(e)?;
    authenticate_admin(e);
    upgrade::authorize_governance_action(e, approvals).map_err(|_| TenantError::GovernanceRequired)
}

pub(crate) fn read_record(e: &Env, id: &BytesN<32>) -> Option<TenantRecord> {
    let key = TenantKey::TenantRecord(id.clone());
    let result = e.storage().persistent().get(&key);
    if result.is_some() {
        bump_persistent(e, &key);
    }
    result
}

pub(crate) fn write_record(e: &Env, id: &BytesN<32>, record: &TenantRecord) {
    let key = TenantKey::TenantRecord(id.clone());
    e.storage().persistent().set(&key, record);
    bump_persistent(e, &key);
}

pub(crate) fn read_policy(e: &Env, id: &BytesN<32>, version: u32) -> Option<TenantPolicySnapshot> {
    let key = TenantKey::TenantPolicy(id.clone(), version);
    let result = e.storage().persistent().get(&key);
    if result.is_some() {
        bump_persistent(e, &key);
    }
    result
}

pub(crate) fn code_approval(e: &Env, wasm: &BytesN<32>) -> Result<TenantCodeApproval, TenantError> {
    let key = TenantKey::TenantCode(wasm.clone());
    let approval: TenantCodeApproval = e
        .storage()
        .persistent()
        .get(&key)
        .ok_or(TenantError::CodeNotApproved)?;
    bump_persistent(e, &key);
    if !approval.approved {
        return Err(TenantError::CodeNotApproved);
    }
    Ok(approval)
}

pub(crate) fn validate_policy(e: &Env, policy: &TenantPolicy) -> Result<(), TenantError> {
    validate_policy_shape(e, policy)?;
    code_approval(e, &policy.account_wasm)?;
    Ok(())
}

pub(crate) fn next_revision(revision: u64) -> Result<u64, TenantError> {
    revision.checked_add(1).ok_or(TenantError::Overflow)
}

pub(crate) fn check_revision(record: &TenantRecord, expected: u64) -> Result<(), TenantError> {
    if record.revision != expected {
        return Err(TenantError::StaleRevision);
    }
    Ok(())
}

pub(crate) fn publish_policy(
    e: &Env,
    id: BytesN<32>,
    expected_revision: u64,
    authority: Address,
    policy: TenantPolicy,
) -> Result<TenantPolicySnapshot, TenantError> {
    if id == BytesN::from_array(e, &[0; 32]) || authority == e.current_contract_address() {
        return Err(TenantError::InvalidPolicy);
    }
    validate_policy(e, &policy)?;
    let (revision, version) = match read_record(e, &id) {
        Some(old) => {
            check_revision(&old, expected_revision)?;
            // Authority changes have a separate, auditable operation.
            if old.authority != authority {
                return Err(TenantError::InvalidPolicy);
            }
            (
                next_revision(old.revision)?,
                old.policy_version
                    .checked_add(1)
                    .ok_or(TenantError::Overflow)?,
            )
        }
        None if expected_revision == 0 => (1, 1),
        None => return Err(TenantError::StaleRevision),
    };
    let key = TenantKey::TenantPolicy(id.clone(), version);
    if e.storage().persistent().has(&key) {
        return Err(TenantError::StaleRevision);
    }
    let snapshot = TenantPolicySnapshot {
        tenant_id: id.clone(),
        policy_version: version,
        policy_hash: policy_digest(e, &e.current_contract_address(), &id, version, &policy),
        policy,
    };
    let record = TenantRecord {
        authority,
        revision,
        policy_version: version,
        active: true,
    };
    e.storage().persistent().set(&key, &snapshot);
    bump_persistent(e, &key);
    write_record(e, &id, &record);
    TenantPolicyEvent {
        tenant_id: id,
        record,
        snapshot: snapshot.clone(),
    }
    .publish(e);
    Ok(snapshot)
}

pub(crate) fn prepare(
    e: &Env,
    request: &TenantCreationRequest,
) -> Result<(BytesN<32>, TenantPolicySnapshot, TenantRecord), TenantError> {
    network(e)?;
    let record = read_record(e, &request.tenant_id).ok_or(TenantError::NotFound)?;
    check_revision(&record, request.tenant_revision)?;
    if !record.active {
        return Err(TenantError::Inactive);
    }
    if record.policy_version != request.policy_version {
        return Err(TenantError::StaleRevision);
    }
    let snapshot =
        read_policy(e, &request.tenant_id, request.policy_version).ok_or(TenantError::NotFound)?;
    let code = code_approval(e, &snapshot.policy.account_wasm)?;
    account_factory::validate_creation_expiry(e, request.live_until_ledger)
        .map_err(|_| TenantError::InvalidExpiry)?;
    if e.storage().temporary().has(&TenantKey::TenantNonce(
        request.tenant_id.clone(),
        request.nonce.clone(),
    )) {
        return Err(TenantError::NonceUsed);
    }
    if request.bls_keys.len() < MIN_BLS_KEYS
        || request.bls_keys.len() > MAX_BLS_KEYS
        || request.guardians.len() > MAX_GUARDIANS
    {
        return Err(TenantError::InvalidCreation);
    }
    let challenge = creation_digest(
        e,
        &e.current_contract_address(),
        request,
        &snapshot.policy_hash,
        code.revision,
    );
    Ok((challenge, snapshot, record))
}
