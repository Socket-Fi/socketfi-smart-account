use crate::states::DataKey;
use socketfi_shared::{account_error::AccountError, tenant::TenantPolicySnapshot};
use soroban_sdk::{Bytes, BytesN, Env};

pub fn read_required(env: &Env) -> Result<TenantPolicySnapshot, AccountError> {
    env.storage()
        .instance()
        .get(&DataKey::TenantPolicy)
        .ok_or(AccountError::TenantPolicyMissing)
}

pub fn ensure_initialized(env: &Env) -> Result<(), AccountError> {
    if crate::TENANT_MODE {
        read_required(env)?;
    }
    Ok(())
}

pub fn validate_passkey_assertion_data(
    env: &Env,
    challenge: BytesN<32>,
    expected_rpid_hash: BytesN<32>,
    authenticator_data: Bytes,
    client_data_json: Bytes,
) -> Result<(), AccountError> {
    if crate::TENANT_MODE {
        let snapshot = read_required(env)?;
        if snapshot.policy.rp_id_hash != expected_rpid_hash {
            return Err(AccountError::InvalidRpIdHash);
        }
        socketfi_shared::tenant_webauthn::validate(
            env,
            &challenge,
            &expected_rpid_hash,
            &snapshot.policy.origin_hashes,
            &authenticator_data,
            &client_data_json,
        )
    } else {
        socketfi_shared::webauthn_validation::validate_passkey_assertion_data(
            env,
            challenge,
            expected_rpid_hash,
            authenticator_data,
            client_data_json,
        )
    }
}
