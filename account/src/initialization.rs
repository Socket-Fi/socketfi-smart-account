use crate::{
    guardians::{validate_guardians, write_guardians, write_paused, write_unpause_approved},
    states::{
        is_initialized, write_agg_bls_key, write_auth_config_nonce, write_evm_signer,
        write_factory, write_installed_wasm_hash, write_passkey, write_rpid_hash,
        write_stellar_signer,
    },
    validation::{
        validate_stellar_address_key, validate_verify_bls_key_set_pop, verify_evm_pop,
        verify_passkey_pop,
    },
};
use socketfi_shared::{
    account_error::AccountError,
    key_types::{BlsKeyWithPoP, EvmSignature, PasskeySignature},
    ttl::bump_instance,
};
use soroban_sdk::{Address, BytesN, Env, Vec};
#[allow(clippy::too_many_arguments)]
pub fn initialize(
    env: Env,
    challenge: BytesN<32>,
    passkey: Option<BytesN<65>>,
    passkey_sig: Option<PasskeySignature>,
    rpid_hash: Option<BytesN<32>>,
    stellar_signer: Option<BytesN<32>>,
    stellar_address: Option<Address>,
    evm_signer: Option<BytesN<20>>,
    evm_sig: Option<EvmSignature>,
    bls_keys_pop: Vec<BlsKeyWithPoP>,
    guardians: Vec<Address>,
    wasm_hash: BytesN<32>,
    factory: Address,
) -> Result<(), AccountError> {
    if is_initialized(&env) {
        return Err(AccountError::AlreadyInitialized);
    }

    validate_guardians(&guardians)?;
    for guardian in guardians.iter() {
        if guardian == env.current_contract_address() {
            return Err(AccountError::InvalidGuardian);
        }
    }

    // RP configuration belongs to the account, not its initial signer.
    // Keep the optional ABI field, but require it for every new account.
    let rpid_hash = rpid_hash.ok_or(AccountError::RpidNotFound)?;

    let passkey_configured = passkey.is_some() && passkey_sig.is_some();
    let passkey_absent = passkey.is_none() && passkey_sig.is_none();

    let stellar_configured = stellar_signer.is_some() && stellar_address.is_some();

    let stellar_absent = stellar_signer.is_none() && stellar_address.is_none();

    let evm_configured = evm_signer.is_some() && evm_sig.is_some();

    let evm_absent = evm_signer.is_none() && evm_sig.is_none();

    if !passkey_configured && !passkey_absent {
        return Err(AccountError::InvalidConfig);
    }

    if !stellar_configured && !stellar_absent {
        return Err(AccountError::InvalidConfig);
    }

    if !evm_configured && !evm_absent {
        return Err(AccountError::InvalidConfig);
    }

    /*
     * Every SocketFi account must have at least one owner
     * authentication method.
     */
    let configured_count =
        u32::from(passkey_configured) + u32::from(stellar_configured) + u32::from(evm_configured);
    if configured_count != 1 {
        return Err(AccountError::InvalidConfig);
    }

    /* Install passkey owner. */
    /* Install Stellar owner. */
    /* Install EVM owner. */
    match (passkey, passkey_sig) {
        (Some(passkey), Some(passkey_sig)) => {
            verify_passkey_pop(
                &env,
                challenge.clone(),
                passkey.clone(),
                passkey_sig,
                rpid_hash.clone(),
            )?;

            write_passkey(&env, &passkey);
        }

        (None, None) => {}

        _ => {
            return Err(AccountError::InvalidConfig);
        }
    }

    /*
     * Configure native Stellar ownership.
     */
    match (stellar_signer, stellar_address) {
        (Some(stellar_signer), Some(stellar_address)) => {
            validate_stellar_address_key(&stellar_address, &stellar_signer)?;

            write_stellar_signer(&env, &stellar_signer);
        }

        (None, None) => {}

        _ => {
            return Err(AccountError::InvalidConfig);
        }
    }

    /*
     * Install the EVM owner after verifying proof of possession.
     */
    match (evm_signer, evm_sig) {
        (Some(evm_signer), Some(evm_sig)) => {
            verify_evm_pop(&env, challenge.clone(), evm_signer.clone(), evm_sig)?;

            write_evm_signer(&env, &evm_signer);
        }

        (None, None) => {}

        _ => {
            return Err(AccountError::InvalidConfig);
        }
    }

    let bls_agg = validate_verify_bls_key_set_pop(&env, challenge, bls_keys_pop)?;

    write_agg_bls_key(&env, &bls_agg)?;
    write_rpid_hash(&env, &rpid_hash);

    write_guardians(&env, guardians);

    write_installed_wasm_hash(&env, &wasm_hash);
    write_factory(&env, &factory);

    write_paused(&env, false);

    write_unpause_approved(&env, false);
    write_auth_config_nonce(&env, 0);
    bump_instance(&env);

    Ok(())
}
