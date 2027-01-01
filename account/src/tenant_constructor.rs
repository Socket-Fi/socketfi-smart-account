#[soroban_sdk::contractimpl]
impl Account {
    pub fn __constructor(
        env: Env,
        init: socketfi_shared::tenant::TenantAccountInit,
    ) -> Result<(), AccountError> {
        use socketfi_shared::{
            constants::MAX_CREATION_WINDOW_LEDGERS, key_types::extract_bls_keys, tenant::*,
        };
        use soroban_sdk::address_payload::AddressPayload;
        if crate::states::is_initialized(&env) {
            return Err(AccountError::AlreadyInitialized);
        }
        let invalid = AccountError::InvalidTenantInitialization;
        // A constructor is invoked by its deployer; require that exact factory,
        // not a caller-supplied address. No re-entrant calls into the factory.
        if !matches!(
            AddressPayload::from_address(&init.factory),
            Some(AddressPayload::ContractIdHash(_))
        ) {
            return Err(invalid);
        }
        init.factory
            .require_auth_for_args(soroban_sdk::IntoVal::into_val(
                &(init.challenge.clone(),),
                &env,
            ));
        if env
            .deployer()
            .with_address(init.factory.clone(), init.challenge.clone())
            .deployed_address()
            != env.current_contract_address()
        {
            return Err(invalid);
        }
        let request = &init.request;
        let snapshot = &init.snapshot;
        validate_policy_shape(&env, &snapshot.policy).map_err(|_| invalid)?;
        if request.tenant_id == BytesN::from_array(&env, &[0; 32])
            || request.tenant_id != snapshot.tenant_id
            || request.policy_version != snapshot.policy_version
            || request.policy_version == 0
            || request.tenant_revision == 0
            || init.code_revision == 0
            || policy_digest(
                &env,
                &init.factory,
                &snapshot.tenant_id,
                snapshot.policy_version,
                &snapshot.policy,
            ) != snapshot.policy_hash
            || creation_digest(
                &env,
                &init.factory,
                request,
                &snapshot.policy_hash,
                init.code_revision,
            ) != init.challenge
            || extract_bls_keys(&env, init.proofs.bls_keys.clone()) != request.bls_keys
        {
            return Err(invalid);
        }
        let duration = request
            .live_until_ledger
            .checked_sub(env.ledger().sequence())
            .ok_or(AccountError::CreationProofExpired)?;
        if duration > MAX_CREATION_WINDOW_LEDGERS || duration > env.storage().max_ttl() {
            return Err(AccountError::InvalidCreationExpiry);
        }
        let (pk, pk_sig, stellar, stellar_addr, evm, evm_sig) =
            match (request.owner.clone(), init.proofs.owner) {
                (TenantOwner::Passkey(key), TenantOwnerProof::Passkey(proof)) => {
                    (Some(key), Some(proof), None, None, None, None)
                }
                (TenantOwner::Stellar(owner), TenantOwnerProof::Stellar) => (
                    None,
                    None,
                    Some(owner.public_key),
                    Some(owner.address),
                    None,
                    None,
                ),
                (TenantOwner::Evm(key), TenantOwnerProof::Evm(proof)) => {
                    (None, None, None, None, Some(key), Some(proof))
                }
                _ => return Err(invalid),
            };
        // The trusted factory has checked its live registry and, for Stellar,
        // native owner authorization over this challenge. All PoPs are verified
        // here. Failed initialization rolls back the snapshot as well.
        env.storage()
            .instance()
            .set(&crate::states::DataKey::TenantPolicy, snapshot);
        crate::initialization::initialize(
            env,
            init.challenge,
            pk,
            pk_sig,
            Some(snapshot.policy.rp_id_hash.clone()),
            stellar,
            stellar_addr,
            evm,
            evm_sig,
            init.proofs.bls_keys,
            request.guardians.clone(),
            snapshot.policy.account_wasm.clone(),
            init.factory,
        )
    }

    pub fn get_tenant_policy(
        env: Env,
    ) -> Result<socketfi_shared::tenant::TenantPolicySnapshot, AccountError> {
        bump_instance(&env);
        crate::tenant_policy::read_required(&env)
    }
}
