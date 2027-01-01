use crate::{
    account_factory::{
        is_registered_account as read_registered_account, read_creation_pop_challenge,
        read_expected_network, write_create_account, write_creation_nonce_used,
        write_expected_network, write_registered_account, write_rpid_hash,
    },
    contract_trait::FactoryTrait,
};
use socketfi_access::access::{authenticate_admin, has_admin, read_admin, write_admin};
use socketfi_shared::{
    account_error::AccountError,
    events,
    key_types::{extract_bls_keys, BlsKeyWithPoP, EvmSignature, PasskeySignature},
};

use soroban_sdk::{contract, contractimpl, Address, BytesN, Env, String, Symbol, Vec};
use upgrade::{
    authorize_governance_action, cancel_upgrade_proposal, create_upgrade_proposal,
    errors::UpgradeError, execute_upgrade, init_account_wasm_hash, init_factory_wasm_hash,
    init_governance_voters, read_account_wasm_hash, upgrade_add_voter, upgrade_remove_voter,
    write_cast_vote,
};

/// Factory contract for account deployment and account-version governance.
#[contract]
pub struct FactoryContract;

#[contractimpl]
impl FactoryTrait for FactoryContract {
    /// Initializes the factory with admin, RP ID, and initial account WASM hash.
    fn __constructor(
        e: Env,
        admin: Address,
        rpid: String,
        network: Symbol,
        factory_wasm: BytesN<32>,
        account_wasm: BytesN<32>,
        voters: Vec<Address>,
    ) -> Result<(), UpgradeError> {
        if has_admin(&e) {
            return Err(UpgradeError::AlreadyInitialized);
        }
        let mut admin_is_voter = false;
        for voter in voters.iter() {
            if voter == admin {
                admin_is_voter = true;
            }
        }
        if !admin_is_voter {
            return Err(UpgradeError::AdminMustBeVoter);
        }

        write_admin(&e, &admin);
        write_rpid_hash(&e, &rpid);
        write_expected_network(&e, &network).map_err(|_| UpgradeError::InvalidNetwork)?;
        init_account_wasm_hash(&e, &account_wasm)?;
        init_factory_wasm_hash(&e, &factory_wasm);
        init_governance_voters(&e, &voters)?;

        Ok(())
    }

    /// Deploys and initializes a new account after verifying creation proofs.
    fn create_account(
        e: Env,
        passkey: Option<BytesN<65>>,
        passkey_sig: Option<PasskeySignature>,
        stellar_signer: Option<BytesN<32>>,
        stellar_address: Option<Address>,
        evm_signer: Option<BytesN<20>>,
        evm_sig: Option<EvmSignature>,

        bls_keys_pop: Vec<BlsKeyWithPoP>,
        nonce: BytesN<32>,
        network: Symbol,
        guardians: Vec<Address>,
        live_until_ledger: u32,
    ) -> Result<Address, AccountError> {
        let bls_keys = extract_bls_keys(&e, bls_keys_pop.clone());
        let challenge = read_creation_pop_challenge(
            &e,
            passkey.clone(),
            stellar_signer.clone(),
            evm_signer.clone(),
            bls_keys.clone(),
            &nonce,
            &network,
            guardians.clone(),
            live_until_ledger,
        )?;

        let account_address = write_create_account(
            &e,
            challenge,
            passkey.clone(),
            passkey_sig,
            stellar_signer.clone(),
            stellar_address,
            evm_signer.clone(),
            evm_sig,
            bls_keys_pop.clone(),
            guardians,
        )?;

        write_creation_nonce_used(&e, &nonce, live_until_ledger)?;
        write_registered_account(&e, &account_address);
        let account_wasm =
            read_account_wasm_hash(&e).ok_or(AccountError::AccountVersionNotFound)?;

        events::AccountCreationEvent {
            account: account_address.clone(),
            passkey,
            stellar_signer,
            evm_signer,
            bls_keys,
        }
        .publish(&e);
        events::AccountRegisteredEvent {
            account: account_address.clone(),
            network,
            nonce,
            wasm: account_wasm,
        }
        .publish(&e);

        Ok(account_address)
    }

    /// Updates the factory admin.
    fn update_admin(
        e: Env,
        new_admin: Address,
        approvals: Vec<Address>,
    ) -> Result<(), UpgradeError> {
        authenticate_admin(&e);
        authorize_governance_action(&e, &approvals)?;
        if !upgrade::voters::is_voter(&e, &new_admin) {
            return Err(UpgradeError::AdminMustBeVoter);
        }
        write_admin(&e, &new_admin);

        events::UpdateAdminEvent {
            value: new_admin.clone(),
        }
        .publish(&e);
        Ok(())
    }

    /// Creates a account upgrade proposal.
    fn propose_upgrade(
        e: Env,
        proposal_type: String,
        new_wasm_hash: BytesN<32>,
    ) -> Result<(), UpgradeError> {
        authenticate_admin(&e);
        create_upgrade_proposal(&e, proposal_type, &new_wasm_hash)?;
        Ok(())
    }

    /// Casts a vote for an active account upgrade proposal.
    fn cast_vote(e: Env, voter: Address, wasm_hash: BytesN<32>) -> Result<(), UpgradeError> {
        voter.require_auth();
        write_cast_vote(&e, &voter, &wasm_hash)?;
        Ok(())
    }

    /// Executes an approved account upgrade proposal.
    fn apply_upgrade(e: Env) -> Result<BytesN<32>, UpgradeError> {
        execute_upgrade(&e)
    }

    /// Cancels the active account upgrade proposal.
    fn cancel_proposal(e: Env, approvals: Vec<Address>) -> Result<(), UpgradeError> {
        authenticate_admin(&e);
        authorize_governance_action(&e, &approvals)?;
        cancel_upgrade_proposal(&e)?;
        Ok(())
    }

    /// Adds a governance voter.
    fn add_voter(e: Env, voter: Address, approvals: Vec<Address>) -> Result<(), UpgradeError> {
        authenticate_admin(&e);
        upgrade_add_voter(&e, &voter, &approvals)?;

        events::AddVoterEvent {
            value: voter.clone(),
        }
        .publish(&e);

        Ok(())
    }

    /// Removes a governance voter.
    fn remove_voter(e: Env, voter: Address, approvals: Vec<Address>) -> Result<(), UpgradeError> {
        authenticate_admin(&e);
        if read_admin(&e) == Some(voter.clone()) {
            return Err(UpgradeError::AdminMustBeVoter);
        }
        upgrade_remove_voter(&e, &voter, &approvals)?;

        events::RemoveVoterEvent {
            value: voter.clone(),
        }
        .publish(&e);

        Ok(())
    }

    /// Returns the currently approved account WASM hash.
    fn get_latest_account_wasm(e: Env) -> Result<BytesN<32>, UpgradeError> {
        read_account_wasm_hash(&e).ok_or(UpgradeError::NotFound)
    }

    /// Returns the deterministic account creation proof challenge.
    fn get_pop_challenge(
        e: Env,
        passkey: Option<BytesN<65>>,
        stellar_signer: Option<BytesN<32>>,
        evm_signer: Option<BytesN<20>>,
        bls_keys: Vec<BytesN<96>>,
        nonce: BytesN<32>,
        network: Symbol,
        guardians: Vec<Address>,
        live_until_ledger: u32,
    ) -> Result<BytesN<32>, AccountError> {
        read_creation_pop_challenge(
            &e,
            passkey,
            stellar_signer,
            evm_signer,
            bls_keys,
            &nonce,
            &network,
            guardians,
            live_until_ledger,
        )
    }

    fn is_registered_account(e: Env, account: Address) -> bool {
        read_registered_account(&e, &account)
    }

    fn get_network(e: Env) -> Option<Symbol> {
        read_expected_network(&e)
    }

    /// Returns the current factory admin.
    fn get_admin(e: Env) -> Option<Address> {
        read_admin(&e)
    }
}

use crate::tenants::*;
use socketfi_shared::{
    tenant::*,
    ttl::{bump_instance, bump_persistent},
};
use soroban_sdk::IntoVal;

#[contractimpl]
impl FactoryContract {
    /// Upgrade voting delay on the actual network: 60 seconds on TESTNET,
    /// seven days on PUBLIC and all other network identities.
    pub fn get_upgrade_voting_duration(e: Env) -> u64 {
        upgrade::upgrade_voting_duration(&e)
    }

    /// Separate catalog: never updates get_latest_account_wasm or hosted creation.
    pub fn set_tenant_code(
        e: Env,
        wasm: BytesN<32>,
        expected_revision: u64,
        approved: bool,
        approvals: Vec<Address>,
    ) -> Result<(), TenantError> {
        govern(&e, &approvals)?;
        if wasm == BytesN::from_array(&e, &[0; 32]) {
            return Err(TenantError::InvalidPolicy);
        }
        let key = TenantKey::TenantCode(wasm.clone());
        let old: Option<TenantCodeApproval> = e.storage().persistent().get(&key);
        let current_revision = old.map_or(0, |value| value.revision);
        if current_revision != expected_revision {
            return Err(TenantError::StaleRevision);
        }
        let revision = next_revision(current_revision)?;
        e.storage()
            .persistent()
            .set(&key, &TenantCodeApproval { approved, revision });
        bump_persistent(&e, &key);
        TenantCodeEvent {
            wasm,
            approved,
            revision,
        }
        .publish(&e);
        Ok(())
    }

    /// PUBLIC activation and all production policy revisions require governance.
    pub fn publish_tenant_policy(
        e: Env,
        tenant_id: BytesN<32>,
        expected_revision: u64,
        authority: Address,
        policy: TenantPolicy,
        approvals: Vec<Address>,
    ) -> Result<TenantPolicySnapshot, TenantError> {
        govern(&e, &approvals)?;
        publish_policy(&e, tenant_id, expected_revision, authority, policy)
    }

    /// Legacy compatibility only. New integrations use provisioning policy_signers.
    /// Disable the legacy registrar when migrating an existing deployment.
    pub fn set_testnet_registrar(
        e: Env,
        registrar: Option<Address>,
        approvals: Vec<Address>,
    ) -> Result<(), TenantError> {
        govern(&e, &approvals)?;
        if network(&e)? != Symbol::new(&e, "TESTNET") {
            return Err(TenantError::InvalidNetwork);
        }
        if registrar == Some(e.current_contract_address()) {
            return Err(TenantError::InvalidPolicy);
        }
        e.storage()
            .instance()
            .set(&TenantKey::TestnetRegistrar, &registrar);
        bump_instance(&e);
        TenantRegistrarEvent { registrar }.publish(&e);
        Ok(())
    }

    /// Legacy Testnet registration. New integrations use provision_tenant.
    pub fn register_test_tenant(
        e: Env,
        tenant_id: BytesN<32>,
        authority: Address,
        policy: TenantPolicy,
    ) -> Result<TenantPolicySnapshot, TenantError> {
        if network(&e)? != Symbol::new(&e, "TESTNET") {
            return Err(TenantError::InvalidNetwork);
        }
        let registrar: Option<Address> = e
            .storage()
            .instance()
            .get(&TenantKey::TestnetRegistrar)
            .flatten();
        registrar
            .ok_or(TenantError::RegistrarUnavailable)?
            .require_auth();
        // Self-service registration cannot edit/reactivate an existing tenant.
        if read_record(&e, &tenant_id).is_some() {
            return Err(TenantError::StaleRevision);
        }
        publish_policy(&e, tenant_id, 0, authority, policy)
    }

    /// Grants require admin plus governance; revocation requires admin and can
    /// take effect immediately. Both networks enforce identical role checks.
    pub fn set_policy_signer(
        e: Env,
        policy_signer: Address,
        expected_revision: u64,
        active: bool,
        approvals: Vec<Address>,
    ) -> Result<TenantPolicySigner, TenantError> {
        network(&e)?;
        if active {
            govern(&e, &approvals)?;
        } else {
            authenticate_admin(&e);
        }
        if policy_signer == e.current_contract_address() {
            return Err(TenantError::InvalidPolicy);
        }
        let revision = read_policy_signer(&e, &policy_signer).map_or(0, |state| state.revision);
        if revision != expected_revision {
            return Err(TenantError::StaleRevision);
        }
        let state = TenantPolicySigner {
            active,
            revision: next_revision(revision)?,
        };
        let key = TenantKey::TenantPolicySigner(policy_signer.clone());
        e.storage().persistent().set(&key, &state);
        bump_persistent(&e, &key);
        TenantPolicySignerEvent {
            policy_signer,
            state: state.clone(),
        }
        .publish(&e);
        Ok(state)
    }

    pub fn get_policy_signer(e: Env, policy_signer: Address) -> Option<TenantPolicySigner> {
        read_policy_signer(&e, &policy_signer)
    }

    /// Shared provisioning path. The policy_signer verifies business/domain policy
    /// off-chain; this call enforces its role, revisions and immutable snapshots.
    /// It cannot change authority/code or reactivate suspended tenants.
    pub fn provision_tenant(
        e: Env,
        policy_signer: Address,
        signer_revision: u64,
        tenant_id: BytesN<32>,
        expected_revision: u64,
        authority: Address,
        policy: TenantPolicy,
    ) -> Result<TenantPolicySnapshot, TenantError> {
        network(&e)?;
        let role =
            read_policy_signer(&e, &policy_signer).ok_or(TenantError::PolicySignerUnavailable)?;
        if !role.active {
            return Err(TenantError::PolicySignerUnavailable);
        }
        if role.revision != signer_revision {
            return Err(TenantError::StaleRevision);
        }
        policy_signer.require_auth();
        if let Some(record) = read_record(&e, &tenant_id) {
            check_revision(&record, expected_revision)?;
            if !record.active {
                return Err(TenantError::Inactive);
            }
            let previous =
                read_policy(&e, &tenant_id, record.policy_version).ok_or(TenantError::NotFound)?;
            if authority != record.authority
                || policy.account_wasm != previous.policy.account_wasm
                || policy.schema_version != previous.policy.schema_version
                || policy == previous.policy
            {
                return Err(TenantError::InvalidPolicy);
            }
        }
        publish_policy(&e, tenant_id, expected_revision, authority, policy)
    }

    /// Suspension blocks creation only. Reactivation requires governance.
    pub fn set_tenant_active(
        e: Env,
        tenant_id: BytesN<32>,
        expected_revision: u64,
        active: bool,
        approvals: Vec<Address>,
    ) -> Result<(), TenantError> {
        network(&e)?;
        if active {
            govern(&e, &approvals)?;
        } else {
            authenticate_admin(&e);
        }
        let mut record = read_record(&e, &tenant_id).ok_or(TenantError::NotFound)?;
        check_revision(&record, expected_revision)?;
        record.revision = next_revision(record.revision)?;
        record.active = active;
        write_record(&e, &tenant_id, &record);
        TenantStateEvent { tenant_id, record }.publish(&e);
        Ok(())
    }

    pub fn set_tenant_authority(
        e: Env,
        tenant_id: BytesN<32>,
        expected_revision: u64,
        authority: Address,
        approvals: Vec<Address>,
    ) -> Result<(), TenantError> {
        govern(&e, &approvals)?;
        if authority == e.current_contract_address() {
            return Err(TenantError::InvalidPolicy);
        }
        let mut record = read_record(&e, &tenant_id).ok_or(TenantError::NotFound)?;
        check_revision(&record, expected_revision)?;
        record.revision = next_revision(record.revision)?;
        record.authority = authority;
        write_record(&e, &tenant_id, &record);
        TenantStateEvent { tenant_id, record }.publish(&e);
        Ok(())
    }

    pub fn get_tenant_code(e: Env, wasm: BytesN<32>) -> Option<TenantCodeApproval> {
        bump_instance(&e);
        let key = TenantKey::TenantCode(wasm);
        let result = e.storage().persistent().get(&key);
        if result.is_some() {
            bump_persistent(&e, &key);
        }
        result
    }

    pub fn get_tenant(e: Env, tenant_id: BytesN<32>) -> Option<TenantRecord> {
        bump_instance(&e);
        read_record(&e, &tenant_id)
    }

    pub fn get_tenant_policy(
        e: Env,
        tenant_id: BytesN<32>,
        version: u32,
    ) -> Option<TenantPolicySnapshot> {
        bump_instance(&e);
        read_policy(&e, &tenant_id, version)
    }

    pub fn get_account_tenant(e: Env, account: Address) -> Option<TenantAccountRegistration> {
        bump_instance(&e);
        let key = TenantKey::TenantAccount(account);
        let result = e.storage().persistent().get(&key);
        if result.is_some() {
            bump_persistent(&e, &key);
        }
        result
    }

    pub fn get_tenant_challenge(
        e: Env,
        request: TenantCreationRequest,
    ) -> Result<BytesN<32>, TenantError> {
        Ok(prepare(&e, &request)?.0)
    }

    pub fn create_tenant_account(
        e: Env,
        request: TenantCreationRequest,
        proofs: TenantCreationProofs,
    ) -> Result<Address, TenantError> {
        let (challenge, snapshot, record) = prepare(&e, &request)?;
        if proofs.bls_keys.len() != request.bls_keys.len()
            || extract_bls_keys(&e, proofs.bls_keys.clone()) != request.bls_keys
        {
            return Err(TenantError::InvalidCreation);
        }
        match (&request.owner, &proofs.owner) {
            (TenantOwner::Passkey(_), TenantOwnerProof::Passkey(_))
            | (TenantOwner::Evm(_), TenantOwnerProof::Evm(_))
            | (TenantOwner::Stellar(_), TenantOwnerProof::Stellar) => {}
            _ => return Err(TenantError::InvalidCreation),
        }
        // Reserve before external authorization/constructor calls; failure rolls
        // back the whole invocation, including nonce and canonical registration.
        let nonce_key = TenantKey::TenantNonce(request.tenant_id.clone(), request.nonce.clone());
        e.storage().temporary().set(&nonce_key, &true);
        let ttl = request.live_until_ledger - e.ledger().sequence();
        e.storage().temporary().extend_ttl(&nonce_key, ttl, ttl);
        record
            .authority
            .require_auth_for_args((challenge.clone(),).into_val(&e));
        if let TenantOwner::Stellar(owner) = &request.owner {
            owner
                .address
                .require_auth_for_args((challenge.clone(),).into_val(&e));
        }
        let init = TenantAccountInit {
            factory: e.current_contract_address(),
            code_revision: code_approval(&e, &snapshot.policy.account_wasm)?.revision,
            challenge: challenge.clone(),
            request: request.clone(),
            proofs,
            snapshot: snapshot.clone(),
        };
        let deployer = e.deployer().with_current_contract(challenge.clone());
        // Constructor calls are below a host deployment frame, so authorize
        // this exact new account/challenge explicitly rather than relying on
        // direct-invoker authorization.
        e.authorize_as_current_contract(Vec::from_array(
            &e,
            [soroban_sdk::auth::InvokerContractAuthEntry::Contract(
                soroban_sdk::auth::SubContractInvocation {
                    context: soroban_sdk::auth::ContractContext {
                        contract: deployer.deployed_address(),
                        fn_name: soroban_sdk::Symbol::new(&e, "__constructor"),
                        args: (challenge,).into_val(&e),
                    },
                    sub_invocations: Vec::new(&e),
                },
            )],
        ));
        let account = deployer.deploy_v2(snapshot.policy.account_wasm.clone(), (init,));
        let client = TenantAccountClient::new(&e, &account);
        if client.try_get_tenant_policy() != Ok(Ok(snapshot.clone()))
            || client.try_get_factory() != Ok(Ok(Some(e.current_contract_address())))
        {
            return Err(TenantError::AccountPolicyMismatch);
        }
        write_registered_account(&e, &account);
        let registration = TenantAccountRegistration {
            tenant_id: snapshot.tenant_id.clone(),
            policy_version: snapshot.policy_version,
            policy_hash: snapshot.policy_hash.clone(),
            account_wasm: snapshot.policy.account_wasm.clone(),
        };
        let key = TenantKey::TenantAccount(account.clone());
        e.storage().persistent().set(&key, &registration);
        bump_persistent(&e, &key);
        let (passkey, stellar_signer, evm_signer) = match request.owner {
            TenantOwner::Passkey(key) => (Some(key), None, None),
            TenantOwner::Stellar(owner) => (None, Some(owner.public_key), None),
            TenantOwner::Evm(address) => (None, None, Some(address)),
        };
        events::AccountCreationEvent {
            account: account.clone(),
            passkey,
            stellar_signer,
            evm_signer,
            bls_keys: request.bls_keys,
        }
        .publish(&e);
        events::AccountRegisteredEvent {
            account: account.clone(),
            network: network(&e)?,
            nonce: request.nonce,
            wasm: snapshot.policy.account_wasm.clone(),
        }
        .publish(&e);
        TenantAccountEvent {
            account: account.clone(),
            registration,
        }
        .publish(&e);
        Ok(account)
    }
}
