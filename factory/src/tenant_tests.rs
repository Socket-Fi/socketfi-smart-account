extern crate std;
use crate::contract::{FactoryContract, FactoryContractClient};
use socketfi_shared::tenant::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    Address, Bytes, BytesN, Env, String, Symbol, Vec,
};

fn setup(public: bool) -> (Env, Address, Vec<Address>) {
    let e = Env::default();
    let phrase: &[u8] = if public {
        b"Public Global Stellar Network ; September 2015"
    } else {
        b"Test SDF Network ; September 2015"
    };
    e.ledger()
        .set_network_id(e.crypto().sha256(&Bytes::from_slice(&e, phrase)).to_array());
    e.ledger().set_sequence_number(1000);
    let voters = Vec::from_array(
        &e,
        [
            Address::generate(&e),
            Address::generate(&e),
            Address::generate(&e),
        ],
    );
    let f = e.register(
        FactoryContract,
        (
            voters.get(0).unwrap(),
            String::from_str(&e, "socket.fi"),
            Symbol::new(&e, if public { "PUBLIC" } else { "TESTNET" }),
            BytesN::from_array(&e, &[8; 32]),
            BytesN::from_array(&e, &[9; 32]),
            voters.clone(),
        ),
    );
    (e, f, voters)
}

fn policy(e: &Env) -> TenantPolicy {
    TenantPolicy {
        schema_version: 1,
        rp_id_hash: BytesN::from_array(e, &[1; 32]),
        origin_hashes: Vec::from_array(
            e,
            [
                BytesN::from_array(e, &[2; 32]),
                BytesN::from_array(e, &[3; 32]),
            ],
        ),
        account_wasm: BytesN::from_array(e, &[4; 32]),
    }
}

fn provision(e: &Env, f: &Address, voters: &Vec<Address>) -> TenantCreationRequest {
    e.mock_all_auths();
    let c = FactoryContractClient::new(e, f);
    let p = policy(e);
    c.set_tenant_code(&p.account_wasm, &0, &true, voters);
    let id = BytesN::from_array(e, &[5; 32]);
    c.publish_tenant_policy(&id, &0, &Address::generate(e), &p, voters);
    TenantCreationRequest {
        tenant_id: id,
        policy_version: 1,
        tenant_revision: 1,
        owner: TenantOwner::Evm(BytesN::from_array(e, &[6; 20])),
        bls_keys: Vec::from_array(
            e,
            [
                BytesN::from_array(e, &[1; 96]),
                BytesN::from_array(e, &[2; 96]),
            ],
        ),
        guardians: Vec::new(e),
        nonce: BytesN::from_array(e, &[7; 32]),
        live_until_ledger: 1120,
    }
}

#[test]
fn tenant_operations_require_real_admin_and_voter_authorization() {
    let (e, f, voters) = setup(false);
    let c = FactoryContractClient::new(&e, &f);
    assert!(c
        .try_set_tenant_code(&policy(&e).account_wasm, &0, &true, &voters)
        .is_err());
    e.mock_all_auths();
    assert_eq!(
        c.try_set_tenant_code(&policy(&e).account_wasm, &0, &true, &Vec::new(&e)),
        Err(Ok(TenantError::GovernanceRequired))
    );
    let duplicated = Vec::from_array(
        &e,
        [
            voters.get(0).unwrap(),
            voters.get(0).unwrap(),
            voters.get(0).unwrap(),
        ],
    );
    assert_eq!(
        c.try_set_tenant_code(&policy(&e).account_wasm, &0, &true, &duplicated),
        Err(Ok(TenantError::GovernanceRequired))
    );
    c.set_tenant_code(&policy(&e).account_wasm, &0, &true, &voters);
    let auths = e.auths();
    assert_eq!(auths.len(), 4); // admin also authorizes as a voter
    for voter in voters.iter() {
        assert!(auths.iter().any(|entry| entry.0 == voter));
    }
}

#[test]
fn policies_are_versioned_immutable_and_do_not_change_hosted_configuration() {
    let (e, f, voters) = setup(false);
    let mut request = provision(&e, &f, &voters);
    let c = FactoryContractClient::new(&e, &f);
    let first = c.get_tenant_policy(&request.tenant_id, &1).unwrap();
    let authority = c.get_tenant(&request.tenant_id).unwrap().authority;
    let mut changed = policy(&e);
    changed.rp_id_hash = BytesN::from_array(&e, &[10; 32]);
    let second = c.publish_tenant_policy(&request.tenant_id, &1, &authority, &changed, &voters);
    assert_eq!(second.policy_version, 2);
    assert_ne!(first.policy_hash, second.policy_hash);
    assert_eq!(c.get_tenant_policy(&request.tenant_id, &1), Some(first));
    assert_eq!(
        c.try_get_tenant_challenge(&request),
        Err(Ok(TenantError::StaleRevision))
    );
    request.tenant_revision = 2;
    assert_eq!(
        c.try_get_tenant_challenge(&request),
        Err(Ok(TenantError::StaleRevision))
    );
    request.policy_version = 2;
    assert!(c.try_get_tenant_challenge(&request).is_ok());
    assert_eq!(
        c.get_latest_account_wasm(),
        BytesN::from_array(&e, &[9; 32])
    );
    e.as_contract(&f, || {
        assert_eq!(
            crate::account_factory::read_rpid_hash(&e).unwrap(),
            e.crypto()
                .sha256(&Bytes::from_slice(&e, b"socket.fi"))
                .to_array()
        )
    });
    assert_eq!(
        c.try_publish_tenant_policy(&request.tenant_id, &1, &authority, &changed, &voters),
        Err(Ok(TenantError::StaleRevision))
    );
}

#[test]
fn origin_policy_is_bounded_canonical_and_requires_approved_code() {
    let (e, f, voters) = setup(false);
    e.mock_all_auths();
    let c = FactoryContractClient::new(&e, &f);
    let id = BytesN::from_array(&e, &[5; 32]);
    let authority = Address::generate(&e);
    let p = policy(&e);
    assert_eq!(
        c.try_publish_tenant_policy(&id, &0, &authority, &p, &voters),
        Err(Ok(TenantError::CodeNotApproved))
    );
    c.set_tenant_code(&p.account_wasm, &0, &true, &voters);
    for count in [0, 9] {
        let mut invalid = p.clone();
        invalid.origin_hashes = Vec::new(&e);
        for n in 1..=count {
            invalid
                .origin_hashes
                .push_back(BytesN::from_array(&e, &[n; 32]));
        }
        assert_eq!(
            c.try_publish_tenant_policy(&id, &0, &authority, &invalid, &voters),
            Err(Ok(TenantError::InvalidPolicy))
        );
    }
    for origins in [[3, 2], [2, 2], [0, 2]] {
        let mut invalid = p.clone();
        invalid.origin_hashes = Vec::from_array(
            &e,
            [
                BytesN::from_array(&e, &[origins[0]; 32]),
                BytesN::from_array(&e, &[origins[1]; 32]),
            ],
        );
        assert_eq!(
            c.try_publish_tenant_policy(&id, &0, &authority, &invalid, &voters),
            Err(Ok(TenantError::InvalidPolicy))
        );
    }
    let mut invalid = p.clone();
    invalid.schema_version = 2;
    assert_eq!(
        c.try_publish_tenant_policy(&id, &0, &authority, &invalid, &voters),
        Err(Ok(TenantError::InvalidPolicy))
    );
    assert!(c.get_tenant(&id).is_none());
}

#[test]
fn suspension_reactivation_and_authority_changes_invalidate_prepared_requests() {
    let (e, f, voters) = setup(false);
    let mut r = provision(&e, &f, &voters);
    let c = FactoryContractClient::new(&e, &f);
    let original = c.get_tenant_challenge(&r);
    c.set_tenant_active(&r.tenant_id, &1, &false, &Vec::new(&e));
    r.tenant_revision = 2;
    assert_eq!(
        c.try_get_tenant_challenge(&r),
        Err(Ok(TenantError::Inactive))
    );
    assert_eq!(
        c.try_set_tenant_active(&r.tenant_id, &2, &true, &Vec::new(&e)),
        Err(Ok(TenantError::GovernanceRequired))
    );
    c.set_tenant_active(&r.tenant_id, &2, &true, &voters);
    r.tenant_revision = 3;
    assert_ne!(original, c.get_tenant_challenge(&r));
    c.set_tenant_authority(&r.tenant_id, &3, &Address::generate(&e), &voters);
    assert_eq!(
        c.try_get_tenant_challenge(&r),
        Err(Ok(TenantError::StaleRevision))
    );
    r.tenant_revision = 4;
    assert!(c.try_get_tenant_challenge(&r).is_ok());
    let p = policy(&e);
    c.set_tenant_code(&p.account_wasm, &1, &false, &voters);
    assert_eq!(
        c.try_get_tenant_challenge(&r),
        Err(Ok(TenantError::CodeNotApproved))
    );
    c.set_tenant_code(&p.account_wasm, &2, &true, &voters);
    assert_eq!(
        c.try_set_tenant_code(&p.account_wasm, &1, &true, &voters),
        Err(Ok(TenantError::StaleRevision))
    );
    assert_eq!(c.get_tenant_code(&p.account_wasm).unwrap().revision, 3);
    assert_ne!(original, c.get_tenant_challenge(&r));
}

#[test]
fn creation_challenge_commits_to_owner_recovery_guardians_nonce_expiry_and_tenant() {
    let (e, f, voters) = setup(false);
    let r = provision(&e, &f, &voters);
    let c = FactoryContractClient::new(&e, &f);
    let original = c.get_tenant_challenge(&r);
    let mut variants = std::vec::Vec::new();
    let mut changed = r.clone();
    changed.owner = TenantOwner::Evm(BytesN::from_array(&e, &[11; 20]));
    variants.push(changed);
    let mut changed = r.clone();
    changed.nonce = BytesN::from_array(&e, &[12; 32]);
    variants.push(changed);
    let mut changed = r.clone();
    changed.live_until_ledger -= 1;
    variants.push(changed);
    let mut changed = r.clone();
    changed.bls_keys.set(0, BytesN::from_array(&e, &[13; 96]));
    variants.push(changed);
    let mut changed = r.clone();
    changed.guardians.push_back(Address::generate(&e));
    variants.push(changed);
    let mut changed = r.clone();
    changed.tenant_id = BytesN::from_array(&e, &[14; 32]);
    c.publish_tenant_policy(
        &changed.tenant_id,
        &0,
        &Address::generate(&e),
        &policy(&e),
        &voters,
    );
    variants.push(changed);
    for changed in variants {
        assert_ne!(original, c.get_tenant_challenge(&changed));
    }
    let mut expired = r.clone();
    expired.live_until_ledger = 999;
    assert_eq!(
        c.try_get_tenant_challenge(&expired),
        Err(Ok(TenantError::InvalidExpiry))
    );
    expired.live_until_ledger = 1121;
    assert_eq!(
        c.try_get_tenant_challenge(&expired),
        Err(Ok(TenantError::InvalidExpiry))
    );
    expired = r.clone();
    expired.bls_keys = Vec::new(&e);
    assert_eq!(
        c.try_get_tenant_challenge(&expired),
        Err(Ok(TenantError::InvalidCreation))
    );
}

#[test]
fn self_service_is_registrar_authorized_and_only_on_actual_testnet() {
    let (e, f, voters) = setup(false);
    let c = FactoryContractClient::new(&e, &f);
    let id = BytesN::from_array(&e, &[5; 32]);
    let authority = Address::generate(&e);
    assert_eq!(
        c.try_register_test_tenant(&id, &authority, &policy(&e)),
        Err(Ok(TenantError::RegistrarUnavailable))
    );
    e.mock_all_auths();
    c.set_tenant_code(&policy(&e).account_wasm, &0, &true, &voters);
    let registrar = Address::generate(&e);
    c.set_testnet_registrar(&Some(registrar.clone()), &voters);
    e.mock_auths(&[]);
    assert!(c
        .try_register_test_tenant(&id, &authority, &policy(&e))
        .is_err());
    e.mock_all_auths();
    c.register_test_tenant(&id, &authority, &policy(&e));
    assert_eq!(e.auths()[0].0, registrar);
    assert_eq!(
        c.try_register_test_tenant(&id, &authority, &policy(&e)),
        Err(Ok(TenantError::StaleRevision))
    );
    c.set_testnet_registrar(&None, &voters);
    assert_eq!(
        c.try_register_test_tenant(&BytesN::from_array(&e, &[6; 32]), &authority, &policy(&e)),
        Err(Ok(TenantError::RegistrarUnavailable))
    );
    e.ledger().set_network_id([42; 32]);
    assert_eq!(
        c.try_register_test_tenant(&id, &authority, &policy(&e)),
        Err(Ok(TenantError::InvalidNetwork))
    );
    let (e, f, voters) = setup(true);
    e.mock_all_auths();
    let c = FactoryContractClient::new(&e, &f);
    assert_eq!(
        c.try_set_testnet_registrar(&Some(Address::generate(&e)), &voters),
        Err(Ok(TenantError::InvalidNetwork))
    );
    assert_eq!(
        c.try_register_test_tenant(
            &BytesN::from_array(&e, &[1; 32]),
            &Address::generate(&e),
            &policy(&e)
        ),
        Err(Ok(TenantError::InvalidNetwork))
    );
    let r = provision(&e, &f, &voters);
    assert!(c.try_get_tenant_challenge(&r).is_ok());
}

#[test]
fn policy_signers_provision_and_update_identically_on_both_networks() {
    for public in [false, true] {
        let (e, f, voters) = setup(public);
        e.mock_all_auths();
        let c = FactoryContractClient::new(&e, &f);
        let policy_signer = Address::generate(&e);
        let authority = Address::generate(&e);
        let id = BytesN::from_array(&e, &[31; 32]);
        let original = policy(&e);
        c.set_tenant_code(&original.account_wasm, &0, &true, &voters);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &0, &authority, &original),
            Err(Ok(TenantError::PolicySignerUnavailable))
        );
        let role = c.set_policy_signer(&policy_signer, &0, &true, &voters);
        assert_eq!(role.revision, 1);
        e.mock_auths(&[]);
        assert!(c
            .try_provision_tenant(&policy_signer, &1, &id, &0, &authority, &original)
            .is_err());
        e.mock_all_auths();
        let first = c.provision_tenant(&policy_signer, &1, &id, &0, &authority, &original);
        assert_eq!(e.auths().len(), 1);
        assert_eq!(e.auths()[0].0, policy_signer);
        let mut next = original.clone();
        next.rp_id_hash = BytesN::from_array(&e, &[32; 32]);
        let second = c.provision_tenant(&policy_signer, &1, &id, &1, &authority, &next);
        assert_eq!(second.policy_version, 2);
        assert_eq!(c.get_tenant_policy(&id, &1), Some(first));
        assert_eq!(c.get_tenant(&id).unwrap().authority, authority);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &1, &authority, &next),
            Err(Ok(TenantError::StaleRevision))
        );
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &2, &authority, &next),
            Err(Ok(TenantError::InvalidPolicy))
        );
    }
}

#[test]
fn policy_signer_grants_require_governance_and_revocation_invalidates_old_authorizations() {
    for public in [false, true] {
        let (e, f, voters) = setup(public);
        let c = FactoryContractClient::new(&e, &f);
        let policy_signer = Address::generate(&e);
        assert!(c
            .try_set_policy_signer(&policy_signer, &0, &true, &voters)
            .is_err());
        e.mock_all_auths();
        assert_eq!(
            c.try_set_policy_signer(&policy_signer, &0, &true, &Vec::new(&e)),
            Err(Ok(TenantError::GovernanceRequired))
        );
        c.set_policy_signer(&policy_signer, &0, &true, &voters);
        assert_eq!(
            c.try_set_policy_signer(&policy_signer, &0, &false, &Vec::new(&e)),
            Err(Ok(TenantError::StaleRevision))
        );
        e.mock_auths(&[]);
        assert!(c
            .try_set_policy_signer(&policy_signer, &1, &false, &Vec::new(&e))
            .is_err());
        e.mock_all_auths();
        let revoked = c.set_policy_signer(&policy_signer, &1, &false, &Vec::new(&e));
        assert!(!revoked.active);
        let id = BytesN::from_array(&e, &[31; 32]);
        let authority = Address::generate(&e);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &0, &authority, &policy(&e)),
            Err(Ok(TenantError::PolicySignerUnavailable))
        );
        let restored = c.set_policy_signer(&policy_signer, &2, &true, &voters);
        assert_eq!(restored.revision, 3);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &0, &authority, &policy(&e)),
            Err(Ok(TenantError::StaleRevision))
        );
        assert_eq!(
            c.try_set_policy_signer(&f, &0, &true, &voters),
            Err(Ok(TenantError::InvalidPolicy))
        );
    }
}

#[test]
fn policy_signer_cannot_change_code_authority_or_reactivate_a_tenant() {
    for public in [false, true] {
        let (e, f, voters) = setup(public);
        e.mock_all_auths();
        let c = FactoryContractClient::new(&e, &f);
        let request = provision(&e, &f, &voters);
        let id = request.tenant_id;
        let authority = c.get_tenant(&id).unwrap().authority;
        let policy_signer = Address::generate(&e);
        c.set_policy_signer(&policy_signer, &0, &true, &voters);
        let mut next = policy(&e);
        next.rp_id_hash = BytesN::from_array(&e, &[32; 32]);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &1, &Address::generate(&e), &next),
            Err(Ok(TenantError::InvalidPolicy))
        );
        let mut different_code = next.clone();
        different_code.account_wasm = BytesN::from_array(&e, &[33; 32]);
        c.set_tenant_code(&different_code.account_wasm, &0, &true, &voters);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &1, &authority, &different_code),
            Err(Ok(TenantError::InvalidPolicy))
        );
        let mut malformed = next.clone();
        malformed.origin_hashes = Vec::new(&e);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &1, &authority, &malformed),
            Err(Ok(TenantError::InvalidPolicy))
        );
        c.set_tenant_active(&id, &1, &false, &Vec::new(&e));
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &2, &authority, &next),
            Err(Ok(TenantError::Inactive))
        );
        assert!(!c.get_tenant(&id).unwrap().active);
        e.ledger().set_network_id([42; 32]);
        assert_eq!(
            c.try_provision_tenant(&policy_signer, &1, &id, &2, &authority, &next),
            Err(Ok(TenantError::InvalidNetwork))
        );
    }
}

#[test]
fn mismatched_owner_and_recovery_proofs_do_not_consume_a_creation_nonce() {
    use socketfi_shared::key_types::{BlsKeyWithPoP, EvmSignature};
    let (e, f, voters) = setup(false);
    let r = provision(&e, &f, &voters);
    let c = FactoryContractClient::new(&e, &f);
    let challenge = c.get_tenant_challenge(&r);
    let mut proofs = TenantCreationProofs {
        owner: TenantOwnerProof::Evm(EvmSignature {
            signature: BytesN::from_array(&e, &[1; 64]),
            recovery_id: 0,
        }),
        bls_keys: Vec::new(&e),
    };
    assert_eq!(
        c.try_create_tenant_account(&r, &proofs),
        Err(Ok(TenantError::InvalidCreation))
    );
    for key in r.bls_keys.iter() {
        proofs.bls_keys.push_back(BlsKeyWithPoP {
            key,
            sig: BytesN::from_array(&e, &[1; 192]),
        });
    }
    proofs.owner = TenantOwnerProof::Stellar;
    assert_eq!(
        c.try_create_tenant_account(&r, &proofs),
        Err(Ok(TenantError::InvalidCreation))
    );
    proofs.owner = TenantOwnerProof::Evm(EvmSignature {
        signature: BytesN::from_array(&e, &[1; 64]),
        recovery_id: 0,
    });
    proofs.bls_keys.set(
        0,
        BlsKeyWithPoP {
            key: BytesN::from_array(&e, &[99; 96]),
            sig: BytesN::from_array(&e, &[1; 192]),
        },
    );
    assert_eq!(
        c.try_create_tenant_account(&r, &proofs),
        Err(Ok(TenantError::InvalidCreation))
    );
    assert_eq!(c.get_tenant_challenge(&r), challenge);
}
