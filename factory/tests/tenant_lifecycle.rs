//! Real factory WASM with a deliberately non-wallet constructor fixture.
//! This validates deployment plumbing and auth requirements, not account crypto.
use socketfi_shared::{
    key_types::{BlsKeyWithPoP, EvmSignature},
    tenant::*,
};
use soroban_sdk::{
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke},
    Address, Bytes, BytesN, Env, IntoVal, String, Symbol, Val, Vec,
};

fn wasm(name: &str) -> std::vec::Vec<u8> {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target"));
    std::fs::read(
        target
            .join("wasm32v1-none/release")
            .join(format!("{name}.wasm")),
    )
    .expect("run make build and make build-tenant-fixture first")
}

#[test]
fn real_factory_wasm_enforces_network_upgrade_delay() {
    use upgrade::errors::UpgradeError;
    for public in [false, true] {
        let (e, factory, _, _, _, voters) = setup_network(public);
        let duration = if public { 604_800u64 } else { 60u64 };
        e.mock_auths(&[]);
        assert_eq!(
            e.invoke_contract::<u64>(
                &factory,
                &Symbol::new(&e, "get_upgrade_voting_duration"),
                Vec::new(&e)
            ),
            duration
        );
        e.mock_all_auths();
        e.ledger().set_timestamp(10_000);
        let candidate = BytesN::from_array(&e, &[91; 32]);
        e.invoke_contract::<()>(
            &factory,
            &Symbol::new(&e, "propose_upgrade"),
            (String::from_str(&e, "account"), candidate.clone()).into_val(&e),
        );
        for voter in voters.iter() {
            e.invoke_contract::<()>(
                &factory,
                &Symbol::new(&e, "cast_vote"),
                (voter, candidate.clone()).into_val(&e),
            );
        }
        e.ledger().set_timestamp(10_000 + duration - 1);
        assert_eq!(
            e.try_invoke_contract::<BytesN<32>, UpgradeError>(
                &factory,
                &Symbol::new(&e, "apply_upgrade"),
                Vec::new(&e)
            ),
            Err(Ok(UpgradeError::VotingStillOngoing))
        );
        e.ledger().set_timestamp(10_000 + duration);
        assert_eq!(
            e.invoke_contract::<BytesN<32>>(
                &factory,
                &Symbol::new(&e, "apply_upgrade"),
                Vec::new(&e)
            ),
            candidate
        );
    }
}

fn setup() -> (
    Env,
    Address,
    Address,
    TenantCreationRequest,
    TenantCreationProofs,
    Vec<Address>,
) {
    setup_network(false)
}

fn setup_network(
    public: bool,
) -> (
    Env,
    Address,
    Address,
    TenantCreationRequest,
    TenantCreationProofs,
    Vec<Address>,
) {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited(); // lifecycle coverage, not cost acceptance
    e.ledger().set_network_id(
        e.crypto()
            .sha256(&Bytes::from_slice(
                &e,
                if public {
                    b"Public Global Stellar Network ; September 2015"
                } else {
                    b"Test SDF Network ; September 2015"
                },
            ))
            .to_array(),
    );
    e.ledger().set_sequence_number(1000);
    e.ledger().set_min_temp_entry_ttl(1);
    e.mock_all_auths();
    let voters = Vec::from_array(
        &e,
        [
            Address::generate(&e),
            Address::generate(&e),
            Address::generate(&e),
        ],
    );
    let factory_wasm = wasm("socketfi_factory");
    let factory_hash = e.deployer().upload_contract_wasm(factory_wasm.as_slice());
    let hosted = e
        .deployer()
        .upload_contract_wasm(wasm("socketfi_account").as_slice());
    let code = e
        .deployer()
        .upload_contract_wasm(wasm("socketfi_tenant_account_fixture").as_slice());
    let factory = e.register(
        factory_wasm.as_slice(),
        (
            voters.get(0).unwrap(),
            String::from_str(&e, "socket.fi"),
            Symbol::new(&e, if public { "PUBLIC" } else { "TESTNET" }),
            factory_hash,
            hosted,
            voters.clone(),
        ),
    );
    e.invoke_contract::<()>(
        &factory,
        &Symbol::new(&e, "set_tenant_code"),
        (code.clone(), 0u64, true, voters.clone()).into_val(&e),
    );
    let id = BytesN::from_array(&e, &[1; 32]);
    let authority = Address::generate(&e);
    let p = TenantPolicy {
        schema_version: 1,
        rp_id_hash: BytesN::from_array(&e, &[2; 32]),
        origin_hashes: Vec::from_array(&e, [BytesN::from_array(&e, &[3; 32])]),
        account_wasm: code,
    };
    e.invoke_contract::<TenantPolicySnapshot>(
        &factory,
        &Symbol::new(&e, "publish_tenant_policy"),
        (id.clone(), 0u64, authority.clone(), p, voters.clone()).into_val(&e),
    );
    let request = TenantCreationRequest {
        tenant_id: id,
        policy_version: 1,
        tenant_revision: 1,
        owner: TenantOwner::Evm(BytesN::from_array(&e, &[4; 20])),
        bls_keys: Vec::from_array(
            &e,
            [
                BytesN::from_array(&e, &[5; 96]),
                BytesN::from_array(&e, &[6; 96]),
            ],
        ),
        guardians: Vec::new(&e),
        nonce: BytesN::from_array(&e, &[7; 32]),
        live_until_ledger: 1120,
    };
    // Synthetic placeholders accepted ONLY by the test fixture, never a wallet.
    let proofs = TenantCreationProofs {
        owner: TenantOwnerProof::Evm(EvmSignature {
            signature: BytesN::from_array(&e, &[1; 64]),
            recovery_id: 0,
        }),
        bls_keys: Vec::from_array(
            &e,
            [
                BlsKeyWithPoP {
                    key: request.bls_keys.get(0).unwrap(),
                    sig: BytesN::from_array(&e, &[1; 192]),
                },
                BlsKeyWithPoP {
                    key: request.bls_keys.get(1).unwrap(),
                    sig: BytesN::from_array(&e, &[2; 192]),
                },
            ],
        ),
    };
    (e, factory, authority, request, proofs, voters)
}

fn challenge(e: &Env, f: &Address, r: &TenantCreationRequest) -> BytesN<32> {
    e.invoke_contract(
        f,
        &Symbol::new(e, "get_tenant_challenge"),
        (r.clone(),).into_val(e),
    )
}

fn create_args(e: &Env, r: &TenantCreationRequest, p: &TenantCreationProofs) -> Vec<Val> {
    (r.clone(), p.clone()).into_val(e)
}

#[test]
fn policy_signer_provisioning_has_identical_real_wasm_authorization_on_both_networks() {
    for public in [false, true] {
        let (e, factory, authority, request, proofs, voters) = setup_network(public);
        let id = request.tenant_id.clone();
        // Create an existing account to prove a policy update does not migrate it.
        let account: Address = e.invoke_contract(
            &factory,
            &Symbol::new(&e, "create_tenant_account"),
            create_args(&e, &request, &proofs),
        );
        let original: TenantPolicySnapshot = e.invoke_contract(
            &factory,
            &Symbol::new(&e, "get_tenant_policy"),
            (id.clone(), 1u32).into_val(&e),
        );
        let policy_signer = Address::generate(&e);
        let role: TenantPolicySigner = e.invoke_contract(
            &factory,
            &Symbol::new(&e, "set_policy_signer"),
            (policy_signer.clone(), 0u64, true, voters.clone()).into_val(&e),
        );
        let mut policy = original.policy.clone();
        policy.rp_id_hash = e
            .crypto()
            .sha256(&Bytes::from_slice(&e, b"merchant.com"))
            .into();
        let args: Vec<Val> = (
            policy_signer.clone(),
            role.revision,
            id.clone(),
            1u64,
            authority,
            policy.clone(),
        )
            .into_val(&e);
        e.mock_auths(&[]);
        assert!(e
            .try_invoke_contract::<TenantPolicySnapshot, TenantError>(
                &factory,
                &Symbol::new(&e, "provision_tenant"),
                args.clone()
            )
            .is_err());
        e.mock_auths(&[MockAuth {
            address: &policy_signer,
            invoke: &MockAuthInvoke {
                contract: &factory,
                fn_name: "provision_tenant",
                args: args.clone(),
                sub_invokes: &[],
            },
        }]);
        let published: TenantPolicySnapshot =
            e.invoke_contract(&factory, &Symbol::new(&e, "provision_tenant"), args.clone());
        assert_eq!(published.policy_version, 2);
        assert_eq!(published.policy, policy);
        let previous: TenantPolicySnapshot = e.invoke_contract(
            &factory,
            &Symbol::new(&e, "get_tenant_policy"),
            (id, 1u32).into_val(&e),
        );
        assert_eq!(previous, original);
        let existing: TenantPolicySnapshot = e.invoke_contract(
            &account,
            &Symbol::new(&e, "get_tenant_policy"),
            ().into_val(&e),
        );
        assert_eq!(existing, original);
        e.mock_all_auths();
        let _: TenantPolicySigner = e.invoke_contract(
            &factory,
            &Symbol::new(&e, "set_policy_signer"),
            (policy_signer, 1u64, false, Vec::<Address>::new(&e)).into_val(&e),
        );
        assert_eq!(
            e.try_invoke_contract::<TenantPolicySnapshot, TenantError>(
                &factory,
                &Symbol::new(&e, "provision_tenant"),
                args
            ),
            Err(Ok(TenantError::PolicySignerUnavailable))
        );
    }
}

#[test]
#[ignore = "build factory, account and test-only tenant fixture WASMs first"]
fn tenant_deployment_requires_exact_authority_and_records_policy_without_replays() {
    let (e, f, authority, r, p, voters) = setup();
    let digest = challenge(&e, &f, &r);
    e.mock_auths(&[]);
    assert!(e
        .try_invoke_contract::<Address, TenantError>(
            &f,
            &Symbol::new(&e, "create_tenant_account"),
            create_args(&e, &r, &p)
        )
        .is_err());
    assert_eq!(digest, challenge(&e, &f, &r)); // failed auth did not consume nonce
    let wrong = BytesN::from_array(&e, &[0; 32]);
    e.mock_auths(&[MockAuth {
        address: &authority,
        invoke: &MockAuthInvoke {
            contract: &f,
            fn_name: "create_tenant_account",
            args: (wrong,).into_val(&e),
            sub_invokes: &[],
        },
    }]);
    assert!(e
        .try_invoke_contract::<Address, TenantError>(
            &f,
            &Symbol::new(&e, "create_tenant_account"),
            create_args(&e, &r, &p)
        )
        .is_err());
    e.mock_auths(&[MockAuth {
        address: &authority,
        invoke: &MockAuthInvoke {
            contract: &f,
            fn_name: "create_tenant_account",
            args: (digest.clone(),).into_val(&e),
            sub_invokes: &[],
        },
    }]);
    let account: Address = e.invoke_contract(
        &f,
        &Symbol::new(&e, "create_tenant_account"),
        create_args(&e, &r, &p),
    );
    assert_eq!(
        account,
        e.deployer()
            .with_address(f.clone(), digest)
            .deployed_address()
    );
    let saved: Option<TenantAccountRegistration> = e.invoke_contract(
        &f,
        &Symbol::new(&e, "get_account_tenant"),
        (account.clone(),).into_val(&e),
    );
    assert_eq!(saved.clone().unwrap().tenant_id, r.tenant_id);
    assert!(e.invoke_contract::<bool>(
        &f,
        &Symbol::new(&e, "is_registered_account"),
        (account.clone(),).into_val(&e)
    ));
    assert_eq!(
        e.try_invoke_contract::<Address, TenantError>(
            &f,
            &Symbol::new(&e, "create_tenant_account"),
            create_args(&e, &r, &p)
        ),
        Err(Ok(TenantError::NonceUsed))
    );
    e.mock_all_auths();
    let mut other = r.clone();
    other.tenant_id = BytesN::from_array(&e, &[8; 32]);
    let policy: TenantPolicySnapshot = e.invoke_contract(
        &f,
        &Symbol::new(&e, "get_tenant_policy"),
        (r.tenant_id.clone(), 1u32).into_val(&e),
    );
    e.invoke_contract::<TenantPolicySnapshot>(
        &f,
        &Symbol::new(&e, "publish_tenant_policy"),
        (
            other.tenant_id.clone(),
            0u64,
            authority.clone(),
            policy.policy,
            voters.clone(),
        )
            .into_val(&e),
    );
    let other_account: Address = e.invoke_contract(
        &f,
        &Symbol::new(&e, "create_tenant_account"),
        create_args(&e, &other, &p),
    );
    assert_ne!(other_account, account); // same nonce, different tenant namespace
    e.ledger().set_sequence_number(r.live_until_ledger + 1);
    assert_eq!(
        e.try_invoke_contract::<BytesN<32>, TenantError>(
            &f,
            &Symbol::new(&e, "get_tenant_challenge"),
            (r.clone(),).into_val(&e),
        ),
        Err(Ok(TenantError::InvalidExpiry))
    );
    e.invoke_contract::<()>(
        &f,
        &Symbol::new(&e, "set_tenant_active"),
        (r.tenant_id.clone(), 1u64, false, voters).into_val(&e),
    );
    assert_eq!(
        e.invoke_contract::<TenantPolicySnapshot>(
            &account,
            &Symbol::new(&e, "get_tenant_policy"),
            Vec::new(&e)
        ),
        e.invoke_contract::<TenantPolicySnapshot>(
            &f,
            &Symbol::new(&e, "get_tenant_policy"),
            (r.tenant_id.clone(), 1u32).into_val(&e)
        )
    );
}

#[test]
#[ignore = "build factory, account and test-only tenant fixture WASMs first"]
fn constructor_and_policy_mismatch_fail_atomically() {
    let (e, f, _, r, p, _) = setup();
    for marker in [254, 255] {
        let mut request = r.clone();
        request.nonce = BytesN::from_array(&e, &[marker; 32]);
        let digest = challenge(&e, &f, &request);
        let expected = e
            .deployer()
            .with_address(f.clone(), digest.clone())
            .deployed_address();
        let result = e.try_invoke_contract::<Address, TenantError>(
            &f,
            &Symbol::new(&e, "create_tenant_account"),
            create_args(&e, &request, &p),
        );
        assert!(result.is_err());
        if marker == 254 {
            assert_eq!(result, Err(Ok(TenantError::AccountPolicyMismatch)));
        }
        assert_eq!(challenge(&e, &f, &request), digest);
        assert!(!e.invoke_contract::<bool>(
            &f,
            &Symbol::new(&e, "is_registered_account"),
            (expected.clone(),).into_val(&e)
        ));
        assert!(e
            .invoke_contract::<Option<TenantAccountRegistration>>(
                &f,
                &Symbol::new(&e, "get_account_tenant"),
                (expected,).into_val(&e)
            )
            .is_none());
    }
}

#[test]
#[ignore = "build factory, account and test-only tenant fixture WASMs first"]
fn stellar_owner_authorizes_creation_in_addition_to_deployment_authority() {
    let (e, f, authority, mut r, mut p, _) = setup();
    let owner = Address::from_str(
        &e,
        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
    );
    r.owner = TenantOwner::Stellar(TenantStellarOwner {
        public_key: BytesN::from_array(&e, &[0; 32]),
        address: owner.clone(),
    });
    p.owner = TenantOwnerProof::Stellar;
    let digest = challenge(&e, &f, &r);
    let invocation = MockAuthInvoke {
        contract: &f,
        fn_name: "create_tenant_account",
        args: (digest,).into_val(&e),
        sub_invokes: &[],
    };
    e.mock_auths(&[MockAuth {
        address: &authority,
        invoke: &invocation,
    }]);
    assert!(e
        .try_invoke_contract::<Address, TenantError>(
            &f,
            &Symbol::new(&e, "create_tenant_account"),
            create_args(&e, &r, &p)
        )
        .is_err());
    // MockAuth registers contract-account callbacks; a native G-address instead
    // uses host recording. Assert both requested authorizations explicitly.
    e.mock_all_auths();
    let _: Address = e.invoke_contract(
        &f,
        &Symbol::new(&e, "create_tenant_account"),
        create_args(&e, &r, &p),
    );
    let auths = e.auths();
    assert!(auths.iter().any(|entry| entry.0 == owner));
    assert!(auths.iter().any(|entry| entry.0 == authority));
}
