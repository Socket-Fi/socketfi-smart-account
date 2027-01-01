//! Real factory and tenant wallet WASMs. All owner/BLS signatures are verified;
//! only transaction-level native account authorization is supplied by the host.
#[path = "support/tenant_crypto.rs"]
mod crypto;
use crypto::*;
use ed25519_dalek::Signer as _;
use k256::ecdsa::SigningKey as EvmKey;
use p256::ecdsa::SigningKey as PasskeyKey;
use socketfi_shared::{
    account_error::AccountError,
    constants::{
        ADD_BINDING_DOMAIN, BLS_RECOVER_BINDING_DOMAIN, DST, PEER_RECOVER_BINDING_DOMAIN,
        ROTATE_BINDING_DOMAIN,
    },
    key_types::*,
    tenant::*,
};
use soroban_sdk::{
    contracttype,
    crypto::bls12_381::Fr,
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke},
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, IntoVal, String, Symbol, Val, Vec, U256,
};

#[soroban_sdk::contract]
struct DeploymentProbe;
#[soroban_sdk::contractimpl]
impl DeploymentProbe {
    pub fn deploy(e: Env, code: BytesN<32>, init: TenantAccountInit) -> Address {
        let d = e.deployer().with_current_contract(init.challenge.clone());
        e.authorize_as_current_contract(Vec::from_array(
            &e,
            [soroban_sdk::auth::InvokerContractAuthEntry::Contract(
                soroban_sdk::auth::SubContractInvocation {
                    context: soroban_sdk::auth::ContractContext {
                        contract: d.deployed_address(),
                        fn_name: Symbol::new(&e, "__constructor"),
                        args: (init.challenge.clone(),).into_val(&e),
                    },
                    sub_invocations: Vec::new(&e),
                },
            )],
        ));
        d.deploy_v2(code, (init,))
    }
}

#[test]
#[ignore = "build real release WASMs first"]
fn constructor_rejects_wrong_factory_and_policy_commitments() {
    for network in ["TESTNET", "PUBLIC"] {
        let s = Setup::new(network);
        let e = &s.e;
        let owner = EvmKey::from_slice(&[7; 32]).unwrap();
        let probe = e.register(DeploymentProbe, ());
        let r = s.request(TenantOwner::Evm(evm_address(e, &owner)), 7);
        let ch = s.challenge(&r);
        let init = TenantAccountInit {
            factory: s.factory.clone(),
            code_revision: 1,
            challenge: ch.clone(),
            request: r,
            proofs: TenantCreationProofs {
                owner: TenantOwnerProof::Evm(evm_sign(e, &owner, &ch)),
                bls_keys: bls_proofs(e, &ch),
            },
            snapshot: s.policy.clone(),
        };
        // Probe is not the claimed factory; no factory auth has been supplied.
        assert!(e
            .try_invoke_contract::<Address, AccountError>(
                &probe,
                &Symbol::new(e, "deploy"),
                (s.policy.policy.account_wasm.clone(), init.clone()).into_val(e)
            )
            .is_err());
        let mut forged = init;
        forged.factory = probe.clone();
        // Its policy was committed for a different factory; matching the new
        // creation digest and deployer is insufficient to make that policy valid.
        forged.challenge =
            creation_digest(e, &probe, &forged.request, &forged.snapshot.policy_hash, 1);
        assert!(e
            .try_invoke_contract::<Address, AccountError>(
                &probe,
                &Symbol::new(e, "deploy"),
                (s.policy.policy.account_wasm.clone(), forged).into_val(e)
            )
            .is_err());
    }
}

#[test]
#[ignore = "build real release WASMs first"]
fn stellar_owner_requires_native_approval_and_retains_tenant_policy() {
    for network in ["TESTNET", "PUBLIC"] {
        let s = Setup::new(network);
        let e = &s.e;
        let public = ed25519_dalek::SigningKey::from_bytes(&[17; 32])
            .verifying_key()
            .to_bytes();
        let address = Address::from_str(e, &stellar_strkey::ed25519::PublicKey(public).to_string());
        let r = s.request(
            TenantOwner::Stellar(TenantStellarOwner {
                public_key: BytesN::from_array(e, &public),
                address: address.clone(),
            }),
            17,
        );
        let ch = s.challenge(&r);
        let proofs = TenantCreationProofs {
            owner: TenantOwnerProof::Stellar,
            bls_keys: bls_proofs(e, &ch),
        };
        s.authorize(&ch);
        s.rejected(&r, &proofs); // tenant authority alone cannot create a Stellar owner
                                 // Host supplies native transaction auth here. BLS/constructor are real WASM.
        e.mock_all_auths();
        let a = s.deploy(&r, &proofs);
        assert!(e.auths().iter().any(|(who, _)| *who == address));
        assert!(e.auths().iter().any(|(who, _)| *who == s.authority));
        assert_eq!(s.bindings(&a).stellar, Some(BytesN::from_array(e, &public)));
        assert_eq!(
            e.invoke_contract::<TenantPolicySnapshot>(
                &a,
                &Symbol::new(e, "get_tenant_policy"),
                Vec::new(e)
            ),
            s.policy
        );
    }
}

const ORIGIN: &str = "https://merchant.example";
fn wasm(name: &str) -> std::vec::Vec<u8> {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target"));
    std::fs::read(
        target
            .join("wasm32v1-none/release")
            .join(format!("{name}.wasm")),
    )
    .unwrap()
}
struct Setup {
    e: Env,
    factory: Address,
    authority: Address,
    voters: Vec<Address>,
    policy: TenantPolicySnapshot,
}
impl Setup {
    fn new(network: &str) -> Self {
        let e = Env::default();
        e.cost_estimate().budget().reset_unlimited(); // functional lifecycle, not fee acceptance
        e.ledger().set_network_id(
            e.crypto()
                .sha256(&Bytes::from_slice(
                    &e,
                    if network == "PUBLIC" {
                        b"Public Global Stellar Network ; September 2015"
                    } else {
                        b"Test SDF Network ; September 2015"
                    },
                ))
                .to_array(),
        );
        e.ledger().set_sequence_number(1000);
        e.mock_all_auths();
        let voters = Vec::from_array(
            &e,
            [
                Address::generate(&e),
                Address::generate(&e),
                Address::generate(&e),
            ],
        );
        let factory_code = wasm("socketfi_factory");
        let factory_hash = e.deployer().upload_contract_wasm(factory_code.as_slice());
        let hosted = e
            .deployer()
            .upload_contract_wasm(wasm("socketfi_account").as_slice());
        let code = e
            .deployer()
            .upload_contract_wasm(wasm("socketfi_tenant_account").as_slice());
        let factory = e.register(
            factory_code.as_slice(),
            (
                voters.get(0).unwrap(),
                String::from_str(&e, "socket.fi"),
                Symbol::new(&e, network),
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
        let authority = Address::generate(&e);
        let policy: TenantPolicySnapshot = e.invoke_contract(
            &factory,
            &Symbol::new(&e, "publish_tenant_policy"),
            (
                BytesN::from_array(&e, &[1; 32]),
                0u64,
                authority.clone(),
                TenantPolicy {
                    schema_version: 1,
                    rp_id_hash: e
                        .crypto()
                        .sha256(&Bytes::from_slice(&e, b"merchant.example"))
                        .into(),
                    origin_hashes: Vec::from_array(
                        &e,
                        [e.crypto()
                            .sha256(&Bytes::from_slice(&e, ORIGIN.as_bytes()))
                            .into()],
                    ),
                    account_wasm: code,
                },
                voters.clone(),
            )
                .into_val(&e),
        );
        e.set_auths(&[]);
        Self {
            e,
            factory,
            authority,
            voters,
            policy,
        }
    }
    fn request(&self, owner: TenantOwner, nonce: u8) -> TenantCreationRequest {
        TenantCreationRequest {
            tenant_id: self.policy.tenant_id.clone(),
            policy_version: 1,
            tenant_revision: 1,
            owner,
            bls_keys: bls_public_keys(&self.e),
            guardians: Vec::new(&self.e),
            nonce: BytesN::from_array(&self.e, &[nonce; 32]),
            live_until_ledger: 1120,
        }
    }
    fn challenge(&self, r: &TenantCreationRequest) -> BytesN<32> {
        self.e.invoke_contract(
            &self.factory,
            &Symbol::new(&self.e, "get_tenant_challenge"),
            (r.clone(),).into_val(&self.e),
        )
    }
    fn authorize(&self, challenge: &BytesN<32>) {
        self.e.mock_auths(&[MockAuth {
            address: &self.authority,
            invoke: &MockAuthInvoke {
                contract: &self.factory,
                fn_name: "create_tenant_account",
                args: (challenge.clone(),).into_val(&self.e),
                sub_invokes: &[],
            },
        }]);
    }
    fn deploy(&self, r: &TenantCreationRequest, p: &TenantCreationProofs) -> Address {
        self.e.invoke_contract(
            &self.factory,
            &Symbol::new(&self.e, "create_tenant_account"),
            (r.clone(), p.clone()).into_val(&self.e),
        )
    }
    fn rejected(&self, r: &TenantCreationRequest, p: &TenantCreationProofs) {
        assert!(self
            .e
            .try_invoke_contract::<Address, TenantError>(
                &self.factory,
                &Symbol::new(&self.e, "create_tenant_account"),
                (r.clone(), p.clone()).into_val(&self.e)
            )
            .is_err());
    }
    fn bindings(&self, a: &Address) -> AuthBindings {
        self.e
            .invoke_contract(a, &Symbol::new(&self.e, "get_bindings"), Vec::new(&self.e))
    }
}

#[contracttype]
#[derive(Clone)]
enum Auth {
    Passkey(PasskeySignature),
}

#[test]
#[ignore = "build real release WASMs first"]
fn passkey_creation_auth_origin_isolation_and_local_policy() {
    for network in ["TESTNET", "PUBLIC"] {
        let s = Setup::new(network);
        let e = &s.e;
        let key = PasskeyKey::from_slice(&[9; 32]).unwrap();
        let r = s.request(TenantOwner::Passkey(passkey_public(e, &key)), 9);
        let ch = s.challenge(&r);
        let proof = |origin: &str| TenantCreationProofs {
            owner: TenantOwnerProof::Passkey(passkey_sign(
                e,
                &key,
                &ch,
                &s.policy.policy.rp_id_hash,
                origin,
            )),
            bls_keys: bls_proofs(e, &ch),
        };
        s.rejected(&r, &proof(ORIGIN)); // no tenant deployment authority
        s.authorize(&ch);
        s.rejected(&r, &proof("https://other.example"));
        assert_eq!(s.challenge(&r), ch); // failure did not consume nonce
        s.authorize(&ch);
        let a = s.deploy(&r, &proof(ORIGIN));
        assert_eq!(s.bindings(&a).passkey, Some(passkey_public(e, &key)));
        s.authorize(&ch);
        s.rejected(&r, &proof(ORIGIN)); // replay
        let payload = BytesN::from_array(e, &[13; 32]);
        for (origin, ok) in [(ORIGIN, true), ("https://other.example", false)] {
            let auth = Auth::Passkey(passkey_sign(
                e,
                &key,
                &payload,
                &s.policy.policy.rp_id_hash,
                origin,
            ));
            let result = e.try_invoke_contract_check_auth::<AccountError>(
                &a,
                &payload,
                auth.into_val(e),
                &Vec::new(e),
            );
            assert_eq!(result.is_ok(), ok);
        }
        e.mock_all_auths();
        e.invoke_contract::<()>(
            &s.factory,
            &Symbol::new(e, "set_tenant_active"),
            (s.policy.tenant_id.clone(), 1u64, false, s.voters.clone()).into_val(e),
        );
        let stored: TenantPolicySnapshot =
            e.invoke_contract(&a, &Symbol::new(e, "get_tenant_policy"), Vec::new(e));
        assert_eq!(stored, s.policy);
        e.set_auths(&[]);
        assert!(e
            .try_invoke_contract_check_auth::<AccountError>(
                &a,
                &payload,
                Auth::Passkey(passkey_sign(
                    e,
                    &key,
                    &payload,
                    &s.policy.policy.rp_id_hash,
                    ORIGIN
                ))
                .into_val(e),
                &Vec::new(e)
            )
            .is_ok());
        let migration: (bool, Option<BytesN<32>>) =
            e.invoke_contract(&a, &Symbol::new(e, "get_migration_required"), Vec::new(e));
        assert_eq!(migration, (false, None));
    }
}

fn binding_digest(
    e: &Env,
    a: &Address,
    domain: &[u8],
    old: Option<BytesN<65>>,
    new: &BytesN<65>,
    nonce: u64,
) -> BytesN<32> {
    binding_bytes(
        e,
        a,
        domain,
        0,
        old.map(Into::into),
        new.clone().into(),
        nonce,
    )
}
fn binding_bytes(
    e: &Env,
    a: &Address,
    domain: &[u8],
    kind: u8,
    old: Option<Bytes>,
    new: Bytes,
    nonce: u64,
) -> BytesN<32> {
    let mut bytes = Bytes::from_slice(e, domain);
    bytes.append(&e.ledger().network_id().into());
    bytes.append(&a.to_xdr(e));
    bytes.push_back(kind);
    for key in [old, Some(new)] {
        if let Some(key) = key {
            bytes.push_back(1);
            let mut v = Bytes::from_slice(e, &[kind]);
            v.append(&key);
            bytes.append(&e.crypto().sha256(&v).into());
        } else {
            bytes.push_back(0);
            bytes.append(&Bytes::from_slice(e, &[0; 32]));
        }
    }
    bytes.append(&Bytes::from_slice(e, &nonce.to_be_bytes()));
    bytes.append(&Bytes::from_slice(e, &1050u32.to_be_bytes()));
    e.crypto().sha256(&bytes).into()
}

#[test]
#[ignore = "build real release WASMs first"]
fn evm_creation_add_rotate_and_bls_recovery_enforce_origin() {
    for network in ["TESTNET", "PUBLIC"] {
        let s = Setup::new(network);
        let e = &s.e;
        let evm = EvmKey::from_slice(&[3; 32]).unwrap();
        let r = s.request(TenantOwner::Evm(evm_address(e, &evm)), 3);
        let ch = s.challenge(&r);
        let proofs = TenantCreationProofs {
            owner: TenantOwnerProof::Evm(evm_sign(e, &evm, &ch)),
            bls_keys: bls_proofs(e, &ch),
        };
        s.authorize(&ch);
        let a = s.deploy(&r, &proofs);
        let mut current = None;
        for (index, method, domain) in [
            (0, "add_binding", ADD_BINDING_DOMAIN),
            (1, "rotate_binding", ROTATE_BINDING_DOMAIN),
            (2, "recover_binding_bls", BLS_RECOVER_BINDING_DOMAIN),
        ] {
            let key = PasskeyKey::from_slice(&[10 + index as u8; 32]).unwrap();
            let public = passkey_public(e, &key);
            let digest = binding_digest(e, &a, domain, current.clone(), &public, index);
            for origin in ["https://unapproved.example", ORIGIN] {
                let signer = AccountSigner::Passkey(PasskeyAccountSigner {
                    public_key: public.clone(),
                    pop_signature: passkey_sign(
                        e,
                        &key,
                        &digest,
                        &s.policy.policy.rp_id_hash,
                        origin,
                    ),
                });
                let args: Vec<Val> = if index == 0 {
                    (
                        signer,
                        Vec::from_array(e, [OwnerSignature::Evm(evm_sign(e, &evm, &digest))]),
                        1050u32,
                    )
                        .into_val(e)
                } else if index == 1 {
                    let old = PasskeyKey::from_slice(&[10; 32]).unwrap();
                    (
                        signer,
                        OwnerSignature::Passkey(passkey_sign(
                            e,
                            &old,
                            &digest,
                            &s.policy.policy.rp_id_hash,
                            ORIGIN,
                        )),
                        1050u32,
                    )
                        .into_val(e)
                } else {
                    let b = e.crypto().bls12_381();
                    let msg = b.hash_to_g2(
                        &digest.clone().into(),
                        &Bytes::from_slice(e, DST.as_bytes()),
                    );
                    let sig = b
                        .g2_mul(&msg, &Fr::from_u256(U256::from_u32(e, 3)))
                        .to_bytes();
                    (signer, BlsSignature { signature: sig }, 1050u32).into_val(e)
                };
                let result = e.try_invoke_contract::<BindingChangeResult, AccountError>(
                    &a,
                    &Symbol::new(e, method),
                    args,
                );
                if origin == ORIGIN {
                    assert!(result.is_ok(), "{method}: {result:?}");
                    assert_eq!(s.bindings(&a).passkey, Some(public.clone()));
                } else {
                    assert_eq!(result, Err(Ok(AccountError::InvalidOrigin)));
                    assert_eq!(s.bindings(&a).passkey, current);
                }
            }
            current = Some(public);
        }
        // Add the third binding, then require both other types for peer recovery.
        let stellar = ed25519_dalek::SigningKey::from_bytes(&[20; 32]);
        let stellar_public = BytesN::from_array(e, &stellar.verifying_key().to_bytes());
        let stellar_address = Address::from_str(
            e,
            &stellar_strkey::ed25519::PublicKey(stellar.verifying_key().to_bytes()).to_string(),
        );
        let old = PasskeyKey::from_slice(&[12; 32]).unwrap();
        let digest = binding_bytes(
            e,
            &a,
            ADD_BINDING_DOMAIN,
            1,
            None,
            stellar_public.clone().into(),
            3,
        );
        let signer = AccountSigner::Stellar(StellarAccountSigner {
            public_key: stellar_public,
            address: stellar_address,
            pop_signature: StellarSignature {
                signature: BytesN::from_array(e, &stellar.sign(&digest.to_array()).to_bytes()),
            },
        });
        let approvals = Vec::from_array(
            e,
            [
                OwnerSignature::Evm(evm_sign(e, &evm, &digest)),
                OwnerSignature::Passkey(passkey_sign(
                    e,
                    &old,
                    &digest,
                    &s.policy.policy.rp_id_hash,
                    ORIGIN,
                )),
            ],
        );
        e.invoke_contract::<BindingChangeResult>(
            &a,
            &Symbol::new(e, "add_binding"),
            (signer, approvals, 1050u32).into_val(e),
        );
        let replacement = PasskeyKey::from_slice(&[21; 32]).unwrap();
        let public = passkey_public(e, &replacement);
        let digest = binding_digest(
            e,
            &a,
            PEER_RECOVER_BINDING_DOMAIN,
            current.clone(),
            &public,
            4,
        );
        let approvals = Vec::from_array(
            e,
            [
                OwnerSignature::Evm(evm_sign(e, &evm, &digest)),
                OwnerSignature::Stellar(StellarSignature {
                    signature: BytesN::from_array(e, &stellar.sign(&digest.to_array()).to_bytes()),
                }),
            ],
        );
        for origin in ["https://wrong.example", ORIGIN] {
            let signer = AccountSigner::Passkey(PasskeyAccountSigner {
                public_key: public.clone(),
                pop_signature: passkey_sign(
                    e,
                    &replacement,
                    &digest,
                    &s.policy.policy.rp_id_hash,
                    origin,
                ),
            });
            let result = e.try_invoke_contract::<BindingChangeResult, AccountError>(
                &a,
                &Symbol::new(e, "recover_binding_with_bindings"),
                (signer, approvals.clone(), 1050u32).into_val(e),
            );
            if origin == ORIGIN {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(Ok(AccountError::InvalidOrigin)));
                assert_eq!(s.bindings(&a).passkey, current);
            }
        }
    }
}

#[test]
#[ignore = "build real release WASMs first"]
fn invalid_proofs_configuration_and_stale_policy_do_not_register() {
    for network in ["TESTNET", "PUBLIC"] {
        let s = Setup::new(network);
        let e = &s.e;
        let key = EvmKey::from_slice(&[4; 32]).unwrap();
        let r = s.request(TenantOwner::Evm(evm_address(e, &key)), 4);
        let ch = s.challenge(&r);
        let good = TenantCreationProofs {
            owner: TenantOwnerProof::Evm(evm_sign(e, &key, &ch)),
            bls_keys: bls_proofs(e, &ch),
        };
        let mut bad = good.clone();
        bad.bls_keys = bls_proofs(e, &BytesN::from_array(e, &[0; 32]));
        s.authorize(&ch);
        s.rejected(&r, &bad);
        assert_eq!(s.challenge(&r), ch);
        bad = good.clone();
        bad.owner = TenantOwnerProof::Evm(evm_sign(e, &key, &BytesN::from_array(e, &[0; 32])));
        s.authorize(&ch);
        s.rejected(&r, &bad);
        let mut wrong = r.clone();
        wrong.tenant_id = BytesN::from_array(e, &[99; 32]);
        s.rejected(&wrong, &good);
        wrong = r.clone();
        wrong.policy_version = 2;
        s.rejected(&wrong, &good);
        s.authorize(&ch);
        let a = s.deploy(&r, &good);
        assert!(e
            .invoke_contract::<Option<TenantAccountRegistration>>(
                &s.factory,
                &Symbol::new(e, "get_account_tenant"),
                (a,).into_val(e)
            )
            .is_some());
    }
}

#[test]
#[ignore = "build real release WASMs first"]
fn passkey_creation_fits_default_host_budget() {
    for network in ["TESTNET", "PUBLIC"] {
        for count in [2, 3] {
            let s = Setup::new(network);
            let e = &s.e;
            let key = PasskeyKey::from_slice(&[22; 32]).unwrap();
            let mut r = s.request(TenantOwner::Passkey(passkey_public(e, &key)), 22);
            r.bls_keys = bls_public_keys_count(e, count);
            let ch = s.challenge(&r);
            let proofs = TenantCreationProofs {
                owner: TenantOwnerProof::Passkey(passkey_sign(
                    e,
                    &key,
                    &ch,
                    &s.policy.policy.rp_id_hash,
                    ORIGIN,
                )),
                bls_keys: bls_proofs_count(e, &ch, count),
            };
            s.authorize(&ch);
            e.cost_estimate().budget().reset_default();
            let _ = s.deploy(&r, &proofs);
            std::println!(
                "tenant passkey creation network={} BLS={} CPU={} memory={}",
                network,
                count,
                e.cost_estimate().budget().cpu_instruction_cost(),
                e.cost_estimate().budget().memory_bytes_cost()
            );
        }
    }
}
