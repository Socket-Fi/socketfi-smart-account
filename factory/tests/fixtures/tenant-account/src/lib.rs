#![no_std]
//! TEST ONLY. No signing, asset or recovery support. Never approve as account code.
//! Exercises factory constructor arguments and rollback, not owner verification.
use socketfi_shared::tenant::{TenantAccountInit, TenantPolicySnapshot};
use soroban_sdk::{contract, contractimpl, symbol_short, Address, BytesN, Env};

#[contract]
pub struct TenantFixture;

#[contractimpl]
impl TenantFixture {
    pub fn __constructor(e: Env, init: TenantAccountInit) {
        // Test marker for an account implementation rejecting initialization.
        assert!(init.request.nonce.get(0) != Some(255), "fixture rejection");
        let mut snapshot = init.snapshot;
        // Test marker for a faulty account reporting a different stored policy.
        if init.request.nonce.get(0) == Some(254) {
            snapshot.policy_hash = BytesN::from_array(&e, &[0; 32]);
        }
        e.storage()
            .instance()
            .set(&symbol_short!("policy"), &snapshot);
        e.storage()
            .instance()
            .set(&symbol_short!("factory"), &init.factory);
    }

    pub fn get_tenant_policy(e: Env) -> TenantPolicySnapshot {
        e.storage()
            .instance()
            .get(&symbol_short!("policy"))
            .unwrap()
    }

    pub fn get_factory(e: Env) -> Option<Address> {
        e.storage().instance().get(&symbol_short!("factory"))
    }
}
