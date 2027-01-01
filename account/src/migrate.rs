use crate::states::{read_factory, read_installed_wasm_hash};

use soroban_sdk::{contractclient, BytesN, Env};

#[allow(dead_code)]
#[contractclient(name = "AccountFactoryClient")]
pub trait AccountFactory {
    fn get_latest_account_wasm(e: Env) -> BytesN<32>;
}

pub fn read_migration_required(
    env: &Env,
) -> Result<(bool, Option<BytesN<32>>), socketfi_shared::account_error::AccountError> {
    use socketfi_shared::account_error::AccountError;
    // Tenant V1 has immutable policy/code; never consult the hosted upgrade pointer.
    if crate::TENANT_MODE {
        crate::tenant_policy::read_required(env)?;
        return Ok((false, None));
    }
    let installed_wasm: BytesN<32> =
        read_installed_wasm_hash(env).ok_or(AccountError::AccountVersionNotFound)?;

    let factory = read_factory(env).ok_or(AccountError::InvalidConfig)?;

    let latest_wasm: BytesN<32> =
        AccountFactoryClient::new(env, &factory).get_latest_account_wasm();

    if installed_wasm == latest_wasm {
        Ok((false, None))
    } else {
        Ok((true, Some(latest_wasm)))
    }
}
