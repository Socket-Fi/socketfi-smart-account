#![no_std]
soroban_sdk::contractmeta!(
    key = "source_repo",
    val = "github:Socket-Fi/socketfi-smart-account"
);
const TENANT_MODE: bool = true;
#[allow(clippy::too_many_arguments)]
mod account {
    include!("../../account/src/account.rs");
    include!("../../account/src/tenant_constructor.rs");
}
#[path = "../../account/src/account_trait.rs"]
mod account_trait;
#[path = "../../account/src/auth.rs"]
mod auth;
#[path = "../../account/src/guardians.rs"]
mod guardians;
#[path = "../../account/src/initialization.rs"]
mod initialization;
#[path = "../../account/src/migrate.rs"]
mod migrate;
#[path = "../../account/src/session_policy.rs"]
mod session_policy;
#[path = "../../account/src/signer_management.rs"]
mod signer_management;
#[path = "../../account/src/states.rs"]
mod states;
#[path = "../../account/src/tenant_policy.rs"]
mod tenant_policy;
#[path = "../../account/src/validation.rs"]
mod validation;
