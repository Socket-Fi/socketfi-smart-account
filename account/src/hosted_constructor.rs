#[soroban_sdk::contractimpl]
impl Account {
    pub fn __constructor(
        env: Env,
        challenge: BytesN<32>,
        passkey: Option<BytesN<65>>,
        passkey_sig: Option<socketfi_shared::key_types::PasskeySignature>,
        rpid_hash: Option<BytesN<32>>,
        stellar_signer: Option<BytesN<32>>,
        stellar_address: Option<Address>,
        evm_signer: Option<BytesN<20>>,
        evm_sig: Option<socketfi_shared::key_types::EvmSignature>,
        bls_keys_pop: Vec<socketfi_shared::key_types::BlsKeyWithPoP>,
        guardians: Vec<Address>,
        wasm_hash: BytesN<32>,
        factory: Address,
    ) -> Result<(), AccountError> {
        crate::initialization::initialize(
            env,
            challenge,
            passkey,
            passkey_sig,
            rpid_hash,
            stellar_signer,
            stellar_address,
            evm_signer,
            evm_sig,
            bls_keys_pop,
            guardians,
            wasm_hash,
            factory,
        )
    }
}
