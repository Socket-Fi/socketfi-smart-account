// Deterministic public test fixtures only. Signatures are produced by standard libraries.
use k256::ecdsa::SigningKey as EvmKey;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey as PasskeyKey};
use socketfi_shared::{
    bls::g1_group_gen_point,
    constants::{DST, ETH_PERSONAL_SIGN_PREFIX_32},
    key_types::{BlsKeyWithPoP, EvmSignature, PasskeySignature},
    webauthn_helper::base64url_encode_no_pad,
};
use soroban_sdk::{
    crypto::bls12_381::{Fr, G1Affine},
    Bytes, BytesN, Env, Vec, U256,
};
pub fn evm_address(env: &Env, key: &EvmKey) -> BytesN<20> {
    let public = key.verifying_key().to_encoded_point(false);
    let hash = env
        .crypto()
        .keccak256(&Bytes::from_slice(env, &public.as_bytes()[1..]));
    BytesN::from_array(env, &hash.to_array()[12..].try_into().unwrap())
}

pub fn evm_sign(env: &Env, key: &EvmKey, payload: &BytesN<32>) -> EvmSignature {
    let mut message = Bytes::from_slice(env, ETH_PERSONAL_SIGN_PREFIX_32);
    message.append(&payload.clone().into());
    let hash = env.crypto().keccak256(&message);
    let (signature, recovery_id) = key.sign_prehash_recoverable(&hash.to_array()).unwrap();
    EvmSignature {
        signature: BytesN::from_array(env, &signature.to_bytes().into()),
        recovery_id: recovery_id.to_byte() as u32,
    }
}

pub fn passkey_public(env: &Env, key: &PasskeyKey) -> BytesN<65> {
    BytesN::from_array(
        env,
        &key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap(),
    )
}

pub fn passkey_sign(
    env: &Env,
    key: &PasskeyKey,
    hash: &BytesN<32>,
    rp: &BytesN<32>,
    origin: &str,
) -> PasskeySignature {
    let mut client = Bytes::from_slice(env, b"{\"type\":\"webauthn.get\",\"challenge\":\"");
    client.append(&base64url_encode_no_pad(env, &hash.clone().into()));
    client.append(&Bytes::from_slice(env, b"\",\"origin\":\""));
    client.append(&Bytes::from_slice(env, origin.as_bytes()));
    client.append(&Bytes::from_slice(env, b"\"}"));
    let mut authenticator_data: Bytes = rp.clone().into();
    authenticator_data.append(&Bytes::from_slice(env, &[0x05, 0, 0, 0, 0]));
    let mut message = authenticator_data.clone();
    message.extend_from_array(&env.crypto().sha256(&client).to_array());
    let signature: Signature = key
        .sign_prehash(&env.crypto().sha256(&message).to_array())
        .unwrap();
    let signature = signature.normalize_s().unwrap_or(signature);
    PasskeySignature {
        signature: BytesN::from_array(env, &signature.to_bytes().into()),
        client_data_json: client,
        authenticator_data,
    }
}

pub fn bls_public_keys(env: &Env) -> Vec<BytesN<96>> {
    bls_public_keys_count(env, 2)
}
pub fn bls_public_keys_count(env: &Env, count: u32) -> Vec<BytesN<96>> {
    let bls = env.crypto().bls12_381();
    let generator = -G1Affine::from_bytes(g1_group_gen_point(env));
    let mut keys = Vec::new(env);
    for scalar in 1..=count {
        keys.push_back(
            bls.g1_mul(&generator, &Fr::from_u256(U256::from_u32(env, scalar)))
                .to_bytes(),
        );
    }
    keys
}

pub fn bls_proofs(env: &Env, challenge: &BytesN<32>) -> Vec<BlsKeyWithPoP> {
    bls_proofs_count(env, challenge, 2)
}
pub fn bls_proofs_count(env: &Env, challenge: &BytesN<32>, count: u32) -> Vec<BlsKeyWithPoP> {
    let bls = env.crypto().bls12_381();
    let message = bls.hash_to_g2(
        &challenge.clone().into(),
        &Bytes::from_slice(env, DST.as_bytes()),
    );
    let keys = bls_public_keys_count(env, count);
    let mut proofs = Vec::new(env);
    for (index, scalar) in (1..=count).enumerate() {
        proofs.push_back(BlsKeyWithPoP {
            key: keys.get_unchecked(index as u32),
            sig: bls
                .g2_mul(&message, &Fr::from_u256(U256::from_u32(env, scalar)))
                .to_bytes(),
        });
    }
    proofs
}
