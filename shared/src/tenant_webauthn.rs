//! Tenant V1 metadata parsing. The signed bytes remain unchanged; comparisons
//! use decoded JSON strings. Hosted accounts retain their existing ABI/policy.
extern crate alloc;
use crate::{
    account_error::AccountError, webauthn_helper::base64url_encode_no_pad,
    webauthn_validation::MAX_CLIENT_DATA_JSON_LEN,
};
use alloc::string::String;
use serde::Deserialize;
use soroban_sdk::{Bytes, BytesN, Env, Vec};

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
    // V1 does not support embedded/cross-origin ceremonies. Reject this field
    // even if null, rather than silently treating it as absent.
    #[serde(default, rename = "topOrigin", deserialize_with = "reject_top_origin")]
    _top_origin: (),
}

fn reject_top_origin<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom("topOrigin is unsupported"))
}

pub fn validate(
    env: &Env,
    challenge: &BytesN<32>,
    rp: &BytesN<32>,
    origins: &Vec<BytesN<32>>,
    authenticator: &Bytes,
    json: &Bytes,
) -> Result<(), AccountError> {
    if json.len() > MAX_CLIENT_DATA_JSON_LEN {
        return Err(AccountError::ClientDataTooLarge);
    }
    let mut buffer = [0u8; MAX_CLIENT_DATA_JSON_LEN as usize];
    let len = json.len() as usize;
    json.copy_into_slice(&mut buffer[..len]);
    // The library deliberately skips grammar for unknown fields. Validate the
    // complete bounded JSON grammar first, including strings and number tokens.
    if !crate::json_syntax::valid(&buffer[..len]) {
        return Err(AccountError::InvalidClientData);
    }
    let data: ClientData =
        serde_json_wasm::from_slice(&buffer[..len]).map_err(|_| AccountError::InvalidClientData)?;
    if data.kind != "webauthn.get" {
        return Err(AccountError::InvalidClientDataType);
    }
    if Bytes::from_slice(env, data.challenge.as_bytes())
        != base64url_encode_no_pad(env, &challenge.clone().into())
    {
        return Err(AccountError::InvalidChallenge);
    }
    if data.cross_origin {
        return Err(AccountError::CrossOriginNotAllowed);
    }
    if data.origin.is_empty() || data.origin.len() > 512 {
        return Err(AccountError::InvalidOrigin);
    }
    let origin: BytesN<32> = env
        .crypto()
        .sha256(&Bytes::from_slice(env, data.origin.as_bytes()))
        .into();
    if !origins.contains(&origin) {
        return Err(AccountError::InvalidOrigin);
    }
    // WebAuthn assertion header includes the four-byte signature counter.
    if authenticator.len() < 37 {
        return Err(AccountError::InvalidAuthenticatorData);
    }
    let flags = authenticator.get_unchecked(32);
    if flags & 1 == 0 {
        return Err(AccountError::UserPresenceRequired);
    }
    if flags & 4 == 0 {
        return Err(AccountError::UserVerificationRequired);
    }
    // BS requires BE; AT is registration-only and reserved flag bits are invalid.
    if flags & 0x62 != 0 || (flags & 0x10 != 0 && flags & 0x08 == 0) {
        return Err(AccountError::InvalidAuthenticatorData);
    }
    if authenticator.slice(..32) != Bytes::from(rp.clone()) {
        return Err(AccountError::InvalidRpIdHash);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    fn check(json: &[u8], flags: u8, size: usize) -> Result<(), AccountError> {
        let e = Env::default();
        let rp = BytesN::from_array(&e, &[1; 32]);
        let mut auth = [0u8; 37];
        auth[..32].fill(1);
        auth[32] = flags;
        let origins = Vec::from_array(
            &e,
            [
                e.crypto()
                    .sha256(&Bytes::from_slice(&e, b"https://merchant.example"))
                    .into(),
                e.crypto()
                    .sha256(&Bytes::from_slice(&e, b"android:apk-key-hash:approved"))
                    .into(),
            ],
        );
        validate(
            &e,
            &BytesN::from_array(&e, &[0; 32]),
            &rp,
            &origins,
            &Bytes::from_slice(&e, &auth[..size]),
            &Bytes::from_slice(&e, json),
        )
    }
    const CHALLENGE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    fn json(extra: &str) -> std::string::String {
        std::format!(
            r#"{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":"https://merchant.example"{extra}}}"#
        )
    }
    #[test]
    fn approved_web_mobile_and_escaped_strings() {
        assert_eq!(check(json("").as_bytes(), 5, 37), Ok(()));
        assert_eq!(
            check(
                json(",\"crossOrigin\":false,\"extension\":{\"a\":[1,true,null]}").as_bytes(),
                5,
                37
            ),
            Ok(())
        );
        assert_eq!(
            check(
                json("")
                    .replace("https://merchant.example", "android:apk-key-hash:approved")
                    .as_bytes(),
                5,
                37
            ),
            Ok(())
        );
        assert_eq!(
            check(json("").replace("https:", "https\\u003a").as_bytes(), 5, 37),
            Ok(())
        );
        assert_eq!(check(json("").as_bytes(), 0x1d, 37), Ok(()));
    }
    #[test]
    fn origins_are_exact_not_prefix_or_suffix_matches() {
        for origin in [
            "https://merchant.example.attacker.test",
            "https://merchant.example/",
            "http://merchant.example",
            "https://other.example",
            "",
            "null",
        ] {
            assert_eq!(
                check(
                    json("")
                        .replace("https://merchant.example", origin)
                        .as_bytes(),
                    5,
                    37
                ),
                Err(AccountError::InvalidOrigin)
            );
        }
    }
    #[test]
    fn rejects_duplicate_fields_wrong_types_and_cross_origin() {
        for extra in [
            ",\"origin\":\"https://merchant.example\"",
            ",\"type\":\"webauthn.get\"",
            ",\"challenge\":\"x\"",
            ",\"crossOrigin\":false,\"crossOrigin\":false",
            ",\"crossOrigin\":null",
            ",\"topOrigin\":null",
            ",\"topOrigin\":\"https://merchant.example\"",
        ] {
            assert_eq!(
                check(json(extra).as_bytes(), 5, 37),
                Err(AccountError::InvalidClientData)
            );
        }
        assert_eq!(
            check(json(",\"crossOrigin\":true").as_bytes(), 5, 37),
            Err(AccountError::CrossOriginNotAllowed)
        );
        assert_eq!(
            check(
                json("")
                    .replace("webauthn.get", "webauthn.create")
                    .as_bytes(),
                5,
                37
            ),
            Err(AccountError::InvalidClientDataType)
        );
        assert_eq!(
            check(json("").replace(CHALLENGE, "different").as_bytes(), 5, 37),
            Err(AccountError::InvalidChallenge)
        );
    }
    #[test]
    fn rejects_malformed_trailing_and_oversized_json() {
        for value in [
            std::format!("{} trailing", json("")),
            json("").replace("https:", "https:\n"),
            "{}".into(),
            "[]".into(),
            json("").replace("\"origin\"", "\"missing\""),
        ] {
            assert_eq!(
                check(value.as_bytes(), 5, 37),
                Err(AccountError::InvalidClientData)
            );
        }
        assert_eq!(
            check(&[b' '; 4097], 5, 37),
            Err(AccountError::ClientDataTooLarge)
        );
        assert_eq!(check(&[0xff], 5, 37), Err(AccountError::InvalidClientData));
        let nested = std::format!(",\"x\":{}0{}", "[".repeat(130), "]".repeat(130));
        assert_eq!(
            check(json(&nested).as_bytes(), 5, 37),
            Err(AccountError::InvalidClientData)
        );
    }
    #[test]
    fn enforces_authenticator_header_and_flags() {
        let j = json("");
        assert_eq!(
            check(j.as_bytes(), 5, 33),
            Err(AccountError::InvalidAuthenticatorData)
        );
        assert_eq!(
            check(j.as_bytes(), 4, 37),
            Err(AccountError::UserPresenceRequired)
        );
        assert_eq!(
            check(j.as_bytes(), 1, 37),
            Err(AccountError::UserVerificationRequired)
        );
        for flags in [0x15, 0x45, 0x25, 0x07] {
            assert_eq!(
                check(j.as_bytes(), flags, 37),
                Err(AccountError::InvalidAuthenticatorData)
            );
        }
    }
}
