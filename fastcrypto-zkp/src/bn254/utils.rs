// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::bn254::zk_login::poseidon_zk_login;
use crate::bn254::zk_login::{OIDCProvider, VersionedZkLoginInputs, ZkLoginInputsReader};
use crate::bn254::zk_login_api::Bn254Fr;
use crate::zk_login_utils::Bn254FrElement;
use fastcrypto::encoding::Hex;
use fastcrypto::error::{FastCryptoError, FastCryptoResult};
use fastcrypto::hash::{Blake2b256, HashFunction, Sha256};
use fastcrypto::rsa::Base64UrlUnpadded;
use fastcrypto::rsa::Encoding;
use num_bigint::BigUint;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::str::FromStr;

use super::zk_login::hash_ascii_str_to_field;

const ZK_LOGIN_AUTHENTICATOR_FLAG: u8 = 0x05;
const MAX_KEY_CLAIM_NAME_LENGTH: u16 = 32;
const MAX_KEY_CLAIM_VALUE_LENGTH: u16 = 115;
const MAX_AUD_VALUE_LENGTH: u16 = 145;

/// Derive the 32-byte SHA-256 address seed for zkLogin V2.
///
/// Each string input is prefixed with its byte length as a big-endian `u16`, followed by the
/// 16-byte salt left-padded with 16 zero bytes to 32 bytes.
pub fn gen_address_seed_v2(
    salt: &[u8; 16],
    name: &str,
    value: &str,
    aud: &str,
) -> FastCryptoResult<[u8; 32]> {
    let name_bytes = name.as_bytes();
    let value_bytes = value.as_bytes();
    let aud_bytes = aud.as_bytes();
    if name_bytes.is_empty()
        || name_bytes.len() > V2_MAX_KC_NAME_LEN
        || value_bytes.is_empty()
        || value_bytes.len() > V2_MAX_KC_VALUE_LEN
        || aud_bytes.is_empty()
        || aud_bytes.len() > V2_MAX_AUD_VALUE_LEN
    {
        return Err(FastCryptoError::InvalidInput);
    }

    let mut hasher = Sha256::default();
    for field in [name_bytes, value_bytes, aud_bytes] {
        let len = u16::try_from(field.len()).map_err(|_| FastCryptoError::InvalidInput)?;
        hasher.update(len.to_be_bytes());
        hasher.update(field);
    }
    hasher.update([0u8; 16]);
    hasher.update(salt);
    Ok(hasher.finalize().digest)
}

/// Calculate the Sui address based on address seed and address params.
pub fn get_zk_login_address(
    address_seed: &Bn254FrElement,
    iss: &str,
) -> Result<[u8; 32], FastCryptoError> {
    let mut hasher = Blake2b256::default();
    hasher.update([ZK_LOGIN_AUTHENTICATOR_FLAG]);
    let bytes = iss.as_bytes();
    hasher.update([bytes.len() as u8]);
    hasher.update(bytes);
    hasher.update(address_seed.padded());
    Ok(hasher.finalize().digest)
}

/// Calculate the Sui address based on address seed and address params.
pub fn gen_address_seed(
    salt: &str,
    name: &str,  // i.e. "sub"
    value: &str, // i.e. the sub value
    aud: &str,   // i.e. the client ID
) -> Result<String, FastCryptoError> {
    let salt_hash = poseidon_zk_login(&[(&Bn254FrElement::from_str(salt)?).into()])?;
    gen_address_seed_with_salt_hash(&salt_hash.to_string(), name, value, aud)
}

/// Same as [`gen_address_seed`] but takes the poseidon hash of the salt as input instead of the salt.
pub(crate) fn gen_address_seed_with_salt_hash(
    salt_hash: &str,
    name: &str,  // i.e. "sub"
    value: &str, // i.e. the sub value
    aud: &str,   // i.e. the client ID
) -> Result<String, FastCryptoError> {
    Ok(poseidon_zk_login(&[
        hash_ascii_str_to_field(name, MAX_KEY_CLAIM_NAME_LENGTH)?,
        hash_ascii_str_to_field(value, MAX_KEY_CLAIM_VALUE_LENGTH)?,
        hash_ascii_str_to_field(aud, MAX_AUD_VALUE_LENGTH)?,
        (&Bn254FrElement::from_str(salt_hash)?).into(),
    ])?
    .to_string())
}

/// Return the OIDC authorization URL with a zkLogin V1 nonce.
pub fn get_oidc_url(
    provider: OIDCProvider,
    eph_pk_bytes: &[u8],
    max_epoch: u64,
    client_id: &str,
    redirect_url: &str,
    jwt_randomness: &str,
) -> Result<String, FastCryptoError> {
    let nonce = get_nonce(eph_pk_bytes, max_epoch, jwt_randomness)?;
    oidc_url_with_nonce(provider, client_id, redirect_url, &nonce)
}

/// Return the OIDC authorization URL with a zkLogin V2 nonce.
/// `eph_pubkey_hash` is BLAKE2b-256 of the scheme flag followed by the public key bytes.
pub fn get_oidc_url_v2(
    provider: OIDCProvider,
    eph_pubkey_hash: &[u8; 32],
    max_epoch: u64,
    client_id: &str,
    redirect_url: &str,
    jwt_randomness: &[u8; 16],
) -> FastCryptoResult<String> {
    let nonce = get_nonce_v2(eph_pubkey_hash, max_epoch, jwt_randomness);
    oidc_url_with_nonce(provider, client_id, redirect_url, &nonce)
}

/// Build the provider's authorization URL using a nonce computed by the caller.
fn oidc_url_with_nonce(
    provider: OIDCProvider,
    client_id: &str,
    redirect_url: &str,
    nonce: &str,
) -> FastCryptoResult<String> {
    Ok(match provider {
            OIDCProvider::Google => format!("https://accounts.google.com/o/oauth2/v2/auth?client_id={}&response_type=id_token&redirect_uri={}&scope=openid&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::Twitch => format!("https://id.twitch.tv/oauth2/authorize?client_id={}&force_verify=true&lang=en&login_type=login&redirect_uri={}&response_type=id_token&scope=openid&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::Facebook => format!("https://www.facebook.com/v17.0/dialog/oauth?client_id={}&redirect_uri={}&scope=openid&nonce={}&response_type=id_token", client_id, redirect_url, nonce),
            OIDCProvider::Kakao => format!("https://kauth.kakao.com/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::Apple => format!("https://appleid.apple.com/auth/authorize?client_id={}&redirect_uri={}&scope=email&response_mode=form_post&response_type=code%20id_token&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::Slack => format!("https://slack.com/openid/connect/authorize?response_type=code&client_id={}&redirect_uri={}&nonce={}&scope=openid", client_id, redirect_url, nonce),
            OIDCProvider::Microsoft => format!("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id={}&scope=openid&response_type=id_token&redirect_uri={}&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::KarrierOne => format!("https://accounts.karrier.one/Account/PhoneLogin?ReturnUrl=/connect/authorize?nonce={}&redirect_uri={}&response_type=id_token&scope=openid&client_id={}", nonce, redirect_url, client_id),
            OIDCProvider::Credenza3 => format!("https://accounts.credenza3.com/oauth2/authorize?client_id={}&response_type=token&scope=openid+profile+email+phone&redirect_uri={}&nonce={}&state=state", client_id, redirect_url, nonce),
            OIDCProvider::Onefc => format!("https://login.onepassport.onefc.com/de3ee5c1-5644-4113-922d-e8336569a462/b2c_1a_prod_signupsignin_onesuizklogin/oauth2/v2.0/authorize?client_id={}&scope=openid&response_type=id_token&redirect_uri={}&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::Arden => format!("https://api.arden.cc/auth/authorize?client_id={}&scope=openid&response_type=id_token&redirect_uri={}&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::EveFrontier => format!("https://auth.evefrontier.com/oauth2/authorize?client_id={}&response_type=id_token&scope=openid&redirect_uri={}&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::TestEveFrontier => format!("https://test.auth.evefrontier.com/oauth2/authorize?client_id={}&response_type=id_token&scope=openid&redirect_uri={}&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::PtuEveFrontier => format!("https://ptu.auth.evefrontier.com/oauth2/authorize?client_id={}&response_type=id_token&scope=openid&redirect_uri={}&nonce={}", client_id, redirect_url, nonce),
            OIDCProvider::AwsTenant((region, tenant_id)) => format!("https://{}.auth.{}.amazoncognito.com/login?response_type=token&client_id={}&redirect_uri={}&nonce={}", tenant_id, region, client_id, redirect_url, nonce),
            // this URL is only useful if CLI testing from Sui is needed, can ignore if a frontend test plan is in place
            _ => return Err(FastCryptoError::InvalidInput)
    })
}

/// Return the token exchange URL for the given auth code.
pub fn get_token_exchange_url(
    provider: OIDCProvider,
    client_id: &str,
    redirect_url: &str, // not required for Slack, pass in empty string.
    auth_code: &str,
    client_secret: &str, // not required for Kakao, pass in empty string.
) -> Result<String, FastCryptoError> {
    match provider {
        OIDCProvider::Kakao => Ok(format!("https://kauth.kakao.com/oauth/token?grant_type=authorization_code&client_id={}&redirect_uri={}&code={}", client_id, redirect_url, auth_code)),
        OIDCProvider::Slack => Ok(format!("https://slack.com/api/openid.connect.token?code={}&client_id={}&client_secret={}", auth_code, client_id, client_secret)),
        _ => Err(FastCryptoError::InvalidInput)
    }
}

/// Calculate the nonce for the given parameters. Nonce is defined as the Base64Url encoded of the poseidon hash of 4 inputs:
/// first half of eph_pk_bytes in BigInt, second half of eph_pk_bytes in BigInt, max_epoch and jwt_randomness.
pub fn get_nonce(
    eph_pk_bytes: &[u8],
    max_epoch: u64,
    jwt_randomness: &str,
) -> Result<String, FastCryptoError> {
    let (first, second) = split_to_two_frs(eph_pk_bytes)?;

    let max_epoch = Bn254Fr::from_str(&max_epoch.to_string())
        .expect("max_epoch.to_string is always non empty string without trailing zeros");
    let jwt_randomness =
        Bn254Fr::from_str(jwt_randomness).map_err(|_| FastCryptoError::InvalidInput)?;

    let hash = poseidon_zk_login(&[first, second, max_epoch, jwt_randomness])
        .expect("inputs is not too long");
    let data = BigUint::from(hash).to_bytes_be();
    // NOTE: `data.len() - 20` would underflow if `BigUint::to_bytes_be` returns fewer than 20
    // bytes, which happens iff the hash is `< 2^159`. Poseidon outputs are pseudo-random Fr
    // elements (`< 2^254`), so the probability is ~2^-95 and this case is unreachable in
    // practice. A future fix could left-zero-pad `data` to a canonical 32-byte representation.
    let truncated = &data[data.len() - 20..];
    let mut buf = vec![0; Base64UrlUnpadded::encoded_len(truncated)];
    Ok(Base64UrlUnpadded::encode(truncated, &mut buf)
        .unwrap()
        .to_string())
}

/// Derive the zkLogin V2 nonce from the caller's BLAKE2b-256 digest of the scheme-flagged key.
///
/// Hash the 32-byte key digest, 8-byte big-endian epoch, and 16-byte randomness together
/// with SHA-256. Encode the last 20 bytes of the resulting digest as unpadded base64url.
pub fn get_nonce_v2(
    eph_pubkey_hash: &[u8; 32],
    max_epoch: u64,
    jwt_randomness: &[u8; 16],
) -> String {
    let mut hasher = Sha256::default();
    hasher.update(eph_pubkey_hash);
    hasher.update(max_epoch.to_be_bytes());
    hasher.update(jwt_randomness);
    let digest = hasher.finalize();
    Base64UrlUnpadded::encode_string(&digest.as_ref()[12..])
}

/// A response struct for the salt server.
#[derive(Deserialize, Debug)]
pub struct GetSaltResponse {
    /// The salt in BigInt string.
    salt: String,
}

/// Call the salt server for the given jwt_token and return the salt.
pub async fn get_salt(jwt_token: &str, salt_url: &str) -> Result<String, FastCryptoError> {
    let client = Client::new();
    let body = json!({ "token": jwt_token });
    let response = client
        .post(salt_url)
        .json(&body)
        .header("Content-Type", "application/json")
        .send()
        .await
        .map_err(|_| FastCryptoError::InvalidInput)?;
    let full_bytes = response
        .bytes()
        .await
        .map_err(|_| FastCryptoError::InvalidInput)?;
    let res: GetSaltResponse =
        serde_json::from_slice(&full_bytes).map_err(|_| FastCryptoError::InvalidInput)?;
    Ok(res.salt)
}

/// Call the prover backend to get the zkLogin inputs based on jwt_token, max_epoch, jwt_randomness, eph_pubkey and salt.
pub async fn get_proof(
    jwt_token: &str,
    max_epoch: u64,
    jwt_randomness: &str,
    eph_pubkey: &str,
    salt: &str,
    prover_url: &str,
) -> Result<ZkLoginInputsReader, FastCryptoError> {
    let body = json!({
    "jwt": jwt_token,
    "extendedEphemeralPublicKey": eph_pubkey,
    "maxEpoch": max_epoch,
    "jwtRandomness": jwt_randomness,
    "salt": salt,
    "keyClaimName": "sub",
    });
    let client = Client::new();
    let response = client
        .post(prover_url.to_string())
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|_| FastCryptoError::InvalidInput)?;
    let full_bytes = response
        .bytes()
        .await
        .map_err(|_| FastCryptoError::InvalidInput)?;

    #[cfg(feature = "e2e")]
    println!("get_proof response: {:?}", full_bytes);

    let get_proof_response: ZkLoginInputsReader =
        serde_json::from_slice(&full_bytes).map_err(|_| FastCryptoError::InvalidInput)?;
    Ok(get_proof_response)
}

const V2_MAX_KC_NAME_LEN: usize = 36;
const V2_MAX_KC_VALUE_LEN: usize = 128;
const V2_MAX_AUD_VALUE_LEN: usize = 173;

/// Reject escaped, empty, or oversized V2 seed claims before sending the JWT to the prover.
fn validate_v2_seed_claims(jwt: &str) -> FastCryptoResult<()> {
    use std::borrow::Cow;
    use std::fmt;

    // Track whether a JSON string key was decoded from an escape sequence.
    // Escapes in unrelated keys (e.g. Slack's `https:\/\/...`) and values (e.g. `iss`) are allowed.
    struct JsonKey<'a> {
        value: Cow<'a, str>,
        escaped: bool,
    }

    impl<'de: 'a, 'a> Deserialize<'de> for JsonKey<'a> {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct KeyVisitor;
            impl<'de> serde::de::Visitor<'de> for KeyVisitor {
                type Value = JsonKey<'de>;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a JSON string key")
                }
                fn visit_borrowed_str<E: serde::de::Error>(
                    self,
                    v: &'de str,
                ) -> Result<Self::Value, E> {
                    Ok(JsonKey {
                        value: Cow::Borrowed(v),
                        escaped: false,
                    })
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(JsonKey {
                        value: Cow::Owned(v.to_owned()),
                        escaped: true,
                    })
                }
            }
            deserializer.deserialize_str(KeyVisitor)
        }
    }

    // Borrowed `&'a str` values require the raw JSON bytes to match the decoded value.
    struct SeedClaims<'a> {
        sub: &'a str,
        aud: &'a str,
    }

    impl<'de: 'a, 'a> Deserialize<'de> for SeedClaims<'a> {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct ClaimsVisitor;
            impl<'de> serde::de::Visitor<'de> for ClaimsVisitor {
                type Value = SeedClaims<'de>;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a JWT payload object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut sub: Option<&'de str> = None;
                    let mut aud: Option<&'de str> = None;
                    while let Some(key) = map.next_key::<JsonKey<'de>>()? {
                        match key.value.as_ref() {
                            "sub" => {
                                if key.escaped || sub.is_some() {
                                    return Err(serde::de::Error::custom("invalid sub key"));
                                }
                                sub = Some(map.next_value::<&'de str>()?);
                            }
                            "aud" => {
                                if key.escaped || aud.is_some() {
                                    return Err(serde::de::Error::custom("invalid aud key"));
                                }
                                aud = Some(map.next_value::<&'de str>()?);
                            }
                            _ => {
                                let _ = map.next_value::<serde::de::IgnoredAny>()?;
                            }
                        }
                    }
                    Ok(SeedClaims {
                        sub: sub.ok_or_else(|| serde::de::Error::missing_field("sub"))?,
                        aud: aud.ok_or_else(|| serde::de::Error::missing_field("aud"))?,
                    })
                }
            }
            deserializer.deserialize_map(ClaimsVisitor)
        }
    }

    let mut parts = jwt.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(FastCryptoError::InvalidInput);
    };
    let payload =
        Base64UrlUnpadded::decode_vec(payload).map_err(|_| FastCryptoError::InvalidInput)?;
    if !payload.starts_with(b"{") {
        return Err(FastCryptoError::InvalidInput);
    }
    let claims: SeedClaims =
        serde_json::from_slice(&payload).map_err(|_| FastCryptoError::InvalidInput)?;
    if claims.sub.is_empty()
        || claims.sub.len() > V2_MAX_KC_VALUE_LEN
        || claims.aud.is_empty()
        || claims.aud.len() > V2_MAX_AUD_VALUE_LEN
    {
        return Err(FastCryptoError::InvalidInput);
    }
    Ok(())
}

/// The JSON body of a `/v2` prover response. Other fields, such as `enclaveSigs`, are ignored.
#[serde_with::serde_as]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProverResponseV2 {
    /// Padded standard base64 of the BCS of [`VersionedZkLoginInputs`].
    #[serde_as(as = "fastcrypto::encoding::Base64")]
    zkp_bundle_bcs: Vec<u8>,
}

/// Request versioned zkLogin V2 inputs from a prover's `/v2` endpoint using the `sub` claim.
///
/// Pass the same ephemeral public key hash, epoch, and randomness used for [`get_nonce_v2`].
///
/// This decodes the zkp bundle of the prover response and checks its max epoch. To check that it
/// matches the rest of the request, compare its header and extended issuer claim with the original
/// JWT. Compare its address seed with the seed recomputed from the JWT claims, the `sub` claim
/// name, and the salt.
pub async fn get_proof_v2(
    client: &Client,
    jwt_token: &str,
    max_epoch: u64,
    jwt_randomness: &[u8; 16],
    eph_pubkey_hash: &[u8; 32],
    salt: &[u8; 16],
    prover_url: &str,
) -> FastCryptoResult<VersionedZkLoginInputs> {
    validate_v2_seed_claims(jwt_token)?;
    let response = client
        .post(prover_url)
        .json(&json!({
            "jwt": jwt_token,
            "ephPubkeyHash": Hex::encode_with_format(eph_pubkey_hash),
            "maxEpoch": max_epoch.to_string(),
            "jwtRandomness": u128::from_be_bytes(*jwt_randomness).to_string(),
            "salt": u128::from_be_bytes(*salt).to_string(),
            "keyClaimName": "sub",
        }))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| {
            FastCryptoError::GeneralError(format!("V2 prover request failed: {}", e.without_url()))
        })?;
    let body = response.bytes().await.map_err(|e| {
        FastCryptoError::GeneralError(format!("Invalid V2 prover response: {}", e.without_url()))
    })?;
    decode_prover_response_v2(&body, max_epoch)
}

/// Decode the JSON body of a `/v2` prover response to its zkp bundle.
/// Refuse a bundle whose max epoch is not `max_epoch`.
fn decode_prover_response_v2(
    body: &[u8],
    max_epoch: u64,
) -> FastCryptoResult<VersionedZkLoginInputs> {
    let response: ProverResponseV2 = serde_json::from_slice(body)
        .map_err(|e| FastCryptoError::GeneralError(format!("Invalid V2 prover response: {e}")))?;
    let inputs: VersionedZkLoginInputs = bcs::from_bytes(&response.zkp_bundle_bcs)
        .map_err(|e| FastCryptoError::GeneralError(format!("Invalid V2 zkp bundle: {e}")))?;
    if inputs.max_epoch() != max_epoch {
        return Err(FastCryptoError::GeneralError(
            "The V2 zkp bundle has a different max epoch".to_string(),
        ));
    }
    Ok(inputs)
}

/// Given a `flag || pk_bytes` byte string of length 33 to 47, returns two `Bn254Fr` obtained
/// by splitting the input 16 bytes from the end. Errors if the length is outside `[33, 47]`.
pub fn split_to_two_frs(eph_pk_bytes: &[u8]) -> Result<(Bn254Fr, Bn254Fr), FastCryptoError> {
    if eph_pk_bytes.len() < 33 {
        return Err(FastCryptoError::InputTooShort(33));
    }
    if eph_pk_bytes.len() > 47 {
        return Err(FastCryptoError::InputTooLong(47));
    }
    // Split the bytes deterministically such that the first element contains the first 128
    // bits of the hash, and the second element contains the latter ones.
    let (first_half, second_half) = eph_pk_bytes.split_at(eph_pk_bytes.len() - 16);
    let first_bigint = BigUint::from_bytes_be(first_half);
    let second_bigint = BigUint::from_bytes_be(second_half);

    let eph_public_key_0 = Bn254Fr::from(first_bigint);
    let eph_public_key_1 = Bn254Fr::from(second_bigint);
    Ok((eph_public_key_0, eph_public_key_1))
}

/// Call test issuer for a JWT token based on the request parameters.
pub async fn get_test_issuer_jwt_token(
    client: &reqwest::Client,
    nonce: &str,
    iss: &str,
    sub: &str,
) -> Result<TestIssuerJWTResponse, FastCryptoError> {
    let response = client
        .post(format!(
            "https://jwt-tester.mystenlabs.com/jwt?nonce={}&iss={}&sub={}",
            nonce, iss, sub
        ))
        .header("Content-Type", "application/json")
        .header("Content-Length", "0")
        .send()
        .await
        .map_err(|_| FastCryptoError::InvalidInput)?;
    let full_bytes = response
        .bytes()
        .await
        .map_err(|_| FastCryptoError::InvalidInput)?;

    println!("get_jwt_response response: {:?}", full_bytes);

    let get_jwt_response: TestIssuerJWTResponse =
        serde_json::from_slice(&full_bytes).map_err(|_| FastCryptoError::InvalidInput)?;
    Ok(get_jwt_response)
}

/// The response struct for the test issuer JWT token.
#[derive(Debug, Serialize, Deserialize)]
pub struct TestIssuerJWTResponse {
    /// JWT token string.
    pub jwt: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastcrypto::encoding::{Base64, Encoding as _};

    #[test]
    fn test_decode_prover_response_v2() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("zklogin_v2_vectors.json")).unwrap();
        let find = |prefix: &str| {
            vectors["zkpBundle"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"].as_str().unwrap().starts_with(prefix))
                .unwrap()
                .clone()
        };
        let case = find("dev-v2 prover response:");
        let zkp_bundle = case["expected"]["zkpBundleBcs"].as_str().unwrap();
        let body = |zkp_bundle: &str| {
            json!({ "zkpBundleBcs": zkp_bundle, "enclaveSigs": ["AAEC"] }).to_string()
        };
        let decode = |body: &str, max_epoch| decode_prover_response_v2(body.as_bytes(), max_epoch);

        // The bundle holds the vector inputs. The decoder ignores `enclaveSigs`.
        let inputs = decode(&body(zkp_bundle), 10).unwrap();
        let expected = serde_json::from_value(case["inputs"].clone()).unwrap();
        assert_eq!(inputs, VersionedZkLoginInputs::V2(expected));

        // A bundle for another max epoch is refused.
        assert_eq!(
            decode(&body(zkp_bundle), 11),
            Err(FastCryptoError::GeneralError(
                "The V2 zkp bundle has a different max epoch".to_string()
            ))
        );

        // Base64 without padding, an extra byte and the old response fields are refused.
        let refused = |body: &str, prefix: &str| match decode(body, 10) {
            Err(FastCryptoError::GeneralError(message)) => assert!(message.starts_with(prefix)),
            other => panic!("expected an error that starts with {prefix:?}, got {other:?}"),
        };
        // The dev-v2 bundle is 264 bytes, so its base64 has no padding. This bundle has padding.
        let padded = find("non-ASCII header:")["expected"]["zkpBundleBcs"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(padded.ends_with('='));
        assert!(decode(&body(&padded), 10).is_ok());
        refused(
            &body(padded.trim_end_matches('=')),
            "Invalid V2 prover response",
        );
        let mut extra = Base64::decode(zkp_bundle).unwrap();
        extra.push(0);
        refused(&body(&Base64::encode(extra)), "Invalid V2 zkp bundle");
        refused(
            &json!({ "compressedProof": case["inputs"]["compressedProof"] }).to_string(),
            "Invalid V2 prover response",
        );
    }

    #[test]
    fn test_v2_seed_claims() {
        let validate = |payload: &str| {
            let encoded = Base64UrlUnpadded::encode_string(payload.as_bytes());
            validate_v2_seed_claims(&format!("header.{encoded}.signature"))
        };
        assert!(validate(r#"{"sub":"user/1","aud":"app","iss":"https:\/\/issuer"}"#).is_ok());
        // Escapes in unrelated keys (like Slack's custom claims) are allowed.
        assert!(
            validate(r#"{"https:\/\/slack.com\/team_id":"T1","sub":"user","aud":"app"}"#).is_ok()
        );
        // Exact circuit length limits for sub (128) and aud (173) are accepted.
        let max_sub = "s".repeat(V2_MAX_KC_VALUE_LEN);
        let max_aud = "a".repeat(V2_MAX_AUD_VALUE_LEN);
        assert!(validate(&format!(r#"{{"sub":"{max_sub}","aud":"{max_aud}"}}"#)).is_ok());

        for payload in [
            r#"{"sub":"user\/1","aud":"app"}"#,
            r#"{"sub":"user","aud":"\u0041pp"}"#,
            r#"{"\u0073ub":"user","aud":"app"}"#,
            r#"{"sub":"user","\u0061ud":"app"}"#,
            r#" {"sub":"user","aud":"app"}"#,
            r#"{"sub":"","aud":"app"}"#,
            r#"{"sub":"user","aud":""}"#,
            r#"{"sub":"user","aud":["app"]}"#,
            r#"{"sub":"user","sub":"other","aud":"app"}"#,
            r#"{"sub":"user","aud":"app","aud":"other"}"#,
            r#"["user","app"]"#,
            &format!(r#"{{"sub":"{max_sub}x","aud":"app"}}"#),
            &format!(r#"{{"sub":"user","aud":"{max_aud}x"}}"#),
        ] {
            assert_eq!(
                validate(payload),
                Err(FastCryptoError::InvalidInput),
                "{payload}"
            );
        }
    }
}
