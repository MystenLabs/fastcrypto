// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use fastcrypto::rsa::{Base64UrlUnpadded, Encoding};
use fastcrypto::{error::FastCryptoResult, jwt_utils::JWTHeader};
use reqwest::Client;
use serde_json::Value;

use super::sha256_transcripts::{
    append_fixed_width_be, append_length_prefixed_padded_bytes, sha256_low_253,
};
use super::utils::split_to_two_frs;
use crate::bn254::poseidon::poseidon_merkle_tree;
use crate::bn254::zk_login_api::CircuitVersion;
use crate::bn254::FieldElement;
use crate::zk_login_utils::{
    g1_affine_from_str_projective, g2_affine_from_str_projective, Bn254FrElement, CircomG1,
    CircomG2,
};
pub use ark_bn254::{Bn254, Fr as Bn254Fr};
pub use ark_ff::ToConstraintField;
use ark_ff::{PrimeField, Zero};
use ark_groth16::Proof;
pub use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use fastcrypto::error::FastCryptoError;
use itertools::Itertools;
use num_bigint::BigUint;
use once_cell::sync::Lazy;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeAs, IfIsHumanReadable, Same, SerializeAs};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::collections::HashMap;
use std::error::Error;
use std::fmt::Display;
use std::str::FromStr;
use std::sync::RwLock;

/// Key for the modulus hash cache: (modulus bytes, max_rsa_bits).
type ModulusHashKey = (Vec<u8>, u16);

/// JWKs rotate occasionally, so caching by (modulus bytes, max_rsa_bits) avoids recomputing
/// bit-packing + poseidon hash on every verification. For V1 circuit verification only
static MODULUS_HASH_CACHE: Lazy<RwLock<HashMap<ModulusHashKey, Bn254Fr>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));

/// Maximum number of entries in the modulus hash cache.
const MODULUS_HASH_CACHE_MAX_SIZE: usize = 100;

fn cached_modulus_hash(modulus: &[u8], max_rsa_bits: u16) -> Result<Bn254Fr, FastCryptoError> {
    if let Some(f) = MODULUS_HASH_CACHE
        .read()
        .ok()
        .and_then(|m| m.get(&(modulus.to_vec(), max_rsa_bits)).copied())
    {
        return Ok(f);
    }
    let f = hash_to_field(&[BigUint::from_bytes_be(modulus)], max_rsa_bits, PACK_WIDTH)?;
    if let Ok(mut m) = MODULUS_HASH_CACHE.write() {
        if m.len() >= MODULUS_HASH_CACHE_MAX_SIZE {
            m.clear();
        }
        m.insert((modulus.to_vec(), max_rsa_bits), f);
    }
    Ok(f)
}

/// Clear the modulus hash cache for testing only benchmark.
#[cfg(any(test, feature = "test-utils"))]
pub fn clear_cache_for_testing() {
    if let Ok(mut m) = MODULUS_HASH_CACHE.write() {
        m.clear();
    }
}

#[cfg(test)]
#[path = "unit_tests/zk_login_tests.rs"]
mod zk_login_tests;

#[cfg(feature = "e2e")]
#[cfg(test)]
#[path = "unit_tests/zk_login_e2e_tests.rs"]
mod zk_login_e2e_tests;

const PACK_WIDTH: u8 = 248;
const ISS: &str = "iss";
const BASE64_URL_CHARSET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Key to identify a JWK, consists of iss and kid.
#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize, PartialOrd, Ord)]
pub struct JwkId {
    /// iss string that identifies the OIDC provider.
    pub iss: String,
    /// kid string that identifies the JWK.
    pub kid: String,
}

impl JwkId {
    /// Create a new JwkId.
    pub fn new(iss: String, kid: String) -> Self {
        // if a Microsoft iss is found, remove the tenant id from it
        if match_microsoft_iss_substring(&iss) {
            return Self {
                iss: "https://login.microsoftonline.com/v2.0".to_string(),
                kid,
            };
        }
        Self { iss, kid }
    }
}

/// The provider config consists of iss string and jwk endpoint.
#[derive(Debug)]
pub struct ProviderConfig {
    /// iss string that identifies the OIDC provider.
    pub iss: String,
    /// The JWK url string for the given provider.
    pub jwk_endpoint: String,
}

impl ProviderConfig {
    /// Create a new provider config.
    pub fn new(iss: &str, jwk_endpoint: &str) -> Self {
        Self {
            iss: iss.to_string(),
            jwk_endpoint: jwk_endpoint.to_string(),
        }
    }
}

/// Supported OIDC providers.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum OIDCProvider {
    /// See <https://accounts.google.com/.well-known/openid-configuration>
    Google,
    /// See <https://id.twitch.tv/oauth2/.well-known/openid-configuration>
    Twitch,
    /// See <https://www.facebook.com/.well-known/openid-configuration/>
    Facebook,
    /// See <https://kauth.kakao.com/.well-known/openid-configuration>
    Kakao,
    /// See <https://appleid.apple.com/.well-known/openid-configuration>
    Apple,
    /// See <https://slack.com/.well-known/openid-configuration>
    Slack,
    /// This is a test issuer maintained by Mysten that will return a JWT non-interactively.
    /// See <https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration>
    Microsoft,
    /// Example: <https://cognito-idp.us-east-1.amazonaws.com/us-east-1_LPSLCkC3A/.well-known/jwks.json>
    AwsTenant((String, String)),
    /// <https://accounts.karrier.one/.well-known/openid-configuration>
    KarrierOne,
    /// <https://accounts.credenza3.com/openid-configuration>
    Credenza3,
    /// This is a test issuer that will return a JWT non-interactively.
    TestIssuer,
    /// Test issuer for key 8192.
    TestIssuerKey8192,
    /// <https://oauth2.playtron.one/.well-known/jwks.json>
    Playtron,
    /// <https://auth.3dos.io/.well-known/openid-configuration>
    Threedos,
    /// <https://login.onepassport.onefc.com/de3ee5c1-5644-4113-922d-e8336569a462/b2c_1a_prod_signupsignin_onesuizklogin/v2.0/.well-known/openid-configuration>
    Onefc,
    /// <https://accounts.fantv.world/.well-known/openid-configuration>
    FanTV,
    /// <https://api.arden.cc/auth/jwks>
    Arden,
    /// <https://auth.evefrontier.com/.well-known/jwks.json>
    EveFrontier,
    /// <https://test.auth.evefrontier.com/.well-known/jwks.json>
    TestEveFrontier,
    /// <https://ptu.auth.evefrontier.com/.well-known/jwks.json>
    PtuEveFrontier,
}

impl FromStr for OIDCProvider {
    type Err = FastCryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Google" => Ok(Self::Google),
            "Twitch" => Ok(Self::Twitch),
            "Facebook" => Ok(Self::Facebook),
            "Kakao" => Ok(Self::Kakao),
            "Apple" => Ok(Self::Apple),
            "Slack" => Ok(Self::Slack),
            "TestIssuer" => Ok(Self::TestIssuer),
            "TestIssuerKey8192" => Ok(Self::TestIssuerKey8192),
            "Microsoft" => Ok(Self::Microsoft),
            "KarrierOne" => Ok(Self::KarrierOne),
            "Credenza3" => Ok(Self::Credenza3),
            "Playtron" => Ok(Self::Playtron),
            "Threedos" => Ok(Self::Threedos),
            "Onefc" => Ok(Self::Onefc),
            "FanTV" => Ok(Self::FanTV),
            "Arden" => Ok(Self::Arden),
            "EveFrontier" => Ok(Self::EveFrontier),
            "TestEveFrontier" => Ok(Self::TestEveFrontier),
            "PtuEveFrontier" => Ok(Self::PtuEveFrontier),
            _ => {
                let re = Regex::new(
                    r"AwsTenant-region:(?P<region>[^.]+)-tenant_id:(?P<tenant_id>[^/]+)",
                )
                .unwrap();
                if let Some(captures) = re.captures(s) {
                    let region = captures.name("region").unwrap().as_str();
                    let tenant_id = captures.name("tenant_id").unwrap().as_str();
                    Ok(Self::AwsTenant((region.to_owned(), tenant_id.to_owned())))
                } else {
                    Err(FastCryptoError::InvalidInput)
                }
            }
        }
    }
}

impl Display for OIDCProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Google => write!(f, "Google"),
            Self::Twitch => write!(f, "Twitch"),
            Self::Facebook => write!(f, "Facebook"),
            Self::Kakao => write!(f, "Kakao"),
            Self::Apple => write!(f, "Apple"),
            Self::Slack => write!(f, "Slack"),
            Self::TestIssuer => write!(f, "TestIssuer"),
            Self::TestIssuerKey8192 => write!(f, "TestIssuerKey8192"),
            Self::Microsoft => write!(f, "Microsoft"),
            Self::KarrierOne => write!(f, "KarrierOne"),
            Self::Credenza3 => write!(f, "Credenza3"),
            Self::Playtron => write!(f, "Playtron"),
            Self::Threedos => write!(f, "Threedos"),
            Self::Onefc => write!(f, "Onefc"),
            Self::FanTV => write!(f, "FanTV"),
            Self::Arden => write!(f, "Arden"),
            Self::EveFrontier => write!(f, "EveFrontier"),
            Self::TestEveFrontier => write!(f, "TestEveFrontier"),
            Self::PtuEveFrontier => write!(f, "PtuEveFrontier"),
            Self::AwsTenant((region, tenant_id)) => {
                write!(f, "AwsTenant-region:{}-tenant_id:{}", region, tenant_id)
            }
        }
    }
}

impl OIDCProvider {
    /// Returns the provider config consisting of iss and jwk endpoint.
    pub fn get_config(&self) -> ProviderConfig {
        match self {
            OIDCProvider::Google => ProviderConfig::new(
                "https://accounts.google.com",
                "https://www.googleapis.com/oauth2/v2/certs",
            ),
            OIDCProvider::Twitch => ProviderConfig::new(
                "https://id.twitch.tv/oauth2",
                "https://id.twitch.tv/oauth2/keys",
            ),
            OIDCProvider::Facebook => ProviderConfig::new(
                "https://www.facebook.com",
                "https://www.facebook.com/.well-known/oauth/openid/jwks/",
            ),
            OIDCProvider::Kakao => ProviderConfig::new(
                "https://kauth.kakao.com",
                "https://kauth.kakao.com/.well-known/jwks.json",
            ),
            OIDCProvider::Apple => ProviderConfig::new(
                "https://appleid.apple.com",
                "https://appleid.apple.com/auth/keys",
            ),
            OIDCProvider::Slack => {
                ProviderConfig::new("https://slack.com", "https://slack.com/openid/connect/keys")
            }
            OIDCProvider::Microsoft => ProviderConfig::new(
                "https://login.microsoftonline.com/v2.0",
                "https://login.microsoftonline.com/common/discovery/v2.0/keys",
            ),
            OIDCProvider::AwsTenant((region, tenant_id)) => ProviderConfig::new(
                &format!("https://cognito-idp.{}.amazonaws.com/{}", region, tenant_id),
                &format!(
                    "https://cognito-idp.{}.amazonaws.com/{}/.well-known/jwks.json",
                    region, tenant_id
                ),
            ),
            OIDCProvider::KarrierOne => ProviderConfig::new(
                "https://accounts.karrier.one/",
                "https://accounts.karrier.one/.well-known/jwks",
            ),
            OIDCProvider::Credenza3 => ProviderConfig::new(
                "https://accounts.credenza3.com",
                "https://accounts.credenza3.com/jwks",
            ),
            OIDCProvider::TestIssuer => ProviderConfig::new(
            "https://oauth.sui.io",
                "https://jwt-tester.mystenlabs.com/.well-known/jwks.json",
            ),
            OIDCProvider::TestIssuerKey8192 => ProviderConfig::new(
                "https://jwt-tester.mystenlabs.com",
                "https://jwt-tester.mystenlabs.com/8192/jwks.json",
            ),
            OIDCProvider::Playtron => ProviderConfig::new(
                "https://oauth2.playtron.one",
                "https://oauth2.playtron.one/.well-known/jwks.json",
            ),
            OIDCProvider::Threedos => ProviderConfig::new(
                "https://auth.3dos.io",
                "https://auth.3dos.io/.well-known/jwks.json",
            ),
            OIDCProvider::Onefc => ProviderConfig::new(
                "https://login.onepassport.onefc.com/de3ee5c1-5644-4113-922d-e8336569a462/v2.0/",
                "https://login.onepassport.onefc.com/de3ee5c1-5644-4113-922d-e8336569a462/b2c_1a_prod_signupsignin_onesuizklogin/discovery/v2.0/keys",
            ),
            OIDCProvider::FanTV => ProviderConfig::new(
                "https://accounts.fantv.world",
                "https://fantv-apis.fantiger.com/v1/web3/jwks.json",
            ),
            OIDCProvider::Arden => ProviderConfig::new(
                "https://oidc.arden.cc",
                "https://api.arden.cc/auth/jwks",
            ),
            OIDCProvider::EveFrontier => ProviderConfig::new(
                "auth.evefrontier.com",
                "https://auth.evefrontier.com/.well-known/jwks.json"
            ),
            OIDCProvider::TestEveFrontier => ProviderConfig::new(
                "test.auth.evefrontier.com",
                "https://test.auth.evefrontier.com/.well-known/jwks.json"
            ),
            OIDCProvider::PtuEveFrontier => ProviderConfig::new(
                "ptu.auth.evefrontier.com",
                "https://ptu.auth.evefrontier.com/.well-known/jwks.json"
            )
        }
    }

    /// Returns the OIDCProvider for the given iss string.
    pub fn from_iss(iss: &str) -> Result<Self, FastCryptoError> {
        match iss {
            "https://accounts.google.com" => Ok(Self::Google),
            "https://id.twitch.tv/oauth2" => Ok(Self::Twitch),
            "https://www.facebook.com" => Ok(Self::Facebook),
            "https://kauth.kakao.com" => Ok(Self::Kakao),
            "https://appleid.apple.com" => Ok(Self::Apple),
            "https://slack.com" => Ok(Self::Slack),
            "https://oauth.sui.io" => Ok(Self::TestIssuer),
            "https://jwt-tester.mystenlabs.com" => Ok(Self::TestIssuerKey8192),
            "https://accounts.karrier.one/" => Ok(Self::KarrierOne),
            "https://accounts.credenza3.com" => Ok(Self::Credenza3),
            "https://oauth2.playtron.one" => Ok(Self::Playtron),
            "https://auth.3dos.io" => Ok(Self::Threedos),
            "https://login.onepassport.onefc.com/de3ee5c1-5644-4113-922d-e8336569a462/v2.0/" => {
                Ok(Self::Onefc)
            }
            "https://accounts.fantv.world" => Ok(Self::FanTV),
            "https://oidc.arden.cc" => Ok(Self::Arden),
            "auth.evefrontier.com" => Ok(Self::EveFrontier),
            "test.auth.evefrontier.com" => Ok(Self::TestEveFrontier),
            "ptu.auth.evefrontier.com" => Ok(Self::PtuEveFrontier),
            iss if match_microsoft_iss_substring(iss) => Ok(Self::Microsoft),
            _ => match parse_aws_iss_substring(iss) {
                Ok((region, tenant_id)) => {
                    Ok(Self::AwsTenant((region.to_string(), tenant_id.to_string())))
                }
                Err(_) => Err(FastCryptoError::InvalidInput),
            },
        }
    }
}

/// Check if the iss string is formatted as Microsoft's pattern.
fn match_microsoft_iss_substring(iss: &str) -> bool {
    iss.starts_with("https://login.microsoftonline.com/") && iss.ends_with("/v2.0")
}

/// Parse the region and tenant_id from the iss string for AWS.
fn parse_aws_iss_substring(url: &str) -> Result<(&str, &str), FastCryptoError> {
    let re =
        Regex::new(r"https://cognito-idp\.(?P<region>[^.]+)\.amazonaws\.com/(?P<tenant_id>[^/]+)")
            .unwrap();

    if let Some(captures) = re.captures(url) {
        // Extract the region and tenant_id from the captures
        let region = captures.name("region").unwrap().as_str();
        let tenant_id = captures.name("tenant_id").unwrap().as_str();

        Ok((region, tenant_id))
    } else {
        Err(FastCryptoError::InvalidInput)
    }
}
/// Struct that contains info for a JWK. A list of them for different kids can
/// be retrieved from the JWK endpoint (e.g. <https://www.googleapis.com/oauth2/v3/certs>).
/// The JWK is used to verify the JWT token.
#[derive(PartialEq, Eq, Hash, Debug, Clone, Serialize, Deserialize, PartialOrd, Ord)]
pub struct JWK {
    /// Key type parameter, <https://datatracker.ietf.org/doc/html/rfc7517#section-4.1>
    pub kty: String,
    /// RSA public exponent, <https://datatracker.ietf.org/doc/html/rfc7517#section-9.3>
    pub e: String,
    /// RSA modulus, <https://datatracker.ietf.org/doc/html/rfc7517#section-9.3>
    pub n: String,
    /// Algorithm parameter, <https://datatracker.ietf.org/doc/html/rfc7517#section-4.4>
    pub alg: String,
}

/// Reader struct to parse all fields in a JWK from JSON.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct JWKReader {
    e: String,
    n: String,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    my_use: Option<String>,
    kid: String,
    kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    alg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5c: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5t: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
}

impl JWK {
    const ALGORITHM: &str = "RS256";

    /// Parse JWK from the reader struct.
    pub fn from_reader(reader: JWKReader) -> FastCryptoResult<Self> {
        let jwk = Self {
            kty: reader.kty,
            e: trim(reader.e),
            n: trim(reader.n),
            // Some providers, such as Microsoft, omit alg from their JWKs.
            alg: reader.alg.unwrap_or_else(|| Self::ALGORITHM.to_string()),
        };
        jwk.validate()?;
        Ok(jwk)
    }

    /// Check that the JWK specifies RSA, RS256, and exponent 65537.
    pub(super) fn validate(&self) -> FastCryptoResult<()> {
        if self.kty != "RSA" || self.e != "AQAB" || self.alg != Self::ALGORITHM {
            return Err(FastCryptoError::InvalidInput);
        }
        Ok(())
    }

    /// Decode the RSA modulus from unpadded Base64URL into big-endian bytes.
    pub(super) fn decode_modulus(&self) -> FastCryptoResult<Vec<u8>> {
        Base64UrlUnpadded::decode_vec(&self.n).map_err(|_| {
            FastCryptoError::GeneralError("Invalid Base64 encoded jwk modulus".to_string())
        })
    }

    /// Decode a canonical RSA modulus with a V2 bit length of 2048–8192 in 32-bit steps.
    pub fn decode_modulus_v2(&self) -> FastCryptoResult<Vec<u8>> {
        let modulus = self.decode_modulus()?;
        let max_len = usize::from(CircuitVersion::V2.config().max_rsa_bits / 8);
        if !(256..=max_len).contains(&modulus.len())
            || !modulus.len().is_multiple_of(4)
            || modulus[0] & 0x80 == 0
        {
            return Err(FastCryptoError::InvalidInput);
        }
        Ok(modulus)
    }
}

/// Trim trailing '=' so that it is considered a valid base64 url encoding string by base64ct library.
fn trim(str: String) -> String {
    str.trim_end_matches('=').to_owned()
}

/// Fetch JWKs from the given provider and return a list of JwkId -> JWK.
pub async fn fetch_jwks(
    provider: &OIDCProvider,
    client: &Client,
    skip_on_invalid_jwk: bool,
) -> Result<Vec<(JwkId, JWK)>, FastCryptoError> {
    let response = client
        .get(provider.get_config().jwk_endpoint)
        .send()
        .await
        .map_err(|e| {
            FastCryptoError::GeneralError(format!(
                "Failed to get JWK {:?} {:?} {:?}",
                e.source(),
                e.to_string(),
                provider
            ))
        })?;
    let bytes = response.bytes().await.map_err(|e| {
        FastCryptoError::GeneralError(format!(
            "Failed to get bytes {:?} {:?}",
            e.to_string(),
            provider
        ))
    })?;
    parse_jwks(&bytes, provider, skip_on_invalid_jwk)
}

/// Parse the JWK bytes received from the given provider and return a list of JwkId -> JWK.
pub fn parse_jwks(
    json_bytes: &[u8],
    provider: &OIDCProvider,
    skip_on_invalid_jwk: bool,
) -> Result<Vec<(JwkId, JWK)>, FastCryptoError> {
    let json_str = String::from_utf8_lossy(json_bytes);
    let parsed_list: Result<serde_json::Value, serde_json::Error> = serde_json::from_str(&json_str);
    if let Ok(parsed_list) = parsed_list {
        if let Some(keys) = parsed_list["keys"].as_array() {
            let mut ret = Vec::new();
            for k in keys {
                if skip_on_invalid_jwk {
                    // skips if invalid jwk is found, only error if no valid jwk is found for a provider.
                    if let Ok(parsed) = serde_json::from_value::<JWKReader>(k.clone()) {
                        if let Ok(jwk) = JWK::from_reader(parsed.clone()) {
                            ret.push((JwkId::new(provider.get_config().iss, parsed.kid), jwk));
                        }
                    }
                } else {
                    // legacy handling, if any jwk failed parsing, exit and error.
                    let parsed: JWKReader = serde_json::from_value(k.clone())
                        .map_err(|_| FastCryptoError::GeneralError("Parse error".to_string()))?;

                    ret.push((
                        JwkId::new(provider.get_config().iss, parsed.kid.clone()),
                        JWK::from_reader(parsed)?,
                    ));
                }
            }
            if skip_on_invalid_jwk && ret.is_empty() {
                return Err(FastCryptoError::GeneralError(
                    "No valid JWKs found".to_string(),
                ));
            }
            return Ok(ret);
        }
    }
    Err(FastCryptoError::GeneralError(
        "Invalid JWK response".to_string(),
    ))
}

/// A claim consists of value and index_mod_4.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Claim {
    value: String,
    index_mod_4: u8,
}

/// A struct of parsed JWT details, consists of kid and iss.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct JWTDetails {
    kid: String,
    iss: String,
}

impl JWTDetails {
    /// Read in the Claim and header string. Parse and validate kid, header, iss as JWT details.
    pub fn new(header_base64: &str, claim: &Claim) -> Result<Self, FastCryptoError> {
        let ext_claim = decode_base64_url(&claim.value, &claim.index_mod_4)?;
        let iss = verify_extended_claim(&ext_claim, ISS)?;
        Ok(JWTDetails {
            kid: JWTHeader::new(header_base64)?.kid,
            iss,
        })
    }
}

/// All inputs required for the zk login proof verification and other public inputs.
#[derive(Debug, Clone, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZkLoginInputs {
    proof_points: ZkLoginProof,
    iss_base64_details: Claim,
    header_base64: String,
    address_seed: Bn254FrElement,
    #[serde(skip)]
    jwt_details: JWTDetails,
}

/// The reader struct for the proving service response.
#[derive(Debug, Clone, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZkLoginInputsReader {
    proof_points: ZkLoginProof,
    iss_base64_details: Claim,
    header_base64: String,
    #[serde(skip)]
    jwt_details: JWTDetails,
}

impl ZkLoginInputs {
    /// Parse the proving service response and pass in the address seed. Initialize the jwt details struct.
    pub fn from_json(value: &str, address_seed: &str) -> Result<Self, FastCryptoError> {
        let reader: ZkLoginInputsReader =
            serde_json::from_str(value).map_err(|_| FastCryptoError::InvalidInput)?;
        Self::from_reader(reader, address_seed)
    }

    /// Initialize ZkLoginInputs from the reader.
    pub fn from_reader(
        reader: ZkLoginInputsReader,
        address_seed: &str,
    ) -> Result<Self, FastCryptoError> {
        ZkLoginInputs {
            proof_points: reader.proof_points,
            iss_base64_details: reader.iss_base64_details,
            header_base64: reader.header_base64,
            address_seed: Bn254FrElement::from_str(address_seed)
                .map_err(|_| FastCryptoError::InvalidInput)?,
            jwt_details: reader.jwt_details,
        }
        .init()
    }

    /// Initialize JWTDetails by parsing header_base64 and iss_base64_details.
    pub fn init(&mut self) -> Result<Self, FastCryptoError> {
        self.jwt_details = JWTDetails::new(&self.header_base64, &self.iss_base64_details)?;
        Ok(self.to_owned())
    }

    /// Get the parsed kid string.
    pub fn get_kid(&self) -> &str {
        &self.jwt_details.kid
    }

    /// Get the parsed iss string.
    pub fn get_iss(&self) -> &str {
        &self.jwt_details.iss
    }

    /// Get the proof after the point checks.
    pub fn get_proof_v1(&self) -> FastCryptoResult<Proof<Bn254>> {
        self.proof_points.as_arkworks()
    }

    /// Get the address seed string.
    pub fn get_address_seed(&self) -> &Bn254FrElement {
        &self.address_seed
    }

    /// Calculate the V1 circuit's single public input using Poseidon.
    pub fn calculate_all_inputs_hash_v1(
        &self,
        eph_pk_bytes: &[u8],
        modulus: &[u8],
        max_epoch: u64,
    ) -> Result<Bn254Fr, FastCryptoError> {
        let config = CircuitVersion::V1.config();
        if self.header_base64.len() > config.max_header_len_b64 as usize {
            return Err(FastCryptoError::GeneralError("Header too long".to_string()));
        }

        let (first, second) = split_to_two_frs(eph_pk_bytes)?;
        let addr_seed = (&self.address_seed).into();
        let max_epoch_f = (&Bn254FrElement::from_str(&max_epoch.to_string())?).into();
        let index_mod_4_f =
            (&Bn254FrElement::from_str(&self.iss_base64_details.index_mod_4.to_string())?).into();
        let iss_base64_f =
            hash_ascii_str_to_field(&self.iss_base64_details.value, config.max_iss_len)?;
        let header_f = hash_ascii_str_to_field(&self.header_base64, config.max_header_len_b64)?;
        let modulus_f = cached_modulus_hash(modulus, config.max_rsa_bits)?;
        poseidon_zk_login(&[
            first,
            second,
            addr_seed,
            max_epoch_f,
            iss_base64_f,
            index_mod_4_f,
            header_f,
            modulus_f,
        ])
    }
}

/// All inputs required for V2 proof verification. V2 carries the exact decoded extended issuer
/// claim instead of a base64-encoded JWT payload fragment.
#[serde_with::serde_as]
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZkLoginInputsV2 {
    /// A 128-byte compressed proof, represented in JSON as "0x" followed by 256 hex characters.
    #[schemars(with = "String")]
    #[serde(rename = "compressedProof")]
    proof: ZkLoginProofV2,
    ext_iss_ascii: String,
    /// The decoded JWT header (JSON text). The circuit hashes its base64url form.
    header_json: String,
    /// The complete SHA-256 address seed, represented in JSON as "0x" followed by 64 hex characters.
    #[serde_as(as = "serde_with::IfIsHumanReadable<fastcrypto::encoding::Hex>")]
    #[schemars(with = "String")]
    address_seed_sha256: [u8; 32],
    /// The last epoch of the ephemeral key, represented in JSON as a decimal string.
    #[serde_as(as = "serde_with::IfIsHumanReadable<serde_with::DisplayFromStr>")]
    #[schemars(with = "String")]
    max_epoch: u64,
}

impl ZkLoginInputsV2 {
    /// Borrow the proof after the subgroup check.
    /// G1 has cofactor 1. Thus, only the G2 point `b` needs the check.
    pub(super) fn get_proof(&self) -> FastCryptoResult<&Proof<Bn254>> {
        let proof = &self.proof.0;
        if !proof.b.is_in_correct_subgroup_assuming_on_curve() {
            return Err(FastCryptoError::InvalidInput);
        }
        Ok(proof)
    }

    /// Calculate the V2 circuit's single public input.
    /// Call [Self::parse_iss_and_kid] first to validate the issuer and header.
    pub(super) fn calculate_all_inputs_hash(
        &self,
        eph_pubkey_hash: &[u8; 32],
        modulus: &[u8],
    ) -> Result<Bn254Fr, FastCryptoError> {
        let transcript = self.encode_public_inputs_transcript(eph_pubkey_hash, modulus)?;
        Ok(Bn254Fr::from_be_bytes_mod_order(&sha256_low_253(
            &transcript,
        )))
    }

    /// Check the issuer and header against the circuit limits, then extract the issuer and key ID.
    pub fn parse_iss_and_kid(&self) -> Result<(String, String), FastCryptoError> {
        let config = CircuitVersion::V2.config();
        let header_base64_len = Base64UrlUnpadded::encoded_len(self.header_json.as_bytes());
        if header_base64_len > usize::from(config.max_header_len_b64) {
            return Err(FastCryptoError::GeneralError("Header too long".to_string()));
        }
        // Serde also accepts positional arrays for structs. A JWT header must be an object.
        if !self
            .header_json
            .trim_start_matches([' ', '\t', '\n', '\r'])
            .starts_with('{')
        {
            return Err(FastCryptoError::InvalidInput);
        }
        let iss = parse_v2_ext_iss(&self.ext_iss_ascii)?;
        let kid = JWTHeader::from_json(self.header_json.as_bytes())?.kid;
        Ok((iss, kid))
    }

    /// Return the 32-byte SHA-256 address seed.
    pub fn address_seed_sha256(&self) -> &[u8; 32] {
        &self.address_seed_sha256
    }

    /// Return the last epoch of the ephemeral key. The proof binds this value.
    pub fn max_epoch(&self) -> u64 {
        self.max_epoch
    }

    /// Append the 32-byte key commitment, 32-byte address seed, and big-endian epoch.
    /// Prefix the issuer and unpadded base64url header with their original lengths
    /// as big-endian u16s, then right-pad each field to its circuit width.
    /// Left-pad the RSA modulus to the circuit's modulus width.
    fn encode_public_inputs_transcript(
        &self,
        eph_pubkey_hash: &[u8; 32],
        modulus: &[u8],
    ) -> FastCryptoResult<Vec<u8>> {
        let config = CircuitVersion::V2.config();
        let max_modulus_len = usize::from(config.max_rsa_bits / 8);
        if modulus.len() > max_modulus_len {
            return Err(FastCryptoError::InputTooLong(max_modulus_len));
        }

        let mut transcript = Vec::new();
        transcript.extend_from_slice(eph_pubkey_hash);
        transcript.extend_from_slice(&self.address_seed_sha256);
        transcript.extend_from_slice(&self.max_epoch.to_be_bytes());
        append_length_prefixed_padded_bytes(
            &mut transcript,
            self.ext_iss_ascii.as_bytes(),
            usize::from(config.max_iss_len),
        )?;
        append_length_prefixed_padded_bytes(
            &mut transcript,
            // RFC 7515 §§2 and 7.1 require unpadded base64url for the protected header.
            Base64UrlUnpadded::encode_string(self.header_json.as_bytes()).as_bytes(),
            usize::from(config.max_header_len_b64),
        )?;
        append_fixed_width_be(&mut transcript, modulus, max_modulus_len)?;
        Ok(transcript)
    }
}

/// Versioned inputs for the extended zkLogin verifier: the zkp bundle of a zkLogin signature.
/// BCS writes the variant index first. This byte is the zkp bundle flag. It selects the proof
/// system, the curve, the verifying key and the fields. The address does not commit to it.
/// The V2 prover returns the BCS bytes as `zkpBundleBcs`, so wallets need no change for a new
/// variant. Sui reads the issuer, the key ID, the address seed and the max epoch with the
/// methods below. The address uses the issuer and the seed, so a user keeps the same address
/// when the variant changes.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub enum VersionedZkLoginInputs {
    /// 0x00: Groth16 on BN254, with the V2 circuit and its verifying key.
    V2(ZkLoginInputsV2),
}

impl VersionedZkLoginInputs {
    /// Check the issuer and header against the circuit limits, then extract the issuer and key ID.
    pub fn parse_iss_and_kid(&self) -> Result<(String, String), FastCryptoError> {
        match self {
            VersionedZkLoginInputs::V2(inputs) => inputs.parse_iss_and_kid(),
        }
    }

    /// Return the 32-byte SHA-256 address seed.
    pub fn address_seed_sha256(&self) -> &[u8; 32] {
        match self {
            VersionedZkLoginInputs::V2(inputs) => inputs.address_seed_sha256(),
        }
    }

    /// Return the last epoch of the ephemeral key. The proof binds this value.
    pub fn max_epoch(&self) -> u64 {
        match self {
            VersionedZkLoginInputs::V2(inputs) => inputs.max_epoch(),
        }
    }
}

/// The struct for zk login proof.
#[derive(Debug, Clone, JsonSchema, Serialize, Deserialize)]
pub struct ZkLoginProof {
    a: CircomG1,
    b: CircomG2,
    c: CircomG1,
}

impl ZkLoginProof {
    /// Parse the proof from a json string.
    pub fn from_json(value: &str) -> Result<Self, FastCryptoError> {
        let proof: ZkLoginProof =
            serde_json::from_str(value).map_err(|_| FastCryptoError::InvalidProof)?;
        Ok(proof)
    }

    /// Convert the Circom G1/G2/GT to arkworks G1/G2/GT
    pub fn as_arkworks(&self) -> Result<Proof<Bn254>, FastCryptoError> {
        Ok(Proof {
            a: g1_affine_from_str_projective(&self.a)?,
            b: g2_affine_from_str_projective(&self.b)?,
            c: g1_affine_from_str_projective(&self.c)?,
        })
    }
}

/// A V2 Groth16 proof in the 128-byte arkworks compressed form.
/// JSON uses "0x" followed by 256 hex characters. BCS uses the bytes, with no length prefix.
/// As in V1, decoding does only cheap checks. Verification does the subgroup check.
#[derive(Debug, Clone, PartialEq)]
pub struct ZkLoginProofV2(Proof<Bn254>);

// `ark_groth16::Proof` implements `PartialEq` over `G1Affine` and `G2Affine`, which are `Eq`.
impl Eq for ZkLoginProofV2 {}

impl ZkLoginProofV2 {
    /// The length of a compressed BN254 Groth16 proof: G1 (32) + G2 (64) + G1 (32).
    pub const BYTE_LENGTH: usize = 128;

    /// Decode the arkworks compressed form.
    /// Reject a point that is not on the curve. Do not do the subgroup check.
    /// Reject a non-canonical encoding. Each proof must have only one byte form.
    pub fn from_bytes(bytes: &[u8; Self::BYTE_LENGTH]) -> FastCryptoResult<Self> {
        // Decompression computes y from x. Thus, each point is on its curve.
        let proof = Proof::<Bn254>::deserialize_compressed_unchecked(&bytes[..])
            .map_err(|_| FastCryptoError::InvalidInput)?;
        let proof = ZkLoginProofV2(proof);
        if proof.to_bytes() != *bytes {
            return Err(FastCryptoError::InvalidInput);
        }
        Ok(proof)
    }

    /// Encode the proof in the arkworks compressed form.
    fn to_bytes(&self) -> [u8; Self::BYTE_LENGTH] {
        let mut bytes = [0u8; Self::BYTE_LENGTH];
        self.0
            .serialize_compressed(&mut bytes[..])
            .expect("A compressed proof is 128 bytes");
        bytes
    }
}

/// Hex in JSON. Fixed-length bytes in BCS.
type ProofBytesAs =
    IfIsHumanReadable<fastcrypto::encoding::Hex, [Same; ZkLoginProofV2::BYTE_LENGTH]>;

impl Serialize for ZkLoginProofV2 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ProofBytesAs::serialize_as(&self.to_bytes(), serializer)
    }
}

impl<'de> Deserialize<'de> for ZkLoginProofV2 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: [u8; Self::BYTE_LENGTH] = ProofBytesAs::deserialize_as(deserializer)?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// Parse the extended claim json value to its claim value, using the expected claim key.
fn verify_extended_claim(
    extended_claim: &str,
    expected_key: &str,
) -> Result<String, FastCryptoError> {
    // Last character of each extracted_claim must be '}' or ','
    if !(extended_claim.ends_with('}') || extended_claim.ends_with(',')) {
        return Err(FastCryptoError::GeneralError(
            "Invalid extended claim".to_string(),
        ));
    }

    let json_str = format!("{{{}}}", &extended_claim[..extended_claim.len() - 1]);
    let json: Value = serde_json::from_str(&json_str).map_err(|_| FastCryptoError::InvalidInput)?;
    let value = json
        .as_object()
        .ok_or(FastCryptoError::InvalidInput)?
        .get(expected_key)
        .ok_or(FastCryptoError::InvalidInput)?
        .as_str()
        .ok_or(FastCryptoError::InvalidInput)?;
    Ok(value.to_string())
}

/// Parse the V2 extended `iss` claim and return the decoded issuer.
/// The slice must hold exactly one member with the literal key `"iss"` and a string value,
/// and end in `,` or `}`.
fn parse_v2_ext_iss(ext_iss: &str) -> Result<String, FastCryptoError> {
    if ext_iss.len() > usize::from(CircuitVersion::V2.config().max_iss_len) || !ext_iss.is_ascii() {
        return Err(FastCryptoError::InvalidInput);
    }
    // `deny_unknown_fields` rejects other members. Serde also rejects a repeated `iss`.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExtIss {
        iss: String,
    }
    let body = ext_iss
        .strip_suffix(',')
        .or_else(|| ext_iss.strip_suffix('}'))
        .ok_or(FastCryptoError::InvalidInput)?;
    if !body.starts_with("\"iss\"") {
        return Err(FastCryptoError::InvalidInput);
    }
    let parsed: ExtIss =
        serde_json::from_str(&format!("{{{body}}}")).map_err(|_| FastCryptoError::InvalidInput)?;
    if parsed.iss.is_empty() {
        return Err(FastCryptoError::InvalidInput);
    }
    Ok(parsed.iss)
}

/// Parse the base64 string, add paddings based on offset, and convert to a bytearray.
fn decode_base64_url(s: &str, i: &u8) -> Result<String, FastCryptoError> {
    if s.len() < 2 {
        return Err(FastCryptoError::GeneralError(
            "Base64 string smaller than 2".to_string(),
        ));
    }
    let mut bits = base64_to_bitarray(s)?;
    match i {
        0 => {}
        1 => {
            bits.drain(..2);
        }
        2 => {
            bits.drain(..4);
        }
        _ => {
            return Err(FastCryptoError::GeneralError(
                "Invalid first_char_offset".to_string(),
            ));
        }
    }

    let last_char_offset = (*i as usize + s.len() - 1) % 4;
    match last_char_offset {
        3 => {}
        2 => {
            bits.drain(bits.len() - 2..);
        }
        1 => {
            bits.drain(bits.len() - 4..);
        }
        _ => {
            return Err(FastCryptoError::GeneralError(
                "Invalid last_char_offset".to_string(),
            ));
        }
    }

    if bits.len() % 8 != 0 {
        return Err(FastCryptoError::GeneralError(
            "Invalid bits length".to_string(),
        ));
    }

    Ok(std::str::from_utf8(&bitarray_to_bytearray(&bits)?)
        .map_err(|_| FastCryptoError::GeneralError("Invalid UTF8 string".to_string()))?
        .to_owned())
}

/// Map a base64 string to a bit array by taking each char's index and convert it to binary form with one bit per u8
/// element in the output. Returns [FastCryptoError::InvalidInput] if one of the characters is not in the base64 charset.
fn base64_to_bitarray(input: &str) -> FastCryptoResult<Vec<u8>> {
    input
        .chars()
        .map(|c| {
            BASE64_URL_CHARSET
                .find(c)
                .map(|index| index as u8)
                .map(|index| (0..6).rev().map(move |i| index >> i & 1))
                .ok_or(FastCryptoError::InvalidInput)
        })
        .flatten_ok()
        .collect()
}

/// Convert a bitarray (each bit is represented by a u8) to a byte array by taking each 8 bits as a
/// byte in big-endian format.
fn bitarray_to_bytearray(bits: &[u8]) -> FastCryptoResult<Vec<u8>> {
    if !bits.len().is_multiple_of(8) {
        return Err(FastCryptoError::InvalidInput);
    }
    Ok(bits
        .chunks(8)
        .map(|chunk| {
            let mut byte = 0u8;
            for (i, bit) in chunk.iter().rev().enumerate() {
                byte |= bit << i;
            }
            byte
        })
        .collect())
}

/// Pads a stream of bytes and maps it to a field element
pub fn hash_ascii_str_to_field(str: &str, max_size: u16) -> Result<Bn254Fr, FastCryptoError> {
    let str_padded = str_to_padded_char_codes(str, max_size)?;
    hash_to_field(&str_padded, 8, PACK_WIDTH)
}

fn str_to_padded_char_codes(str: &str, max_len: u16) -> Result<Vec<BigUint>, FastCryptoError> {
    let arr: Vec<BigUint> = str
        .chars()
        .map(|c| BigUint::from_slice(&([c as u32])))
        .collect();
    pad_with_zeroes(arr, max_len)
}

fn pad_with_zeroes(in_arr: Vec<BigUint>, out_count: u16) -> Result<Vec<BigUint>, FastCryptoError> {
    if in_arr.len() > out_count as usize {
        return Err(FastCryptoError::GeneralError("in_arr too long".to_string()));
    }
    let mut padded = in_arr;
    padded.resize(out_count as usize, BigUint::zero());
    Ok(padded)
}

/// Maps a stream of bigints to a single field element. First we convert the base from
/// inWidth to packWidth. Then we compute the poseidon hash of the "packed" input.
/// input is the input vector containing equal-width big ints. inWidth is the width of
/// each input element.
fn hash_to_field(
    input: &[BigUint],
    in_width: u16,
    pack_width: u8,
) -> Result<Bn254Fr, FastCryptoError> {
    let packed = convert_base(input, in_width, pack_width)?;
    poseidon_zk_login(&packed)
}

/// Helper function to pack field elements from big ints.
fn convert_base(
    in_arr: &[BigUint],
    in_width: u16,
    out_width: u8,
) -> Result<Vec<Bn254Fr>, FastCryptoError> {
    if out_width == 0 {
        return Err(FastCryptoError::InvalidInput);
    }
    let bits = big_int_array_to_bits(in_arr, in_width as usize)?;
    let mut packed: Vec<Bn254Fr> = bits
        .rchunks(out_width as usize)
        .map(|chunk| Bn254Fr::from(BigUint::from_radix_be(chunk, 2).unwrap()))
        .collect();
    packed.reverse();
    match packed.len() != (in_arr.len() * in_width as usize).div_ceil(out_width as usize) {
        true => Err(FastCryptoError::InvalidInput),
        false => Ok(packed),
    }
}

/// Convert a big int array to a bit array with 0 paddings.
fn big_int_array_to_bits(integers: &[BigUint], intended_size: usize) -> FastCryptoResult<Vec<u8>> {
    integers
        .iter()
        .map(|integer| {
            let bits = integer.to_radix_be(2);
            match bits.len().cmp(&intended_size) {
                Less => {
                    let extra_bits = intended_size - bits.len();
                    let mut padded = vec![0; extra_bits];
                    padded.extend(bits);
                    Ok(padded)
                }
                Equal => Ok(bits),
                Greater => Err(FastCryptoError::InvalidInput),
            }
        })
        .flatten_ok()
        .collect()
}

/// Calculate the poseidon hash of the field element inputs. If there are no inputs, return an error.
/// If input length is <= 16, calculate H(inputs), if it is <= 32, calculate H(H(inputs[0..16]),
/// H(inputs[16..])), if it is <= 48, calculate H(H(inputs[0..16]), H(inputs[16..32]), H(inputs[32..])),
/// if it is <= 64, calculate H(H(inputs[0..16]), H(inputs[16..32]), H(inputs[32..48]), H(inputs[48..])),
/// otherwise return an error.
///
/// This functions must be equivalent with the one found in the zk_login circuit.
pub(crate) fn poseidon_zk_login(inputs: &[Bn254Fr]) -> FastCryptoResult<Bn254Fr> {
    if inputs.is_empty() || inputs.len() > 64 {
        return Err(FastCryptoError::InputLengthWrong(inputs.len()));
    }
    poseidon_merkle_tree(&inputs.iter().map(|x| FieldElement(*x)).collect_vec()).map(|x| x.0)
}

#[test]
fn test_poseidon_zk_login_input_sizes() {
    assert!(poseidon_zk_login(&[]).is_err());
    assert!(poseidon_zk_login(&[Bn254Fr::from_str("123").unwrap(); 1]).is_ok());
    assert!(poseidon_zk_login(&[Bn254Fr::from_str("123").unwrap(); 32]).is_ok());
    assert!(poseidon_zk_login(&[Bn254Fr::from_str("123").unwrap(); 33]).is_ok());
    assert!(poseidon_zk_login(&[Bn254Fr::from_str("123").unwrap(); 64]).is_ok());
    assert!(poseidon_zk_login(&[Bn254Fr::from_str("123").unwrap(); 65]).is_err());
}
