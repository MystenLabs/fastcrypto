// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::str::FromStr;

use crate::bn254::utils::{
    gen_address_seed, gen_address_seed_v2, gen_address_seed_with_salt_hash, get_nonce,
    get_nonce_v2, get_oidc_url_v2, get_zk_login_address,
};
use crate::bn254::zk_login::big_int_array_to_bits;
use crate::bn254::zk_login::bitarray_to_bytearray;
use crate::bn254::zk_login::poseidon_zk_login;
use crate::bn254::zk_login::{
    base64_to_bitarray, convert_base, decode_base64_url, hash_ascii_str_to_field, hash_to_field,
    parse_jwks, parse_v2_ext_iss, trim, verify_extended_claim, Claim, JWTDetails, JwkId,
    OIDCProvider,
};
use crate::bn254::zk_login_api::{
    verify_versioned_zk_login, verify_zk_login_id, verify_zk_login_iss, Bn254Fr, ZkLoginEnv,
};
use crate::bn254::{
    zk_login::{VersionedZkLoginInputs, ZkLoginInputs, ZkLoginInputsV2, ZkLoginProofV2, JWK},
    zk_login_api::verify_zk_login_v1,
};
use crate::zk_login_utils::Bn254FrElement;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use fastcrypto::ed25519::Ed25519KeyPair;
use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::error::FastCryptoError;
use fastcrypto::hash::{Blake2b256, HashFunction};
use fastcrypto::jwt_utils::JWTHeader;
use fastcrypto::rsa::{Base64UrlUnpadded, Encoding as _};
use fastcrypto::traits::{KeyPair, Signer, VerifyingKey};
use imbl::hashmap::HashMap as ImHashMap;
use num_bigint::BigUint;

const GOOGLE_JWK_BYTES: &[u8] = r#"{
    "keys": [
      {
        "n": "4kGxcWQdTW43aszLmftsGswmwDDKdfcse-lKeT_zjZTB2KGw9E6LVY6IThJVxzYF6mcyU-Z5_jDAW_yi7D_gXep2rxchZvoFayXynbhxyfjK6RtJ6_k30j-WpsXCSAiNAkupYHUyDIBNocvUcrDJsC3U65l8jl1I3nW98X6d-IlAfEb2In2f0fR6d-_lhIQZjXLupjymJduPjjA8oXCUZ9bfAYPhGYj3ZELUHkAyDpZNrnSi8hFVMSUSnorAt9F7cKMUJDM4-Uopzaqcl_f-HxeKvxN7NjiLSiIYaHdgtTpCEuNvsch6q6JTsllJNr3c__BxrG4UMlJ3_KsPxbcvXw==",
        "use": "sig",
        "alg": "RS256",
        "e": "AQAB",
        "kid": "911e39e27928ae9f1e9d1e21646de92d19351b44",
        "kty": "RSA"
      },
      {
        "n": "pGMz603XOzO71r-LpW555Etbn2dXAtY4xToNE_Upr1EHxkHFnVnGPsbOeWzP8xU1IpAL56S3sTsbpCR_Ci_PYq8s4I3VWQM0u9w1D_e45S1KJTSex_aiMQ_cjTXb3Iekc00JIkMJhUaNnbsEt7PlOmnyFqvN-G3ZXVDfTuL2Wsn4tRMYf7YU3jgTVN2M_p7bcZYHhkEB-jzNeK7ub-6mOMkKdYWnk0jIoRfV63d32bub0pQpWv8sVmflgK2xKUSJVMZ7CM0FvJYJgF7y42KBPYc6Gm_UWE0uHazDgZgAvQQoNyEF_TRjVfGiihjPFYCPqvFcfLK4773JTD2fLZTgOQ==",
        "kid": "7c9c78e3b00e1bb092d246c887b11220c87b7d20",
        "e": "AQAB",
        "alg": "RS256",
        "kty": "RSA",
        "use": "sig"
      },
      {
        "use": "sig",
        "kid": "fd48a75138d9d48f0aa635ef569c4e196f7ae8d6",
        "e": "AQAB",
        "n": "8KImylelEspnZ0X-ekZb9VPbUFhgB_yEPJuLKOhXOWJLVsU0hJP6B_mQOfVk0CHm66UsAhqV8qrINk-RXgwVaaFLMA827pbOOBhyvHsThcyo7AY5s6M7qbftFKKnkfVHO6c9TsQ9wpIfmhCVL3QgTlqlgFQWcNsY-qemSKpqvVi-We9I3kPvbTf0PKJ_rWA7GQQnU_GA5JRU46uvw4I1ODf0icNBHw7pWc7oTvmSl1G8OWABEyiFakcUG2Xd4qZnmWaKwLHBvifPuIyy2vK-yHH91mVZCuleVu53Vzj77RgUtF2EEuB-zizwC-fzaBmvnfx1kgQLsdK22J0Ivgu4Xw==",
        "kty": "RSA",
        "alg": "RS256"
      }
    ]
  }"#.as_bytes();

const TWITCH_JWK_BYTES: &[u8] = r#"{
    "keys":[{"alg":"RS256","e":"AQAB","kid":"1","kty":"RSA","n":"6lq9MQ-q6hcxr7kOUp-tHlHtdcDsVLwVIw13iXUCvuDOeCi0VSuxCCUY6UmMjy53dX00ih2E4Y4UvlrmmurK0eG26b-HMNNAvCGsVXHU3RcRhVoHDaOwHwU72j7bpHn9XbP3Q3jebX6KIfNbei2MiR0Wyb8RZHE-aZhRYO8_-k9G2GycTpvc-2GBsP8VHLUKKfAs2B6sW3q3ymU6M0L-cFXkZ9fHkn9ejs-sqZPhMJxtBPBxoUIUQFTgv4VXTSv914f_YkNw-EjuwbgwXMvpyr06EyfImxHoxsZkFYB-qBYHtaMxTnFsZBr6fn8Ha2JqT1hoP7Z5r5wxDu3GQhKkHw","use":"sig"}]
  }"#.as_bytes();

const FACEBOOK_JWK_BYTES: &[u8] = r#"{
        "keys": [
           {
              "kid": "5931701331165f07f550ac5f0194942d54f9c249",
              "kty": "RSA",
              "alg": "RS256",
              "use": "sig",
              "n": "-GuAIboTsRYNprJQOkdmuKXRx8ARnKXOC9Pajg4KxHHPt3OY8rXRmVeDxTj1-m9TfW6V-wJa_8ncBbbFE-aV-eBi_XeuIToBBvLZp1-UPIjitS8WCDrUhHiJnbvkIZf1B1YBIq_Ua81fzxhtjQ0jDftV2m5aavmJG4_94VG3Md7noQjjUKzxJyUNl4v_joMA6pIRCeeamvfIZorjcR4wVf-wR8NiZjjRbcjKBpc7ztc7Gm778h34RSe9-DLH6uicTROSYNa99pUwhn3XVfAv4hTFpLIcgHYadLZjsHfUvivr76uiYbxDZx6UTkK5jmi51b87u1b6iYmijDIMztzrIQ",
              "e": "AQAB"
           },
           {
              "kid": "a378585d826a933cc207ce31cad63c019a53095c",
              "kty": "RSA",
              "alg": "RS256",
              "use": "sig",
              "n": "1aLDAmRq-QeOr1b8WbtpmD5D4CpE5S0YrNklM5BrRjuZ6FTG8AhqvyUUnAb7Dd1gCZgARbuk2yHOOca78JWX2ocAId9R4OV2PUoIYljDZ5gQJBaL6liMpolQjlqovmd7IpF8XZWudWU6Rfhoh-j6dd-8IHeJjBKMYij0CuA6HZ1L98vBW1ehEdnBZPfTe28H57hySzucnC1q1340h2E2cpCfLZ-vNoYQ4Qe-CZKpUAKOoOlC4tWCt2rLcsV_vXvmNlLv_UYGbJEFKS-I1tEwtlD71bvn9WWluE7L4pWlIolgzNyIz4yxe7G7V4jlvSSwsu1ZtIQzt5AtTC--5HEAyQ",
              "e": "AQAB"
           }
        ]
    }"#.as_bytes();

const BAD_JWK_BYTES: &[u8] = r#"{
        "keys":[{"alg":"ES256","e":"AQAB","kid":"1","kty":"RSA","n":"6lq9MQ-q6hcxr7kOUp-tHlHtdcDsVLwVIw13iXUCvuDOeCi0VSuxCCUY6UmMjy53dX00ih2E4Y4UvlrmmurK0eG26b-HMNNAvCGsVXHU3RcRhVoHDaOwHwU72j7bpHn9XbP3Q3jebX6KIfNbei2MiR0Wyb8RZHE-aZhRYO8_-k9G2GycTpvc-2GBsP8VHLUKKfAs2B6sW3q3ymU6M0L-cFXkZ9fHkn9ejs-sqZPhMJxtBPBxoUIUQFTgv4VXTSv914f_YkNw-EjuwbgwXMvpyr06EyfImxHoxsZkFYB-qBYHtaMxTnFsZBr6fn8Ha2JqT1hoP7Z5r5wxDu3GQhKkHw","use":"wrong usage"}]
      }"#.as_bytes();

const PARTIAL_INVALID_JWK_BYTES: &[u8] = r#"{
    "keys":[
        {
            "alg":"ES256",
            "e":"AQAB",
            "kid":"1",
            "kty":"RSA",
            "n":"6lq9MQ-q6hcxr7kOUp-tHlHtdcDsVLwVIw13iXUCvuDOeCi0VSuxCCUY6UmMjy53dX00ih2E4Y4UvlrmmurK0eG26b-HMNNAvCGsVXHU3RcRhVoHDaOwHwU72j7bpHn9XbP3Q3jebX6KIfNbei2MiR0Wyb8RZHE-aZhRYO8_-k9G2GycTpvc-2GBsP8VHLUKKfAs2B6sW3q3ymU6M0L-cFXkZ9fHkn9ejs-sqZPhMJxtBPBxoUIUQFTgv4VXTSv914f_YkNw-EjuwbgwXMvpyr06EyfImxHoxsZkFYB-qBYHtaMxTnFsZBr6fn8Ha2JqT1hoP7Z5r5wxDu3GQhKkHw",
            "use":"sig"
        },
        {
            "kid": "a378585d826a933cc207ce31cad63c019a53095c",
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "n": "1aLDAmRq-QeOr1b8WbtpmD5D4CpE5S0YrNklM5BrRjuZ6FTG8AhqvyUUnAb7Dd1gCZgARbuk2yHOOca78JWX2ocAId9R4OV2PUoIYljDZ5gQJBaL6liMpolQjlqovmd7IpF8XZWudWU6Rfhoh-j6dd-8IHeJjBKMYij0CuA6HZ1L98vBW1ehEdnBZPfTe28H57hySzucnC1q1340h2E2cpCfLZ-vNoYQ4Qe-CZKpUAKOoOlC4tWCt2rLcsV_vXvmNlLv_UYGbJEFKS-I1tEwtlD71bvn9WWluE7L4pWlIolgzNyIz4yxe7G7V4jlvSSwsu1ZtIQzt5AtTC--5HEAyQ",
            "e": "AQAB"
        }
    ]}"#.as_bytes();

#[tokio::test]
async fn test_verify_zk_login_google() {
    let user_salt = "206703048842351542647799591018316385612";

    // Generate an ephemeral key pair.
    let kp = Ed25519KeyPair::generate(&mut StdRng::from_seed([0; 32]));
    let mut eph_pubkey = vec![0x00];
    eph_pubkey.extend(kp.public().as_ref());

    // Get the address seed.
    let address_seed = gen_address_seed(
        user_salt,
        "sub",
        "106294049240999307923",
        "25769832374-famecqrhe2gkebt5fvqms2263046lj96.apps.googleusercontent.com",
    )
    .unwrap();

    // Get a proof from endpoint and serialize it.
    let zk_login_inputs = ZkLoginInputs::from_json("{\"proofPoints\":{\"a\":[\"8247215875293406890829839156897863742504615191361518281091302475904551111016\",\"6872980335748205979379321982220498484242209225765686471076081944034292159666\",\"1\"],\"b\":[[\"21419680064642047510915171723230639588631899775315750803416713283740137406807\",\"21566716915562037737681888858382287035712341650647439119820808127161946325890\"],[\"17867714710686394159919998503724240212517838710399045289784307078087926404555\",\"21812769875502013113255155836896615164559280911997219958031852239645061854221\"],[\"1\",\"0\"]],\"c\":[\"7530826803702928198368421787278524256623871560746240215547076095911132653214\",\"16244547936249959771862454850485726883972969173921727256151991751860694123976\",\"1\"]},\"issBase64Details\":{\"value\":\"yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC\",\"indexMod4\":1},\"headerBase64\":\"eyJhbGciOiJSUzI1NiIsImtpZCI6IjZmNzI1NDEwMWY1NmU0MWNmMzVjOTkyNmRlODRhMmQ1NTJiNGM2ZjEiLCJ0eXAiOiJKV1QifQ\"}", &address_seed.to_string()).unwrap();
    assert_eq!(
        zk_login_inputs.get_kid(),
        "6f7254101f56e41cf35c9926de84a2d552b4c6f1".to_string()
    );
    assert_eq!(
        zk_login_inputs.get_iss(),
        OIDCProvider::Google.get_config().iss
    );
    assert_eq!(
        zk_login_inputs.get_address_seed().to_string(),
        address_seed.to_string()
    );
    assert_eq!(
        get_zk_login_address(
            zk_login_inputs.get_address_seed(),
            &OIDCProvider::Google.get_config().iss
        )
        .unwrap()
        .to_vec(),
        Hex::decode("0xa64ae946d5efd2dea396cb2fe81837f028c32f2b2f211176b65a3a152deb35a2").unwrap()
    );

    let mut map = ImHashMap::new();
    let content = JWK {
        kty: "RSA".to_string(),
        e: "AQAB".to_string(),
        n: "oUriU8GqbRw-avcMn95DGW1cpZR1IoM6L7krfrWvLSSCcSX6Ig117o25Yk7QWBiJpaPV0FbP7Y5-DmThZ3SaF0AXW-3BsKPEXfFfeKVc6vBqk3t5mKlNEowjdvNTSzoOXO5UIHwsXaxiJlbMRalaFEUm-2CKgmXl1ss_yGh1OHkfnBiGsfQUndKoHiZuDzBMGw8Sf67am_Ok-4FShK0NuR3-q33aB_3Z7obC71dejSLWFOEcKUVCaw6DGVuLog3x506h1QQ1r0FXKOQxnmqrRgpoHqGSouuG35oZve1vgCU4vLZ6EAgBAbC0KL35I7_0wUDSMpiAvf7iZxzJVbspkQ".to_string(),
        alg: "RS256".to_string(),};

    map.insert(
        JwkId::new(
            OIDCProvider::Google.get_config().iss,
            "6f7254101f56e41cf35c9926de84a2d552b4c6f1".to_string(),
        ),
        content,
    );
    let res = verify_zk_login_v1(&zk_login_inputs, 10, &eph_pubkey, &map, &ZkLoginEnv::Prod);
    assert!(res.is_ok());
}

#[test]
fn test_parse_jwt_details() {
    let header = JWTHeader::new("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjEifQ").unwrap();
    assert_eq!(header.kid, "1");

    // Invalid base64
    assert_eq!(
        JWTHeader::new("").unwrap_err(),
        FastCryptoError::InvalidInput
    );
    const VALID_HEADER: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjEifQ";

    // missing claim
    assert_eq!(
        JWTDetails::new(
            VALID_HEADER,
            &Claim {
                value: "wiaXNzIjoiaHR0cHM6Ly9pZC50d2l0Y2gudHYvb2F1dGgyIiw".to_string(),
                index_mod_4: 2
            }
        )
        .unwrap()
        .iss,
        OIDCProvider::Twitch.get_config().iss
    );

    // bad index_mod_4
    assert_eq!(
        JWTDetails::new(
            VALID_HEADER,
            &Claim {
                value: "wiaXNzIjoiaHR0cHM6Ly9pZC50d2l0Y2gudHYvb2F1dGgyIiw".to_string(),
                index_mod_4: 4
            }
        )
        .unwrap_err(),
        FastCryptoError::GeneralError("Invalid first_char_offset".to_string())
    );
}

#[test]
fn test_decode_base64() {
    assert_eq!(
        decode_base64_url("aa", &1).unwrap_err(),
        FastCryptoError::GeneralError("Invalid UTF8 string".to_string())
    );

    assert_eq!(
        decode_base64_url("", &0).unwrap_err(),
        FastCryptoError::GeneralError("Base64 string smaller than 2".to_string())
    );
    assert_eq!(
        decode_base64_url("yJhdWQiOiJkMzFpY3FsNmw4eHpwYTdlZjMxenR4eXNzNDZvY2siLC", &0).unwrap_err(),
        FastCryptoError::GeneralError("Invalid last_char_offset".to_string())
    );
    assert!(decode_base64_url("yJhdWQiOiJkMzFpY3FsNmw4eHpwYTdlZjMxenR4eXNzNDZvY2siLC", &1).is_ok());
    assert_eq!(
        decode_base64_url("yJhdWQiOiJkMzFpY3FsNmw4eHpwYTdlZjMxenR4eXNzNDZvY2siLC", &2).unwrap_err(),
        FastCryptoError::GeneralError("Invalid UTF8 string".to_string())
    );
    assert_eq!(
        decode_base64_url("yJhdWQiOiJkMzFpY3FsNmw4eHpwYTdlZjMxenR4eXNzNDZvY2siLC", &3).unwrap_err(),
        FastCryptoError::GeneralError("Invalid first_char_offset".to_string())
    );
}

#[test]
fn test_decode_base64_long_input() {
    // The length of the base64 string is not bounded, and lengths of 254, 255 or 256 (mod 256) used to
    // overflow a u8 and panic when overflow checks are enabled.
    let text = "0123456789abcdefghijklmnopqrstuvwxyz".repeat(20);
    let encoded = Base64UrlUnpadded::encode_string(text.as_bytes());

    // `len` base64 chars starting at char `i` of a group of 4 decode to the bytes from `i` up to the
    // end of the last complete group.
    for (i, len) in [(0u8, 256), (0, 512), (1, 255), (2, 254)] {
        let s = &encoded[i as usize..i as usize + len];
        assert_eq!(
            decode_base64_url(s, &i).unwrap(),
            text[i as usize..(i as usize + len) * 3 / 4]
        );
    }

    // The last char is in the middle of a group, so this is an error and not a panic.
    assert_eq!(
        decode_base64_url(&encoded[2..257], &2).unwrap_err(),
        FastCryptoError::GeneralError("Invalid last_char_offset".to_string())
    );

    // Same through the public parsing path: the claim is not valid JSON, so an error is returned.
    for (i, len) in [(0u8, 256), (0, 512), (1, 255), (2, 254)] {
        assert_eq!(
            JWTDetails::new(
                "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjEifQ",
                &Claim {
                    value: encoded[i as usize..i as usize + len].to_string(),
                    index_mod_4: i
                }
            )
            .unwrap_err(),
            FastCryptoError::GeneralError("Invalid extended claim".to_string())
        );
    }
}

#[test]
fn test_verify_extended_claim() {
    // does not end with , or }
    assert_eq!(
        verify_extended_claim("\"iss\":\"https://accounts.google.com\"", "iss").unwrap_err(),
        FastCryptoError::GeneralError("Invalid extended claim".to_string())
    );

    // Unexpected claim name
    assert_eq!(
        verify_extended_claim("\"iss\":\"https://accounts.google.com\",", "aud").unwrap_err(),
        FastCryptoError::InvalidInput
    );

    // Malformed json
    assert_eq!(
        verify_extended_claim("iss\":\"https://accounts.google.com\"", "iss").unwrap_err(),
        FastCryptoError::GeneralError("Invalid extended claim".to_string())
    );
    assert_eq!(
        verify_extended_claim("\"iss\"\"https://accounts.google.com\"", "iss").unwrap_err(),
        FastCryptoError::GeneralError("Invalid extended claim".to_string())
    );
}

#[test]
fn test_convert_base() {
    assert_eq!(
        convert_base(
            &[
                BigUint::from_str("1").unwrap(),
                BigUint::from_str("2").unwrap(),
                BigUint::from_str("3").unwrap(),
                BigUint::from_str("4").unwrap(),
            ],
            4,
            4
        )
        .unwrap(),
        vec![
            Bn254Fr::from_str("1").unwrap(),
            Bn254Fr::from_str("2").unwrap(),
            Bn254Fr::from_str("3").unwrap(),
            Bn254Fr::from_str("4").unwrap(),
        ]
    );

    assert_eq!(
        convert_base(
            &[
                BigUint::from_str("1").unwrap(),
                BigUint::from_str("2").unwrap(),
                BigUint::from_str("3").unwrap(),
                BigUint::from_str("4").unwrap(),
            ],
            4,
            8
        )
        .unwrap(),
        vec![
            Bn254Fr::from_str("18").unwrap(),
            Bn254Fr::from_str("52").unwrap(),
        ]
    );

    assert_eq!(
        convert_base(
            &[
                BigUint::from_str("1").unwrap(),
                BigUint::from_str("2").unwrap(),
                BigUint::from_str("3").unwrap(),
                BigUint::from_str("4").unwrap(),
            ],
            4,
            16
        )
        .unwrap(),
        vec![Bn254Fr::from_str("4660").unwrap(),]
    );

    assert_eq!(
        convert_base(
            &[
                BigUint::from_str("1").unwrap(),
                BigUint::from_str("2").unwrap(),
                BigUint::from_str("3").unwrap(),
                BigUint::from_str("4").unwrap(),
            ],
            4,
            6
        )
        .unwrap(),
        vec![
            Bn254Fr::from_str("1").unwrap(),
            Bn254Fr::from_str("8").unwrap(),
            Bn254Fr::from_str("52").unwrap()
        ]
    );

    assert_eq!(
        convert_base(
            &[
                BigUint::from_str("7").unwrap(),
                BigUint::from_str("1").unwrap(),
                BigUint::from_str("8").unwrap(),
                BigUint::from_str("2").unwrap(),
            ],
            4,
            7
        )
        .unwrap(),
        vec![
            Bn254Fr::from_str("1").unwrap(),
            Bn254Fr::from_str("99").unwrap(),
            Bn254Fr::from_str("2").unwrap()
        ]
    );

    assert_eq!(
        convert_base(&[BigUint::from_str("1").unwrap(),], 1, 6).unwrap(),
        vec![Bn254Fr::from_str("1").unwrap(),]
    );
}

#[test]
fn test_hash_ascii_str_to_field() {
    // Test generated against typescript implementation.
    assert_eq!(
        hash_ascii_str_to_field("test@gmail.com", 30)
            .unwrap()
            .to_string(),
        "13606676331558803166736332982602687405662978305929711411606106012181987145625"
    );

    assert_eq!(
        hash_ascii_str_to_field("test@gmail.com", 32)
            .unwrap()
            .to_string(),
        "10404231015713323946367565043703223078961469658905861259850380980432751872181"
    );
    assert_eq!(
        hash_ascii_str_to_field("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjEifQ", 248)
            .unwrap()
            .to_string(),
        "10859137172532636243875876865378218840892896099608302223608404291948352005840"
    );
}

#[test]
fn test_hash_to_field() {
    let v = [
        BigUint::from_str("32").unwrap(),
        BigUint::from_str("25").unwrap(),
        BigUint::from_str("73").unwrap(),
    ];

    assert_eq!(
        hash_to_field(&v, 8, 16).unwrap().to_string(),
        "19904721247081466064775016944536603990869066672076269915271149427650748384560".to_string()
    );

    assert_eq!(
        hash_to_field(&v, 8, 24).unwrap().to_string(),
        "12957933350199698616059824573728499566767221415248116668293168872342238553232".to_string()
    );

    assert_eq!(
        hash_to_field(&v, 8, 248).unwrap().to_string(),
        "12957933350199698616059824573728499566767221415248116668293168872342238553232".to_string()
    );
}

#[test]
fn test_jwk_parse() {
    assert_eq!(
        trim("wYvSKSQYKnGNV72_uVc9jbyUeTMsMbUgZPP0uVQX900To7A8a0XA3O17wuImgOG_BwGkpZrIRXF_RRYSK8IOH8N_ViTWh1vyEYSYwr_jfCpDoedJT0O6TZpBhBSmimtmO8ZBCkhZJ4w0AFNIMDPhMokbxwkEapjMA5zio_06dKfb3OBNmrwedZY86W1204-Pfma9Ih15Dm4o8SNFo5Sl0NNO4Ithvj2bbg1Bz1ydE4lMrXdSQL5C2uM9JYRJLnIjaYopBENwgf2Egc9CdVY8tr8jED-WQB6bcUBhDV6lJLZbpBlTHLkF1RlEMnIV2bDo02CryjThnz8l_-6G_7pJww==".to_string()),
        "wYvSKSQYKnGNV72_uVc9jbyUeTMsMbUgZPP0uVQX900To7A8a0XA3O17wuImgOG_BwGkpZrIRXF_RRYSK8IOH8N_ViTWh1vyEYSYwr_jfCpDoedJT0O6TZpBhBSmimtmO8ZBCkhZJ4w0AFNIMDPhMokbxwkEapjMA5zio_06dKfb3OBNmrwedZY86W1204-Pfma9Ih15Dm4o8SNFo5Sl0NNO4Ithvj2bbg1Bz1ydE4lMrXdSQL5C2uM9JYRJLnIjaYopBENwgf2Egc9CdVY8tr8jED-WQB6bcUBhDV6lJLZbpBlTHLkF1RlEMnIV2bDo02CryjThnz8l_-6G_7pJww"
    );

    parse_jwks(GOOGLE_JWK_BYTES, &OIDCProvider::Google, true)
        .unwrap()
        .iter()
        .for_each(|content| {
            assert_eq!(content.0.iss, OIDCProvider::Google.get_config().iss);
        });

    parse_jwks(TWITCH_JWK_BYTES, &OIDCProvider::Twitch, true)
        .unwrap()
        .iter()
        .for_each(|content| {
            assert_eq!(content.0.iss, OIDCProvider::Twitch.get_config().iss);
        });

    parse_jwks(FACEBOOK_JWK_BYTES, &OIDCProvider::Facebook, true)
        .unwrap()
        .iter()
        .for_each(|content| {
            assert_eq!(content.0.iss, OIDCProvider::Facebook.get_config().iss);
        });

    assert!(parse_jwks(BAD_JWK_BYTES, &OIDCProvider::Twitch, false).is_err());

    // if skip flag is false, handle in legacy, error on an invalid jwk
    assert!(parse_jwks(PARTIAL_INVALID_JWK_BYTES, &OIDCProvider::Twitch, false).is_err());
    // if skip flag is true, skip an invalid jwk, and return the valid ones, returns ok.
    assert!(parse_jwks(PARTIAL_INVALID_JWK_BYTES, &OIDCProvider::Twitch, true).is_ok());

    assert!(parse_jwks(
        r#"{
        "something":[]
      }"#
        .as_bytes(),
        &OIDCProvider::Twitch,
        true
    )
    .is_err());
}

#[test]
fn test_get_nonce() {
    let kp = Ed25519KeyPair::generate(&mut StdRng::from_seed([0; 32]));
    let mut eph_pk_bytes = vec![0x00];
    eph_pk_bytes.extend(kp.public().as_ref());
    let nonce = get_nonce(&eph_pk_bytes, 10, "100681567828351849884072155819400689117").unwrap();
    assert_eq!(nonce, "hTPpgF7XAKbW37rEUS6pEVZqmoI");
}

#[test]
fn test_get_provider_to_from_iss_to_from_str() {
    for p in [
        OIDCProvider::Facebook,
        OIDCProvider::Google,
        OIDCProvider::Twitch,
        OIDCProvider::Slack,
        OIDCProvider::Kakao,
        OIDCProvider::Apple,
        OIDCProvider::Microsoft,
        OIDCProvider::AwsTenant(("us-east-1".to_string(), "us-east-1_LPSLCkC3A".to_string())),
        OIDCProvider::KarrierOne,
        OIDCProvider::Credenza3,
        OIDCProvider::Playtron,
        OIDCProvider::Threedos,
        OIDCProvider::Onefc,
        OIDCProvider::FanTV,
        OIDCProvider::AwsTenant(("eu-west-3".to_string(), "eu-west-3_gGVCx53Es".to_string())), // Trace
        OIDCProvider::AwsTenant(("eu-north-1".to_string(), "eu-north-1_Bpct2JyBg".to_string())), // test gammaprime
        OIDCProvider::AwsTenant(("eu-north-1".to_string(), "eu-north-1_4HdQTpt3E".to_string())), // gammaprime
    ] {
        // to/from iss
        assert_eq!(p, OIDCProvider::from_iss(&p.get_config().iss).unwrap());
        // to/from string
        assert_eq!(p, OIDCProvider::from_str(&p.to_string()).unwrap());
    }
    assert!(OIDCProvider::from_iss("random").is_err());
    assert!(OIDCProvider::from_str("random").is_err());
}

#[test]
fn test_gen_seed() {
    let address_seed = gen_address_seed(
        "248191903847969014646285995941615069143",
        "sub",
        "904448692",
        "rs1bh065i9ya4ydvifixl4kss0uhpt",
    )
    .unwrap();
    assert_eq!(
        address_seed.to_string(),
        "16657007263003735230240998439420301694514420923267872433517882233836276100450".to_string()
    );
}

#[test]
fn test_verify_zk_login_id_and_iss() {
    // Test vector from [test_verify_zk_login_google]
    let address =
        hex::decode("1c6b623a2f2c91333df730c98d220f11484953b391a3818680f922c264cc0c6b").unwrap();
    let name = "sub";
    let value = "106294049240999307923";
    let aud = "575519204237-msop9ep45u2uo98hapqmngv8d84qdc8k.apps.googleusercontent.com";
    let salt = "6588741469050502421550140105345050859";
    let iss = "https://accounts.google.com";
    let salt_hash = poseidon_zk_login(&[(&Bn254FrElement::from_str(salt).unwrap()).into()])
        .unwrap()
        .to_string();
    assert!(verify_zk_login_id(&address, name, value, aud, iss, &salt_hash).is_ok());

    let address_seed = gen_address_seed_with_salt_hash(&salt_hash, name, value, aud).unwrap();
    assert!(verify_zk_login_iss(&address, &address_seed, iss).is_ok());

    let other_iss = "https://some.other.issuer.com";
    assert_eq!(
        verify_zk_login_id(&address, name, value, aud, other_iss, &salt_hash),
        Err(FastCryptoError::InvalidProof)
    );
    assert_eq!(
        verify_zk_login_iss(&address, &address_seed, other_iss),
        Err(FastCryptoError::InvalidProof)
    );

    let too_long_kc_name = "subsubsubsubsubsubsubsubsubsubsubsub";
    assert_eq!(
        verify_zk_login_id(
            &address,
            too_long_kc_name,
            value,
            aud,
            other_iss,
            &salt_hash
        ),
        Err(FastCryptoError::GeneralError("in_arr too long".to_string()))
    );

    let too_long_kc_value = "106294049240999307923106294049240999307923106294049240999307923106294049240999307923106294049240999307923106294049240999307923";
    assert_eq!(
        verify_zk_login_id(
            &address,
            name,
            too_long_kc_value,
            aud,
            other_iss,
            &salt_hash
        ),
        Err(FastCryptoError::GeneralError("in_arr too long".to_string()))
    );
}

#[test]
fn test_v2_public_inputs_hash_matches_circuit_fixture() {
    let input = ZkLoginInputsV2 {
        proof: super::ZkLoginProofV2(Default::default()),
        ext_iss_ascii: "\"iss\":\"https://issuer.example\",".to_string(),
        // The fixture hashes "eyJhbGciOiJSUzI1NiIsImtpZCI6ImJlbmNobWFyay1rZXkiLCJ0eXAiOiJKV1QifQ".
        header_json: r#"{"alg":"RS256","kid":"benchmark-key","typ":"JWT"}"#.to_string(),
        address_seed_sha256: BigUint::from_str(
            "46548047783484547733969084694273676712292427372185332440625037714802126242682",
        )
        .unwrap()
        .to_bytes_be()
        .try_into()
        .unwrap(),
        max_epoch: 0x1020304050607080,
    };
    let mut eph_pubkey = vec![0];
    eph_pubkey.extend(
        Hex::decode("123456789abcdef00112233445566778899aabbccddeeff00fedcba987654321").unwrap(),
    );
    let eph_pubkey_hash = Blake2b256::digest(&eph_pubkey).digest;
    let modulus =
        ((BigUint::from(1u8) << 2047usize) + BigUint::from(0x123456789abcdefu64)).to_bytes_be();
    let transcript = input
        .encode_public_inputs_transcript(&eph_pubkey_hash, &modulus)
        .unwrap();
    assert_eq!(transcript.len(), 1591);

    let hash = input
        .calculate_all_inputs_hash(&eph_pubkey_hash, &modulus)
        .unwrap();

    assert_eq!(
        hash.to_string(),
        "10386695727448270905837067868603711388052183528705165614941381282639758958278"
    );
}

#[test]
fn test_parse_v2_ext_iss() {
    for (ext_iss, iss) in [
        (r#""iss":"A","#, "A"),
        (r#""iss":"A"}"#, "A"),
        (r#""iss":"\u0041","#, "A"),
        ("\"iss\" :\t\"A\" ,", "A"),
        (
            r#""iss":"https:\/\/www.facebook.com","#,
            "https://www.facebook.com",
        ),
    ] {
        assert_eq!(parse_v2_ext_iss(ext_iss).unwrap(), iss, "{ext_iss}");
    }
    // V2 rejects each of these. It accepts only one non-empty member starting at `"iss"`.
    for ext_iss in [
        r#""iss":"é","#,
        r#""iss":"A""#,
        r#""iss":"","#,
        " \"iss\":\"A\",",
        r#""iss":"A", "#,
        r#""iss":"A"} "#,
        r#""\u0069ss":"A","#,
        r#""iss":"A","iss":"B","#,
        r#""sub":"x","iss":"A","#,
        r#""iss":"A","sub":"x"}"#,
        r#""iss":{"iss":"A"},"#,
        r#""iss":1,"#,
        r#""iss":"A"},"x":{,"#,
        r#""aud":"A","#,
        "",
    ] {
        assert!(parse_v2_ext_iss(ext_iss).is_err(), "{ext_iss}");
    }
    // V1 still accepts other members.
    assert_eq!(
        verify_extended_claim(r#""sub":"x","iss":"A","#, "iss").unwrap(),
        "A"
    );
}

#[test]
fn test_v2_inputs_use_extended_issuer_wire_format() {
    let seed_hex = "0xcaffb21b7c12688e53c35f7466517bffe25060520ec2f6be90c6871b687ab64b";
    let json = r#"{
        "compressedProof":"0x19c50e259e77ffc7218a9fb5e06a11940a933e219ee2bf25247cd83de8791e08409b40fd251a2a5ea482893e23f37fed4d947b4ce46513816bba15da41f601084df8d0b42bc98ca202fdb6bf1f439e792e2adb451b00f4a72b6f7d1d9c2cfe8b052ec80440cd91ea99d504a8d391d2bd4bd83bf173132dab770a3b91d41add8e",
        "extIssAscii":"\"iss\":\"https://issuer.example\",",
        "headerJson":"{\"alg\":\"RS256\",\"kid\":\"key\"}",
        "addressSeedSha256":"0xcaffb21b7c12688e53c35f7466517bffe25060520ec2f6be90c6871b687ab64b",
        "maxEpoch":"18446744073709551615"
    }"#;
    let input: ZkLoginInputsV2 = serde_json::from_str(json).unwrap();
    let (iss, kid) = input.parse_iss_and_kid().unwrap();
    assert_eq!(iss, "https://issuer.example");
    assert_eq!(kid, "key");
    assert_eq!(Hex::encode_with_format(input.address_seed_sha256), seed_hex);

    // The address seed serializes back to the same 0x-prefixed hex string.
    let value = serde_json::to_value(&input).unwrap();
    assert_eq!(value["addressSeedSha256"], seed_hex);
    // The max epoch is a decimal string, so the largest u64 keeps its value in JSON.
    assert_eq!(input.max_epoch(), u64::MAX);
    assert_eq!(value["maxEpoch"], "18446744073709551615");

    let bytes = bcs::to_bytes(&input).unwrap();
    let expected = bcs::to_bytes(&(
        &input.proof,
        &input.ext_iss_ascii,
        &input.header_json,
        input.address_seed_sha256,
        input.max_epoch,
    ))
    .unwrap();
    assert_eq!(bytes, expected);
    let decoded: ZkLoginInputsV2 = bcs::from_bytes(&bytes).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);

    let input: ZkLoginInputsV2 = serde_json::from_str(&json.replace("issuer", "issuér")).unwrap();
    assert!(input.parse_iss_and_kid().is_err());

    // Reject a short seed and the byte-array format.
    let short = json.replace(seed_hex, &seed_hex[..64]);
    assert!(serde_json::from_str::<ZkLoginInputsV2>(&short).is_err());
    let array = json.replace(&format!("\"{seed_hex}\""), "[0,1,2]");
    assert!(serde_json::from_str::<ZkLoginInputsV2>(&array).is_err());

    // Reject a missing max epoch and a JSON number.
    let mut missing: serde_json::Value = serde_json::from_str(json).unwrap();
    missing.as_object_mut().unwrap().remove("maxEpoch");
    assert!(serde_json::from_value::<ZkLoginInputsV2>(missing).is_err());
    let mut number: serde_json::Value = serde_json::from_str(json).unwrap();
    number["maxEpoch"] = 10.into();
    assert!(serde_json::from_value::<ZkLoginInputsV2>(number).is_err());
}

#[tokio::test]
async fn test_verify_zk_login() {
    let input = ZkLoginInputs::from_json("{\"proofPoints\":{\"a\":[\"7566241567720780416751598994698310678767195459947224622023785587667176814058\",\"18104499930818305143361187733659014043953751050617136254447624192327280445771\",\"1\"],\"b\":[[\"11369230593957954942221175389182778816136534144714579815927653075736806430994\",\"11928003240637992017698644299021052465098754853899210401706726930513411198353\"],[\"2597127058046351054449743605218058440565462021354202666955356076272028963802\",\"3385145993275542896693643488618289924488296318344621918448585222369718288892\"],[\"1\",\"0\"]],\"c\":[\"395141536511114303768253959602639884294254888080713473665269769443249414257\",\"21430657725804540809568084344756144327539843580919730138594118365564728808275\",\"1\"]},\"issBase64Details\":{\"value\":\"yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC\",\"indexMod4\":1},\"headerBase64\":\"eyJhbGciOiJSUzI1NiIsImtpZCI6ImM5YWZkYTM2ODJlYmYwOWViMzA1NWMxYzRiZDM5Yjc1MWZiZjgxOTUiLCJ0eXAiOiJKV1QifQ\"}", "4959624758616676340947699768172740454110375485415332267384397278368360470616").unwrap();
    let invalid_proof_input = ZkLoginInputs::from_json("{\"proofPoints\":{\"a\":[\"1\",\"18104499930818305143361187733659014043953751050617136254447624192327280445771\",\"1\"],\"b\":[[\"1\",\"11928003240637992017698644299021052465098754853899210401706726930513411198353\"],[\"2597127058046351054449743605218058440565462021354202666955356076272028963802\",\"3385145993275542896693643488618289924488296318344621918448585222369718288892\"],[\"1\",\"0\"]],\"c\":[\"395141536511114303768253959602639884294254888080713473665269769443249414257\",\"21430657725804540809568084344756144327539843580919730138594118365564728808275\",\"1\"]},\"issBase64Details\":{\"value\":\"yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC\",\"indexMod4\":1},\"headerBase64\":\"eyJhbGciOiJSUzI1NiIsImtpZCI6ImM5YWZkYTM2ODJlYmYwOWViMzA1NWMxYzRiZDM5Yjc1MWZiZjgxOTUiLCJ0eXAiOiJKV1QifQ\"}", "4959624758616676340947699768172740454110375485415332267384397278368360470616").unwrap();
    let _ = ZkLoginInputs::from_json("{\"proofPoints\":{\"a\":[\"18104499930818305143361187733659014043953751050617136254447624192327280445771\",\"1\"],\"b\":[[\"11369230593957954942221175389182778816136534144714579815927653075736806430994\",\"11928003240637992017698644299021052465098754853899210401706726930513411198353\"],[\"2597127058046351054449743605218058440565462021354202666955356076272028963802\",\"3385145993275542896693643488618289924488296318344621918448585222369718288892\"],[\"1\",\"0\"]],\"c\":[\"395141536511114303768253959602639884294254888080713473665269769443249414257\",\"21430657725804540809568084344756144327539843580919730138594118365564728808275\",\"1\"]},\"issBase64Details\":{\"value\":\"yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC\",\"indexMod4\":1},\"headerBase64\":\"eyJhbGciOiJSUzI1NiIsImtpZCI6ImM5YWZkYTM2ODJlYmYwOWViMzA1NWMxYzRiZDM5Yjc1MWZiZjgxOTUiLCJ0eXAiOiJKV1QifQ\"}", "4959624758616676340947699768172740454110375485415332267384397278368360470616").is_err();
    let _ = ZkLoginInputs::from_json("{\"proofPoints\":{\"a\":[\"18104499930818305143361187733659014043953751050617136254447624192327280445771\",\"1\"],\"b\":[[\"11369230593957954942221175389182778816136534144714579815927653075736806430994\",\"11928003240637992017698644299021052465098754853899210401706726930513411198353\"],[\"2597127058046351054449743605218058440565462021354202666955356076272028963802\",\"3385145993275542896693643488618289924488296318344621918448585222369718288892\"],[\"1\",\"0\"]],\"c\":[\"395141536511114303768253959602639884294254888080713473665269769443249414257\",\"21430657725804540809568084344756144327539843580919730138594118365564728808275\",\"1\"]},\"issBase64Details\":{\"value\":\"yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC\",\"indexMod4\":1},\"headerBase64\":\"eyJhbGciOiJSUzI1NiIsImtpZCI6ImM5YWZkYTM2ODJlYmYwOWViMzA1NWMxYzRiZDM5Yjc1MWZiZjgxOTUiLCJ0eXAiOiJKV1QifQ\"}", "bad seed").is_err();

    let mut eph_pubkey_bytes = vec![0];
    eph_pubkey_bytes.extend(
        BigUint::from_str(
            "3598866369818193253063936208363210863933653800990958031560302098730308306242903464",
        )
        .unwrap()
        .to_bytes_be(),
    );
    let mut all_jwk = ImHashMap::new();
    all_jwk.insert(
        JwkId::new(
            OIDCProvider::Google.get_config().iss,
            "c9afda3682ebf09eb3055c1c4bd39b751fbf8195".to_string(),
        ),
        JWK {
            kty: "RSA".to_string(),
            e: "AQAB".to_string(),
            n: "whYOFK2Ocbbpb_zVypi9SeKiNUqKQH0zTKN1-6fpCTu6ZalGI82s7XK3tan4dJt90ptUPKD2zvxqTzFNfx4HHHsrYCf2-FMLn1VTJfQazA2BvJqAwcpW1bqRUEty8tS_Yv4hRvWfQPcc2Gc3-_fQOOW57zVy-rNoJc744kb30NjQxdGp03J2S3GLQu7oKtSDDPooQHD38PEMNnITf0pj-KgDPjymkMGoJlO3aKppsjfbt_AH6GGdRghYRLOUwQU-h-ofWHR3lbYiKtXPn5dN24kiHy61e3VAQ9_YAZlwXC_99GGtw_NpghFAuM4P1JDn0DppJldy3PGFC0GfBCZASw".to_string(),
            alg: "RS256".to_string(),},
    );

    let bytes = bcs::to_bytes(&input).unwrap();
    let expected = bcs::to_bytes(&(
        &input.proof_points,
        &input.iss_base64_details,
        &input.header_base64,
        &input.address_seed,
    ))
    .unwrap();
    assert_eq!(bytes, expected);
    assert!(bcs::from_bytes::<ZkLoginInputs>(&bytes[..bytes.len() - 1]).is_err());
    let mut decoded: ZkLoginInputs = bcs::from_bytes(&bytes).unwrap();
    decoded.init().unwrap();
    assert_eq!(decoded.jwt_details, input.jwt_details);

    let env = ZkLoginEnv::Test;
    verify_zk_login_v1(&decoded, 10000, &eph_pubkey_bytes, &all_jwk, &env).unwrap();
    assert!(verify_zk_login_v1(
        &invalid_proof_input,
        10000,
        &eph_pubkey_bytes,
        &all_jwk,
        &env
    )
    .is_err());
    assert!(verify_zk_login_v1(&input, 10001, &eph_pubkey_bytes, &all_jwk, &env).is_err());
    eph_pubkey_bytes[1] ^= 1;
    assert!(verify_zk_login_v1(&input, 10000, &eph_pubkey_bytes, &all_jwk, &env).is_err());
}

#[test]
fn test_base64_to_bitarray() {
    let input = "a";
    let expected = vec![0, 1, 1, 0, 1, 0];
    assert_eq!(base64_to_bitarray(input).unwrap(), expected);

    let input = ".";
    assert!(base64_to_bitarray(input).is_err());
}

#[test]
fn test_big_int_array_to_bits() {
    let input = vec![BigUint::from(7u8)];
    assert!(big_int_array_to_bits(&input, 2).is_err());
    assert_eq!(big_int_array_to_bits(&input, 3).unwrap(), vec![1, 1, 1]);
    assert_eq!(big_int_array_to_bits(&input, 4).unwrap(), vec![0, 1, 1, 1]);
}

#[test]
fn test_bitarray_to_bytearray() {
    let input = vec![0, 0, 0, 0, 0, 1, 1, 1];
    assert_eq!(bitarray_to_bytearray(&input).unwrap(), vec![7]);

    let input = vec![0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1];
    assert_eq!(bitarray_to_bytearray(&input).unwrap(), vec![7, 11]);

    assert!(bitarray_to_bytearray(&[0; 15]).is_err());
    assert!(bitarray_to_bytearray(&[0; 16]).is_ok());
    assert!(bitarray_to_bytearray(&[0; 17]).is_err());
}

/// The JSON form of the inputs that prover-dev /v2 returned, with a BLAKE2b key commitment and
/// max epoch 10. The JWT came from jwt-tester with its 8192-bit key `sui-key-id-8192`.
/// The zkp bundle vector "dev-v2 prover response" holds the same inputs as BCS.
const DEV_V2_PROVER_RESPONSE: &str = r##"{"compressedProof":"0xc3cf67e9888ac68d32f47a0cbd7f58f33bb1c434a3d55330e771b1a68ec6a0a8e430587fd9d8162926e26ceafee0a6461784d9ad9e42ef7c659163b3f00d4707fdd96551fc1283b0a4c1bd24bf6e9727a2f83b0671cc1bdb84178ea3b555b58a41070523080a2c6c0cd485d80bd860c2691ba919ed34ad94f1a9370d09b105ac","extIssAscii":"\"iss\":\"https://jwt-tester.mystenlabs.com\",","headerJson":"{\"kid\":\"sui-key-id-8192\",\"typ\":\"JWT\",\"alg\":\"RS256\"}","addressSeedSha256":"0x3cd10a230aa72aa85f76afba63785a46c33efc4db63f1ce4621d0e31f04616e7","maxEpoch":"10"}"##;

#[test]
fn test_v2_proof_points_wire_formats() {
    let input: ZkLoginInputsV2 = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    let proof = &input.proof;

    // The compressed form is fixed. A change here breaks the V2 wire format.
    // Each coordinate is little-endian. The top bit is set if y is the larger of y and -y.
    let expected = concat!(
        "c3cf67e9888ac68d32f47a0cbd7f58f33bb1c434a3d55330e771b1a68ec6a0a8", // a.x
        "e430587fd9d8162926e26ceafee0a6461784d9ad9e42ef7c659163b3f00d4707", // b.x.c0
        "fdd96551fc1283b0a4c1bd24bf6e9727a2f83b0671cc1bdb84178ea3b555b58a", // b.x.c1
        "41070523080a2c6c0cd485d80bd860c2691ba919ed34ad94f1a9370d09b105ac", // c.x
    );
    assert_eq!(Hex::encode(proof.to_bytes()), expected);

    // JSON uses the same bytes as "0x" followed by lowercase hex.
    let json = serde_json::to_value(&input).unwrap();
    assert_eq!(json["compressedProof"], format!("0x{expected}"));

    // BCS starts with the 128 compressed bytes, with no length prefix.
    let bytes = bcs::to_bytes(&input).unwrap();
    assert_eq!(bytes[..ZkLoginProofV2::BYTE_LENGTH], proof.to_bytes());
    // BCS holds the decoded header. It holds the address seed as 32 raw bytes, with no prefix.
    // The max epoch is the last 8 bytes, in little-endian order.
    let expected_len = ZkLoginProofV2::BYTE_LENGTH
        + 1
        + input.ext_iss_ascii.len()
        + 1
        + input.header_json.len()
        + 32
        + 8;
    assert_eq!(bytes.len(), expected_len);
    assert_eq!(bytes[bytes.len() - 8..], 10u64.to_le_bytes());
    let decoded: ZkLoginInputsV2 = bcs::from_bytes(&bytes).unwrap();
    assert_eq!(&decoded.proof, proof);
    assert_eq!(serde_json::to_value(&decoded).unwrap(), json);
}

#[test]
fn test_v2_compressed_proof_rejects_bad_encodings() {
    let input: ZkLoginInputsV2 = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    let good = input.proof.to_bytes();
    assert!(ZkLoginProofV2::from_bytes(&good).is_ok());

    // The x coordinate of `a` is not less than the field modulus.
    let mut bad = good;
    bad[..31].fill(0xff);
    bad[31] = 0x3f;
    assert!(ZkLoginProofV2::from_bytes(&bad).is_err());

    // The infinity flag with a nonzero x coordinate is not canonical (for a, b, and c).
    for range in [0..32, 32..96, 96..128] {
        let mut bad = good;
        let last = range.end - 1;
        bad[last] |= 0x40;
        bad[last] &= !0x80;
        assert!(ZkLoginProofV2::from_bytes(&bad).is_err(), "{range:?}");
    }

    // Both infinity and y-sign flags set (0xc0) on an otherwise zero point is not canonical.
    for last in [31, 95, 127] {
        let mut bad = [0u8; ZkLoginProofV2::BYTE_LENGTH];
        bad[31] = 0x40;
        bad[95] = 0x40;
        bad[127] = 0x40;
        bad[last] = 0xc0;
        assert!(ZkLoginProofV2::from_bytes(&bad).is_err(), "last={last}");
    }

    // Out-of-field coordinates for b.x.c0, b.x.c1, and c.x are rejected.
    for start in [32, 64, 96] {
        let mut bad = good;
        bad[start..start + 31].fill(0xff);
        bad[start + 31] = 0x3f;
        assert!(ZkLoginProofV2::from_bytes(&bad).is_err(), "start={start}");
    }

    // An x-coordinate whose x^3 + 3 is a non-residue in Fq (not on G1) is rejected.
    let off_curve_x = (1u64..)
        .find(|&x| {
            ark_bn254::G1Affine::get_point_from_x_unchecked(ark_bn254::Fq::from(x), false).is_none()
        })
        .unwrap();
    let mut bad = good;
    bad[..32].fill(0);
    bad[..8].copy_from_slice(&off_curve_x.to_le_bytes());
    assert!(ZkLoginProofV2::from_bytes(&bad).is_err());

    // Malformed JSON hex strings are rejected.
    for bad_hex in [
        "\"0x00\"",
        &format!("\"0x{}\"", "zz".repeat(ZkLoginProofV2::BYTE_LENGTH)),
    ] {
        assert!(serde_json::from_str::<ZkLoginProofV2>(bad_hex).is_err());
    }

    // BCS accepts exactly 128 bytes.
    let bytes = bcs::to_bytes(&input.proof).unwrap();
    assert_eq!(bytes, good);
    assert!(bcs::from_bytes::<ZkLoginProofV2>(&bytes).is_ok());
    assert!(bcs::from_bytes::<ZkLoginProofV2>(&bytes[..ZkLoginProofV2::BYTE_LENGTH - 1]).is_err());
    let mut long = bytes.clone();
    long.push(0);
    assert!(bcs::from_bytes::<ZkLoginProofV2>(&long).is_err());
}

#[test]
fn test_v2_proof_subgroup_check_runs_at_verification() {
    use ark_bn254::{Fq, Fq2, G2Affine};
    use ark_serialize::CanonicalSerialize;

    let mut input: ZkLoginInputsV2 = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    assert!(input.get_proof().is_ok());

    // Find a point on the G2 curve that is not in the order-r subgroup.
    let b = (1u64..)
        .find_map(|c0| {
            G2Affine::get_point_from_x_unchecked(Fq2::new(Fq::from(c0), Fq::from(0)), false)
        })
        .unwrap();
    assert!(b.is_on_curve() && !b.is_in_correct_subgroup_assuming_on_curve());

    // Decoding accepts the point. The subgroup check rejects it (both directly and via verify).
    let mut bytes = input.proof.to_bytes();
    b.serialize_compressed(&mut bytes[32..96]).unwrap();
    input.proof = ZkLoginProofV2::from_bytes(&bytes).unwrap();
    assert!(input.get_proof().is_err());

    let iss = "https://jwt-tester.mystenlabs.com";
    let eph_pubkey = Base64::decode("ALnG7hYw7z5xEUSmSNsGu7IoT3J0z77lP/zuUDzBpJIA").unwrap();
    let eph_pubkey_hash = Blake2b256::digest(&eph_pubkey).digest;
    let mut all_jwk = ImHashMap::new();
    all_jwk.insert(
        JwkId::new(iss.to_string(), "sui-key-id-8192".to_string()),
        JWK {
            kty: "RSA".to_string(),
            e: "AQAB".to_string(),
            n: JWT_TESTER_8192_N.to_string(),
            alg: "RS256".to_string(),
        },
    );
    assert_eq!(
        verify_versioned_zk_login(
            &VersionedZkLoginInputs::V2(input.clone()),
            &eph_pubkey_hash,
            &all_jwk,
            &ZkLoginEnv::Test,
        ),
        Err(FastCryptoError::InvalidInput)
    );

    // An all-infinity proof passes decoding and subgroup checks, but fails pairing verification.
    let mut inf_bytes = [0u8; ZkLoginProofV2::BYTE_LENGTH];
    inf_bytes[31] = 0x40;
    inf_bytes[95] = 0x40;
    inf_bytes[127] = 0x40;
    input.proof = ZkLoginProofV2::from_bytes(&inf_bytes).unwrap();
    assert!(input.get_proof().is_ok());
    assert_eq!(
        verify_versioned_zk_login(
            &VersionedZkLoginInputs::V2(input),
            &eph_pubkey_hash,
            &all_jwk,
            &ZkLoginEnv::Test,
        ),
        Err(FastCryptoError::GeneralError(
            "Groth16 proof verify failed".to_string()
        ))
    );
}

const V2_VECTORS: &str = include_str!("../zklogin_v2_vectors.json");

#[test]
fn test_v2_nonce_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(V2_VECTORS).unwrap();
    let cases = vectors["nonce"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let inputs = &case["inputs"];
        let eph_pubkey = Hex::decode(inputs["ephemeralPublicKey"].as_str().unwrap()).unwrap();
        let eph_pubkey_hash = Blake2b256::digest(&eph_pubkey).digest;
        assert_eq!(
            Hex::encode_with_format(eph_pubkey_hash),
            case["expected"]["ephPubkeyHash"]
        );
        let max_epoch = inputs["maxEpoch"].as_str().unwrap().parse().unwrap();
        let randomness = inputs["randomness"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap();
        assert_eq!(
            get_nonce_v2(&eph_pubkey_hash, max_epoch, &randomness.to_be_bytes()),
            case["expected"]["nonce"],
            "{}",
            case["name"],
        );
        let url = get_oidc_url_v2(
            OIDCProvider::Google,
            &eph_pubkey_hash,
            max_epoch,
            "test-client",
            "https://example.com/callback",
            &randomness.to_be_bytes(),
        )
        .unwrap();
        let url = reqwest::Url::parse(&url).unwrap();
        let (_, nonce) = url.query_pairs().find(|(key, _)| key == "nonce").unwrap();
        assert_eq!(nonce, case["expected"]["nonce"].as_str().unwrap());
    }
}

#[test]
fn test_v2_proof_points_vectors() {
    use crate::zk_login_utils::{Bn254FqElement, CircomG1, CircomG2};
    use ark_bn254::{Fq2, G1Affine, G1Projective, G2Affine, G2Projective};

    // The decimal inputs are Jacobian coordinates. Do not check the subgroup: two cases have a
    // G2 point outside the subgroup, and decoding accepts it.
    let g1 = |value: &serde_json::Value| -> G1Affine {
        let p: CircomG1 = serde_json::from_value(value.clone()).unwrap();
        G1Projective::new_unchecked((&p[0]).into(), (&p[1]).into(), (&p[2]).into()).into()
    };
    let g2 = |value: &serde_json::Value| -> G2Affine {
        let p: CircomG2 = serde_json::from_value(value.clone()).unwrap();
        let fq2 = |c: &Vec<Bn254FqElement>| Fq2::new((&c[0]).into(), (&c[1]).into());
        G2Projective::new_unchecked(fq2(&p[0]), fq2(&p[1]), fq2(&p[2])).into()
    };

    let vectors: serde_json::Value = serde_json::from_str(V2_VECTORS).unwrap();
    let cases = vectors["proofPoints"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let bytes: [u8; ZkLoginProofV2::BYTE_LENGTH] =
            Hex::decode(case["expected"]["compressedProof"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let proof = ZkLoginProofV2::from_bytes(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));

        // The decoded points are the decimal inputs.
        let inputs = &case["inputs"]["proofPoints"];
        assert_eq!(proof.0.a, g1(&inputs["a"]), "{name}");
        assert_eq!(proof.0.b, g2(&inputs["b"]), "{name}");
        assert_eq!(proof.0.c, g1(&inputs["c"]), "{name}");

        // Encoding gives the same bytes.
        assert_eq!(proof.to_bytes(), bytes, "{name}");
    }
}

#[test]
fn test_v2_address_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(V2_VECTORS).unwrap();
    let cases = vectors["address"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (inputs, expected) = (&case["inputs"], &case["expected"]);
        let salt = inputs["salt"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
            .to_be_bytes();
        let seed = gen_address_seed_v2(
            &salt,
            inputs["keyClaimName"].as_str().unwrap(),
            inputs["keyClaimValue"].as_str().unwrap(),
            inputs["aud"].as_str().unwrap(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            Hex::encode_with_format(seed),
            expected["addressSeedSha256"],
            "{name}"
        );
    }

    // Reject empty or oversized claim fields.
    let salt = [0u8; 16];
    let max_name = "k".repeat(36);
    let max_val = "v".repeat(128);
    let max_aud = "a".repeat(173);
    assert!(gen_address_seed_v2(&salt, "", "v", "a").is_err());
    assert!(gen_address_seed_v2(&salt, "k", "", "a").is_err());
    assert!(gen_address_seed_v2(&salt, "k", "v", "").is_err());
    assert!(gen_address_seed_v2(&salt, &format!("{max_name}x"), "v", "a").is_err());
    assert!(gen_address_seed_v2(&salt, "k", &format!("{max_val}x"), "a").is_err());
    assert!(gen_address_seed_v2(&salt, "k", "v", &format!("{max_aud}x")).is_err());
}

#[test]
fn test_v2_login_vectors() {
    // The vectors have no real proof. Use the dev-v2 proof, because only the fields are tested.
    let proof: serde_json::Value = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    let vectors: serde_json::Value = serde_json::from_str(V2_VECTORS).unwrap();
    let cases = vectors["login"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (inputs, expected) = (&case["inputs"], &case["expected"]);
        let json = serde_json::json!({
            "compressedProof": proof["compressedProof"],
            "extIssAscii": expected["extIssAscii"],
            "headerJson": expected["headerJson"],
            "addressSeedSha256": expected["addressSeedSha256"],
            "maxEpoch": inputs["maxEpoch"],
        });
        let input: ZkLoginInputsV2 = serde_json::from_value(json).unwrap();
        let (iss, kid) = input
            .parse_iss_and_kid()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(iss, expected["iss"], "{name}");
        assert_eq!(kid, inputs["jwk"]["kid"], "{name}");

        // The header is the decoded first part of the JWT.
        let jwt = inputs["jwt"].as_str().unwrap();
        let mut jwt_parts = jwt.split('.');
        let header_base64 = Base64UrlUnpadded::encode_string(input.header_json.as_bytes());
        assert_eq!(header_base64, jwt_parts.next().unwrap(), "{name}");
        let payload_bytes = Base64UrlUnpadded::decode_vec(jwt_parts.next().unwrap()).unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        let claim_name = inputs["keyClaimName"].as_str().unwrap();
        let salt = inputs["salt"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
            .to_be_bytes();
        let seed = gen_address_seed_v2(
            &salt,
            claim_name,
            payload[claim_name].as_str().unwrap(),
            payload["aud"].as_str().unwrap(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            Hex::encode_with_format(seed),
            expected["addressSeedSha256"],
            "{name}"
        );

        let eph_pubkey = Hex::decode(inputs["ephemeralPublicKey"].as_str().unwrap()).unwrap();
        let eph_pubkey_hash = Blake2b256::digest(&eph_pubkey).digest;
        assert_eq!(
            Hex::encode_with_format(eph_pubkey_hash),
            expected["ephPubkeyHash"],
            "{name}"
        );
        let modulus = Base64UrlUnpadded::decode_vec(inputs["jwk"]["n"].as_str().unwrap()).unwrap();
        let hash = input
            .calculate_all_inputs_hash(&eph_pubkey_hash, &modulus)
            .unwrap();
        assert_eq!(hash.to_string(), expected["publicInputsHash"], "{name}");
    }
}

#[test]
fn test_v2_zkp_bundle_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(V2_VECTORS).unwrap();
    let cases = vectors["zkpBundle"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let bytes = Base64::decode(case["expected"]["zkpBundleBcs"].as_str().unwrap()).unwrap();
        // The first byte is the zkp bundle flag of V2.
        assert_eq!(bytes[0], 0x00, "{name}");
        let decoded: VersionedZkLoginInputs =
            bcs::from_bytes(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let expected: ZkLoginInputsV2 = serde_json::from_value(case["inputs"].clone()).unwrap();
        assert_eq!(decoded, VersionedZkLoginInputs::V2(expected), "{name}");
        assert_eq!(bcs::to_bytes(&decoded).unwrap(), bytes, "{name}");
    }

    // The dev-v2 case holds the inputs that `test_verify_dev_v2_prover_response` verifies.
    let dev = cases
        .iter()
        .find(|c| {
            c["name"]
                .as_str()
                .unwrap()
                .starts_with("dev-v2 prover response:")
        })
        .unwrap();
    let bytes = Base64::decode(dev["expected"]["zkpBundleBcs"].as_str().unwrap()).unwrap();
    let decoded: VersionedZkLoginInputs = bcs::from_bytes(&bytes).unwrap();
    let dev_inputs: ZkLoginInputsV2 = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    assert_eq!(decoded, VersionedZkLoginInputs::V2(dev_inputs));

    // Decoding refuses an unknown zkp bundle flag and an extra byte.
    let mut unknown = bytes.clone();
    unknown[0] = 0x01;
    assert!(bcs::from_bytes::<VersionedZkLoginInputs>(&unknown).is_err());
    let mut extra = bytes;
    extra.push(0);
    assert!(bcs::from_bytes::<VersionedZkLoginInputs>(&extra).is_err());
}

#[test]
fn test_v2_header_checks() {
    let parse = |header: &str| {
        let mut json: serde_json::Value = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
        json["headerJson"] = header.into();
        let input: ZkLoginInputsV2 = serde_json::from_value(json).unwrap();
        input.parse_iss_and_kid()
    };

    // The circuit limit is 317 base64url characters, so the decoded header can have 237 bytes.
    let padded = |len: usize| {
        let header = r#"{"alg":"RS256","kid":"k","x":""}"#;
        header.replace(
            r#""x":"""#,
            &format!(r#""x":"{}""#, "a".repeat(len - header.len())),
        )
    };
    assert_eq!(
        Base64UrlUnpadded::encode_string(padded(237).as_bytes()).len(),
        316
    );
    assert!(parse(&padded(237)).is_ok());
    assert_eq!(
        Base64UrlUnpadded::encode_string(padded(238).as_bytes()).len(),
        318
    );
    assert!(parse(&padded(238)).is_err());

    // The header must be a JSON object with alg RS256 and a single string kid.
    for bad_header in [
        "not json",
        r#"["RS256","k",null]"#,
        r#"{"alg":"ES256","kid":"k"}"#,
        r#"{"alg":"RS256"}"#,
        r#"{"kid":"k"}"#,
        r#"{"alg":"RS256","kid":123}"#,
        r#"{"alg":"RS256","kid":"k1","kid":"k2"}"#,
    ] {
        assert!(parse(bad_header).is_err(), "{bad_header}");
    }
    assert!(parse(r#"  {"alg":"RS256","kid":"k"}"#).is_ok());
}

#[test]
fn test_v2_modulus_encoding() {
    let mut jwk = JWK {
        kty: "RSA".into(),
        e: "AQAB".into(),
        alg: "RS256".into(),
        n: String::new(),
    };
    for len in [256, 260, 1024] {
        let modulus = vec![0xff; len];
        jwk.n = Base64UrlUnpadded::encode_string(&modulus);
        assert_eq!(jwk.decode_modulus_v2().unwrap(), modulus);
    }
    for len in [0, 252, 257, 1028] {
        jwk.n = Base64UrlUnpadded::encode_string(&vec![0xff; len]);
        assert_eq!(jwk.decode_modulus_v2(), Err(FastCryptoError::InvalidInput));
    }
    for first in [0, 0x7f] {
        let mut modulus = [0xff; 256];
        modulus[0] = first;
        jwk.n = Base64UrlUnpadded::encode_string(&modulus);
        assert_eq!(jwk.decode_modulus_v2(), Err(FastCryptoError::InvalidInput));
    }
}

#[test]
fn test_v2_issuer_and_modulus_size_limits() {
    let mut input: ZkLoginInputsV2 = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    let expected = input.parse_iss_and_kid().unwrap();
    let padding = " ".repeat(174 - input.ext_iss_ascii.len());
    input
        .ext_iss_ascii
        .insert_str(input.ext_iss_ascii.len() - 1, &padding);
    assert_eq!(input.parse_iss_and_kid().unwrap(), expected);

    let modulus = Base64UrlUnpadded::decode_vec(JWT_TESTER_8192_N).unwrap();
    assert_eq!(modulus.len(), 1024);
    let eph_pubkey_hash = [0; 32];
    assert!(input
        .calculate_all_inputs_hash(&eph_pubkey_hash, &modulus)
        .is_ok());

    let mut oversized_modulus = vec![1];
    oversized_modulus.extend_from_slice(&modulus);
    assert_eq!(
        input.calculate_all_inputs_hash(&eph_pubkey_hash, &oversized_modulus),
        Err(FastCryptoError::InputTooLong(1024))
    );

    input
        .ext_iss_ascii
        .insert(input.ext_iss_ascii.len() - 1, ' ');
    assert_eq!(
        input.parse_iss_and_kid(),
        Err(FastCryptoError::InvalidInput)
    );
}

#[test]
fn test_verify_dev_v2_prover_response_with_2048_bit_key() {
    // The JSON form of the inputs that prover-dev /v2 returned for a JWT from the 2048-bit test
    // issuer, with max epoch 10.
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("zklogin_v2_proof_2048.json")).unwrap();
    let iss = fixture["issuer"].as_str().unwrap();
    let kid = fixture["jwk"]["kid"].as_str().unwrap();
    let jwk: JWK = serde_json::from_value(fixture["jwk"].clone()).unwrap();
    assert_eq!(
        BigUint::from_bytes_be(&jwk.decode_modulus().unwrap()).bits(),
        2048
    );
    let id = JwkId::new(iss.to_string(), kid.to_string());
    let mut all_jwk: ImHashMap<_, _> = [(id.clone(), jwk)].into_iter().collect();

    let inputs =
        VersionedZkLoginInputs::V2(serde_json::from_value(fixture["response"].clone()).unwrap());
    let VersionedZkLoginInputs::V2(inputs_v2) = &inputs;
    assert_eq!(
        inputs_v2.parse_iss_and_kid().unwrap(),
        (iss.to_string(), kid.to_string())
    );

    let eph_pubkey = Base64::decode(fixture["ephemeralPublicKey"].as_str().unwrap()).unwrap();
    let eph_pubkey_hash = Blake2b256::digest(&eph_pubkey).digest;
    verify_versioned_zk_login(&inputs, &eph_pubkey_hash, &all_jwk, &ZkLoginEnv::Test).unwrap();

    // Leading zeros would otherwise produce the same padded transcript and verify.
    let jwk = all_jwk.get_mut(&id).unwrap();
    let mut padded = vec![0; 4];
    padded.extend(jwk.decode_modulus().unwrap());
    jwk.n = Base64UrlUnpadded::encode_string(&padded);
    assert_eq!(
        verify_versioned_zk_login(&inputs, &eph_pubkey_hash, &all_jwk, &ZkLoginEnv::Test,),
        Err(FastCryptoError::InvalidInput)
    );
}

/// Modulus of the jwt-tester key `sui-key-id-8192`.
const JWT_TESTER_8192_N: &str = "lViYJOuLB6EZenCimgyWrwOH_QBEkCZxSIEfcQgP5MrZkRlohbrTAN1YpXGRaqugp9A4mRzCmi9ddXscpRBSsLefdPJJLG8lQZ2qrw6X2-6HD5kDFd6-K7JZS-_GOEfr5xGEDm8_MS_SorbmneKspL0n4MPYWH8qke4OBFCwL6WzGBU9rqDuvhYmafmkvVvOtHIqekBxNrCud7Spv43BHdiBM0V-jUquuNM3oK97i_GVLjGfwrGRpR3tK4nva_ryiHh9Ajs68If7-ZhIoLJ05lRsHJJpqsloiEqlCZwhge9zEMnNkoaIzdQr-xLy0GPnr5W0gikjlSGYiInfx9ITADwK3W33xdOB7npM7lqJY73Njbuw8hBQicU8t0M0gvvWfmh1KDeA5IqffZgue-ka9Jj1nrYmZtd0JimQpPDUiGbLv69gQJZcLVQWf9z6mVC4gNm8VU2OafssnolrvNndC3wIm8AgqzVzn_DIOcMQdhIe8jTF3hu1_6R4Id3KoA5Hb3uI2H86-8RjhSG2wKb3zi44yKSmxEDhzl7i450PQX64JK4ftv5jb9vSw5unpikmVvGlGsuvrqWFuWKBcrcXLgyar8pGvRO8fR9ifDHSj-D2fBiLnhK0-iqsJeU8XnfJhUvKxSjXejwsoQeLqlgq9-PgCDP3dE61fkqGpJ1UZjZ44Q9Vh4YLCPAO6oX8btXSkwreuP5m0UtWgFsc-ynWbt6NYS7JlsMtJNWybM4_auqRdil_cPMwFsUgjocztGLeG304YH-GehmyBJyGKuDIiXL9RfLoZ35jKawrWJb4UqckKWV5kOKeXsXdKtMw96ABFumcnhrzxAsqwshS5a2lT8P7Cdd9g3T1JXI7JM1AnJU9_gPXmJoc3yEFNf-JxEf00URoy2xUusyyxYdTswLJp3NQP4VjrAGwnsp7gHKC-V-mJ21FpQCHsV0JQ-1x-E3du9hkpsjTtGkffetEsV8k9enbkudox7WIlsnPcA8y7aY4lnaBqLLSzaj2GOf4KTN4cRpcPzOmSvgcVVYYQXDjRw45X86P1WJG8UDl6Wkl044tAdQRuIxW8QVzBFWWxeXcoagOBKn1_DV0RKUX9Ud4LLauy81rUNfoAcnolz9nippTBEZA_4OOBvXhdngCYaoZyjAkmYdPhKIkghGhKoVVKiEJ1Ua6nUr3zB9WFlTO9lODeV9h0tgKGtKGu3UBeaRCQSMv9gZK-eGIpcqjsqK_rEf4htdDZUBzfOJ0VtCiFYUUBPiuJNuIf9xQGVDE7qZufK1irvGug8jvWSWzB4pGLP75PnPH7B9axnXrxssaIR90Y3Vr9ih_ptzcfNrwD_wiGHUTy698FHu2fXp51HbSEQ";

#[test]
fn test_verify_dev_v2_prover_response() {
    let iss = "https://jwt-tester.mystenlabs.com";
    let eph_pubkey = Base64::decode("ALnG7hYw7z5xEUSmSNsGu7IoT3J0z77lP/zuUDzBpJIA").unwrap();
    let eph_pubkey_hash = Blake2b256::digest(&eph_pubkey).digest;
    let jwk_id = JwkId::new(iss.to_string(), "sui-key-id-8192".to_string());
    let mut all_jwk = ImHashMap::new();
    all_jwk.insert(
        jwk_id.clone(),
        JWK {
            kty: "RSA".to_string(),
            e: "AQAB".to_string(),
            n: JWT_TESTER_8192_N.to_string(),
            alg: "RS256".to_string(),
        },
    );
    let parse = |json: &str| VersionedZkLoginInputs::V2(serde_json::from_str(json).unwrap());
    let verify = |inputs: &VersionedZkLoginInputs, env: &ZkLoginEnv| {
        verify_versioned_zk_login(inputs, &eph_pubkey_hash, &all_jwk, env)
    };

    let inputs = parse(DEV_V2_PROVER_RESPONSE);
    let VersionedZkLoginInputs::V2(original) = &inputs;
    let issuer_and_kid = original.parse_iss_and_kid().unwrap();
    assert_eq!(issuer_and_kid.0, iss);
    assert_eq!(
        Hex::encode_with_format(original.address_seed_sha256()),
        "0x3cd10a230aa72aa85f76afba63785a46c33efc4db63f1ce4621d0e31f04616e7"
    );
    assert_eq!(inputs.max_epoch(), 10);
    assert!(verify(&inputs, &ZkLoginEnv::Test).is_ok());

    // The proof still verifies after a BCS round trip.
    let round_trip: VersionedZkLoginInputs =
        bcs::from_bytes(&bcs::to_bytes(&inputs).unwrap()).unwrap();
    assert_eq!(round_trip, inputs);
    assert!(verify(&round_trip, &ZkLoginEnv::Test).is_ok());

    // No production V2 key exists yet.
    assert!(verify(&inputs, &ZkLoginEnv::Prod).is_err());

    // A different max epoch changes the public input.
    let mut tampered: serde_json::Value = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    tampered["maxEpoch"] = "11".into();
    assert_eq!(
        verify(&parse(&tampered.to_string()), &ZkLoginEnv::Test),
        Err(FastCryptoError::GeneralError(
            "Groth16 proof verify failed".to_string()
        ))
    );

    // A different address seed changes the public input.
    let mut tampered: serde_json::Value = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
    tampered["addressSeedSha256"] = format!("0x{}", "00".repeat(32)).into();
    let tampered = parse(&tampered.to_string());
    assert!(verify(&tampered, &ZkLoginEnv::Test).is_err());

    // Whitespace changes preserve the issuer and kid but change the bytes bound by the proof.
    for (field, replacement) in [
        ("headerJson", format!(" {}", original.header_json)),
        ("extIssAscii", original.ext_iss_ascii.replacen(':', " :", 1)),
    ] {
        let mut json: serde_json::Value = serde_json::from_str(DEV_V2_PROVER_RESPONSE).unwrap();
        json[field] = replacement.into();
        let tampered = parse(&json.to_string());
        let VersionedZkLoginInputs::V2(candidate) = &tampered;
        assert_eq!(candidate.parse_iss_and_kid().unwrap(), issuer_and_kid);
        assert_eq!(
            verify(&tampered, &ZkLoginEnv::Test),
            Err(FastCryptoError::GeneralError(
                "Groth16 proof verify failed".to_string()
            )),
            "{field}"
        );
    }

    // A different ephemeral public key scheme flag changes the public input.
    let mut other_eph_pubkey = eph_pubkey;
    other_eph_pubkey[0] ^= 1;
    let other_eph_pubkey_hash = Blake2b256::digest(&other_eph_pubkey).digest;
    assert!(verify_versioned_zk_login(
        &inputs,
        &other_eph_pubkey_hash,
        &all_jwk,
        &ZkLoginEnv::Test
    )
    .is_err());

    // A valid ephemeral signature cannot be paired with a proof for a different key.
    let signing_key = Ed25519KeyPair::generate(&mut StdRng::from_seed([1; 32]));
    let message = b"zkLogin test transaction";
    let signature = signing_key.sign(message);
    signing_key.public().verify(message, &signature).unwrap();
    let mut signer_pubkey = vec![0x00];
    signer_pubkey.extend_from_slice(signing_key.public().as_ref());
    let signer_pubkey_hash = Blake2b256::digest(&signer_pubkey).digest;
    assert_eq!(
        verify_versioned_zk_login(&inputs, &signer_pubkey_hash, &all_jwk, &ZkLoginEnv::Test,),
        Err(FastCryptoError::GeneralError(
            "Groth16 proof verify failed".to_string()
        ))
    );

    // A caller-supplied key with a different exponent, kty, or alg must fail.
    for mutate in [
        |jwk: &mut JWK| jwk.e = "Aw".to_string(),
        |jwk: &mut JWK| jwk.kty = "EC".to_string(),
        |jwk: &mut JWK| jwk.alg = "RS384".to_string(),
    ] {
        let mut bad_jwks = all_jwk.clone();
        mutate(bad_jwks.get_mut(&jwk_id).unwrap());
        assert_eq!(
            verify_versioned_zk_login(&inputs, &eph_pubkey_hash, &bad_jwks, &ZkLoginEnv::Test,),
            Err(FastCryptoError::InvalidInput)
        );
    }

    // Missing JWK returns a JWK-not-found error.
    assert!(matches!(
        verify_versioned_zk_login(
            &inputs,
            &eph_pubkey_hash,
            &ImHashMap::new(),
            &ZkLoginEnv::Test,
        ),
        Err(FastCryptoError::GeneralError(msg)) if msg.contains("JWK not found")
    ));

    // A different modulus under the same JWK id changes the public input.
    let other_jwk: ImHashMap<JwkId, JWK> = all_jwk
        .iter()
        .map(|(id, jwk)| {
            let mut n = jwk.n.clone().into_bytes();
            n[100] = if n[100] == b'A' { b'B' } else { b'A' };
            let jwk = JWK {
                n: String::from_utf8(n).unwrap(),
                ..jwk.clone()
            };
            (id.clone(), jwk)
        })
        .collect();
    assert!(
        verify_versioned_zk_login(&inputs, &eph_pubkey_hash, &other_jwk, &ZkLoginEnv::Test)
            .is_err()
    );
}
