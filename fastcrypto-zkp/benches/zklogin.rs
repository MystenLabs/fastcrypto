// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

#[macro_use]
extern crate criterion;

mod zklogin_benches {

    use ark_serialize::CanonicalSerialize;
    use ark_std::rand::rngs::StdRng;
    use ark_std::rand::SeedableRng;
    use criterion::{BatchSize, Criterion};
    use fastcrypto::ed25519::Ed25519KeyPair;
    use fastcrypto::encoding::{Base64, Encoding as _};
    use fastcrypto::error::FastCryptoError;
    use fastcrypto::hash::{Blake2b256, HashFunction};
    use fastcrypto::rsa::{Base64UrlUnpadded, Encoding};
    use fastcrypto::traits::KeyPair;
    use fastcrypto_zkp::bn254::utils::gen_address_seed;
    use fastcrypto_zkp::bn254::zk_login::clear_cache_for_testing;
    use fastcrypto_zkp::bn254::zk_login::ZkLoginInputs;
    use fastcrypto_zkp::bn254::zk_login::JWK;
    use fastcrypto_zkp::bn254::zk_login::{JwkId, OIDCProvider};
    use fastcrypto_zkp::bn254::zk_login::{
        VersionedZkLoginInputs, ZkLoginProof, ZkLoginProofScheme, ZkLoginProofV2,
    };
    use fastcrypto_zkp::bn254::zk_login_api::{
        verify_versioned_zk_login, CircuitVersion, ZkLoginEnv,
    };
    use imbl::hashmap::HashMap as ImHashMap;

    /// Benchmark the `fastcrypto_zkp::bn254::zk_login_api::verify_zk_login_v1` function and it's main
    /// sub-functions.
    fn verify_zk_login_v1(c: &mut Criterion) {
        // The `verify_zk_login_v1` function has three non-trivial sub-functions:
        // 1. `as_arkworks` - Convert the proof to an arkworks proof.
        // 2. `calculate_all_inputs_hash_v1` - Calculate the poseidon hash of all inputs.
        // 3. `verify_zk_login_proof_with_fixed_vk` - Verify the proof.
        // This benchmark computes benchmarks for all three parts and the overall function.

        // Test values taken from `test_verify_zk_login_google`. See the test for more details on
        // the values.
        let user_salt = "206703048842351542647799591018316385612";
        let max_epoch = 10;
        let address_seed = gen_address_seed(
            user_salt,
            "sub",
            "106294049240999307923",
            "25769832374-famecqrhe2gkebt5fvqms2263046lj96.apps.googleusercontent.com",
        )
        .unwrap();
        let input = ZkLoginInputs::from_json("{\"proofPoints\":{\"a\":[\"8247215875293406890829839156897863742504615191361518281091302475904551111016\",\"6872980335748205979379321982220498484242209225765686471076081944034292159666\",\"1\"],\"b\":[[\"21419680064642047510915171723230639588631899775315750803416713283740137406807\",\"21566716915562037737681888858382287035712341650647439119820808127161946325890\"],[\"17867714710686394159919998503724240212517838710399045289784307078087926404555\",\"21812769875502013113255155836896615164559280911997219958031852239645061854221\"],[\"1\",\"0\"]],\"c\":[\"7530826803702928198368421787278524256623871560746240215547076095911132653214\",\"16244547936249959771862454850485726883972969173921727256151991751860694123976\",\"1\"]},\"issBase64Details\":{\"value\":\"yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC\",\"indexMod4\":1},\"headerBase64\":\"eyJhbGciOiJSUzI1NiIsImtpZCI6IjZmNzI1NDEwMWY1NmU0MWNmMzVjOTkyNmRlODRhMmQ1NTJiNGM2ZjEiLCJ0eXAiOiJKV1QifQ\"}", &address_seed.to_string()).unwrap();
        let kp = Ed25519KeyPair::generate(&mut StdRng::from_seed([0; 32]));
        let mut eph_pubkey = vec![0x00];
        eph_pubkey.extend(kp.public().as_ref());
        let mut map = ImHashMap::new();
        let content = JWK {
            kty: "RSA".to_string(),
            e: "AQAB".to_string(),
            n: "oUriU8GqbRw-avcMn95DGW1cpZR1IoM6L7krfrWvLSSCcSX6Ig117o25Yk7QWBiJpaPV0FbP7Y5-DmThZ3SaF0AXW-3BsKPEXfFfeKVc6vBqk3t5mKlNEowjdvNTSzoOXO5UIHwsXaxiJlbMRalaFEUm-2CKgmXl1ss_yGh1OHkfnBiGsfQUndKoHiZuDzBMGw8Sf67am_Ok-4FShK0NuR3-q33aB_3Z7obC71dejSLWFOEcKUVCaw6DGVuLog3x506h1QQ1r0FXKOQxnmqrRgpoHqGSouuG35oZve1vgCU4vLZ6EAgBAbC0KL35I7_0wUDSMpiAvf7iZxzJVbspkQ".to_string(),
            alg: "RS256".to_string(),
        };
        map.insert(
            JwkId::new(
                OIDCProvider::Google.get_config().iss,
                "6f7254101f56e41cf35c9926de84a2d552b4c6f1".to_string(),
            ),
            content.clone(),
        );
        let modulus = Base64UrlUnpadded::decode_vec(&content.n)
            .map_err(|_| {
                FastCryptoError::GeneralError("Invalid Base64 encoded jwk modulus".to_string())
            })
            .unwrap();

        // Benchmark the `as_arkworks` function called by `verify_zk_login_v1`.
        let input_clone = input.clone();
        c.bench_function("verify_zk_login/as_arkworks", move |b| {
            b.iter(|| input_clone.get_proof_v1().unwrap())
        });

        // Benchmark `calculate_all_inputs_hash_v1` with a warm modulus-hash cache.
        let eph_pubkey_clone = eph_pubkey.clone();
        let input_clone = input.clone();
        let modulus_clone = modulus.clone();
        c.bench_function("verify_zk_login/calculate_all_inputs_hash/warm", move |b| {
            b.iter(|| {
                input_clone
                    .calculate_all_inputs_hash_v1(&eph_pubkey_clone, &modulus_clone, max_epoch)
                    .unwrap()
            });
        });

        // Benchmark `calculate_all_inputs_hash_v1` without cache so modulus-hash is computed every time.
        let eph_pubkey_clone = eph_pubkey.clone();
        let input_clone = input.clone();
        let modulus_clone = modulus.clone();
        c.bench_function("verify_zk_login/calculate_all_inputs_hash/cold", move |b| {
            b.iter_batched(
                clear_cache_for_testing,
                |_| {
                    input_clone
                        .calculate_all_inputs_hash_v1(&eph_pubkey_clone, &modulus_clone, max_epoch)
                        .unwrap()
                },
                BatchSize::PerIteration,
            )
        });
        let input_hashes = input
            .calculate_all_inputs_hash_v1(&eph_pubkey, &modulus, max_epoch)
            .unwrap();

        // Benchmark the `verify_zk_login_proof_with_fixed_vk` function called by `verify_zk_login_v1`.
        let proof = input.get_proof_v1().unwrap();
        c.bench_function(
            "verify_zk_login/verify_zk_login_proof_with_fixed_vk",
            move |b| {
                b.iter(|| {
                    fastcrypto_zkp::bn254::zk_login_api::verify_zk_login_proof_with_fixed_vk(
                        &ZkLoginEnv::Test,
                        &proof,
                        &[input_hashes],
                        CircuitVersion::V1,
                    )
                })
            },
        );

        // Benchmark the entire `verify_zk_login_v1` function with cache hit.
        let input_warm = input.clone();
        let eph_warm = eph_pubkey.clone();
        let map_warm = map.clone();
        c.bench_function("verify_zk_login/warm", move |b| {
            b.iter(|| {
                fastcrypto_zkp::bn254::zk_login_api::verify_zk_login_v1(
                    &input_warm,
                    max_epoch,
                    &eph_warm,
                    &map_warm,
                    &ZkLoginEnv::Test,
                )
            })
        });

        // Benchmark `verify_zk_login_v1` without cache.
        c.bench_function("verify_zk_login/cold", move |b| {
            b.iter_batched(
                clear_cache_for_testing,
                |_| {
                    fastcrypto_zkp::bn254::zk_login_api::verify_zk_login_v1(
                        &input,
                        max_epoch,
                        &eph_pubkey,
                        &map,
                        &ZkLoginEnv::Test,
                    )
                },
                BatchSize::PerIteration,
            )
        });
    }

    /// Compare the two ways to decode a V2 proof into arkworks points.
    /// The decimal path checks the points during `as_arkworks`.
    /// The compressed path does no subgroup check. Verification does that check.
    fn decode_v2_proof(c: &mut Criterion) {
        // The proof from the dev V2 prover response in the unit tests.
        let decimal: ZkLoginProof = serde_json::from_str(r#"{"a":["3672349573138177599136904591772136128615295541414131525892912980311258613017","5467361857313536954177754187819314022656953804432145065103436331598939779249","1"],"b":[["3621969240695771382761921829801197197415465177139332043220269132643989232448","5424528374566235872088110579249089143759049625077902960702667499406875490381"],["6994112895913652805541628232059927104007885466568574872314282220414329649022","12013973278309517198105543956882880226502234878355137608655172590538533080238"],["1","0"]],"c":["6723038257690032669372610946335699590412556043141499607227581732061744475653","18277134152597580402304962298141919281459611366933030893849925862357869941859","1"]}"#).unwrap();
        let decimal_bcs = bcs::to_bytes(&decimal).unwrap();
        let mut bytes = [0u8; ZkLoginProofV2::BYTE_LENGTH];
        bytes[0] = ZkLoginProofScheme::Groth16Bn254 as u8;
        decimal
            .as_arkworks()
            .unwrap()
            .serialize_compressed(&mut bytes[1..])
            .unwrap();
        let compressed = ZkLoginProofV2::from_bytes(&bytes).unwrap();
        let compressed_bcs = bcs::to_bytes(&compressed).unwrap();
        println!(
            "V2 proof BCS size: decimal {} bytes, compressed {} bytes",
            decimal_bcs.len(),
            compressed_bcs.len()
        );

        c.bench_function("decode_v2_proof/decimal", move |b| {
            b.iter(|| {
                bcs::from_bytes::<ZkLoginProof>(&decimal_bcs)
                    .unwrap()
                    .as_arkworks()
                    .unwrap()
            })
        });
        c.bench_function("decode_v2_proof/compressed", move |b| {
            b.iter(|| bcs::from_bytes::<ZkLoginProofV2>(&compressed_bcs).unwrap())
        });
    }

    /// Benchmark `verify_versioned_zk_login` (V2) end-to-end with a 2048-bit RSA key.
    fn verify_zk_login_v2(c: &mut Criterion) {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../src/bn254/unit_tests/zklogin_v2_proof_2048.json"
        ))
        .unwrap();
        let iss = fixture["issuer"].as_str().unwrap().to_string();
        let kid = fixture["jwk"]["kid"].as_str().unwrap().to_string();
        let jwk: JWK = serde_json::from_value(fixture["jwk"].clone()).unwrap();
        let mut map = ImHashMap::new();
        map.insert(JwkId::new(iss, kid), jwk);

        let inputs = VersionedZkLoginInputs::V2(
            serde_json::from_value(fixture["response"].clone()).unwrap(),
        );
        let max_epoch = fixture["maxEpoch"].as_u64().unwrap();
        let eph_pubkey = Base64::decode(fixture["ephemeralPublicKey"].as_str().unwrap()).unwrap();
        let eph_pubkey_hash = Blake2b256::digest(&eph_pubkey).digest;

        // Sanity check that the fixture verifies before benchmarking.
        verify_versioned_zk_login(
            &inputs,
            max_epoch,
            &eph_pubkey_hash,
            &map,
            &ZkLoginEnv::Test,
        )
        .unwrap();

        c.bench_function("verify_zk_login_v2/verify", move |b| {
            b.iter(|| {
                verify_versioned_zk_login(
                    &inputs,
                    max_epoch,
                    &eph_pubkey_hash,
                    &map,
                    &ZkLoginEnv::Test,
                )
                .unwrap()
            })
        });
    }

    criterion_group! {
        name = zklogin_benches;
        config = Criterion::default();
        targets = verify_zk_login_v1, verify_zk_login_v2, decode_v2_proof,
    }
}

criterion_main!(zklogin_benches::zklogin_benches,);
