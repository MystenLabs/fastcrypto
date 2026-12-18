// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::str::FromStr;

use ark_snark::SNARK;

use super::zk_login::{JwkId, VersionedZkLoginInputs, ZkLoginInputs, JWK};
use crate::bn254::utils::{gen_address_seed_with_salt_hash, get_zk_login_address};
use crate::zk_login_utils::{
    g1_affine_from_str_projective, g2_affine_from_str_projective, Bn254FqElement, Bn254FrElement,
};
pub use ark_bn254::{Bn254, Fr as Bn254Fr};
pub use ark_ff::ToConstraintField;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
pub use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use fastcrypto::error::{FastCryptoError, FastCryptoResult};
use imbl::hashmap::HashMap as ImHashMap;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};

/// Enum to specify the environment to use for verifying keys.
#[derive(Serialize, Clone, Deserialize, Debug, Eq, PartialEq, Copy, Default)]
pub enum ZkLoginEnv {
    /// Use the secure global verifying key derived from ceremony.
    #[default]
    Prod,
    /// Use the insecure global verifying key.
    Test,
}

/// Corresponding to proofs generated from prover (prod). Produced from ceremony. Secure to use for mainnet and testnet.
static GLOBAL_VERIFYING_KEY: Lazy<PreparedVerifyingKey<Bn254>> = Lazy::new(global_pvk);

/// Corresponding to proofs generated from prover-dev. Used in devnet or other envs.
static INSECURE_VERIFYING_KEY: Lazy<PreparedVerifyingKey<Bn254>> = Lazy::new(insecure_pvk);

/// V2 verifying key produced from ceremony. Secure to use for mainnet and testnet.
static GLOBAL_VERIFYING_KEY_V2: Lazy<PreparedVerifyingKey<Bn254>> = Lazy::new(global_pvk_v2);

/// V2 verifying key for test environments.
static INSECURE_VERIFYING_KEY_V2: Lazy<PreparedVerifyingKey<Bn254>> = Lazy::new(insecure_pvk_v2);

/// Load a fixed verifying key from zkLogin.vkey output. This is based on a local setup and should not use in production.
fn insecure_pvk() -> PreparedVerifyingKey<Bn254> {
    // Convert the Circom G1/G2/GT to arkworks G1/G2/GT
    let vk_alpha_1 = g1_affine_from_str_projective(&vec![
        Bn254FqElement::from_str(
            "20491192805390485299153009773594534940189261866228447918068658471970481763042",
        )
        .unwrap(),
        Bn254FqElement::from_str(
            "9383485363053290200918347156157836566562967994039712273449902621266178545958",
        )
        .unwrap(),
        Bn254FqElement::from_str("1").unwrap(),
    ])
    .unwrap();
    let vk_beta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "6375614351688725206403948262868962793625744043794305715222011528459656738731",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4252822878758300859123897981450591353533073413197771768651442665752259397132",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "10505242626370262277552901082094356697409835680220590971873171140371331206856",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "21847035105528745403288232691147584728191162732299865338377159692350059136679",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_gamma_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4082367875863433681332203403145435568316851327593401208105741076214120093531",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_delta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4082367875863433681332203403145435568316851327593401208105741076214120093531",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();

    // Create a vector of G1Affine elements from the IC
    let mut vk_gamma_abc_g1 = Vec::new();
    for e in [
        vec![
            Bn254FqElement::from_str(
                "20701306374481714853949730154526815782802808896228594855451770849676897643964",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "2766989084754673216772682210231588284954002353414778477810174100808747060165",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "501195541410525737371980194958674422793469475773065719916327137354779402600",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "13527631693157515024233848630878973193664410306029731429350155106228769355415",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
    ] {
        let g1 = g1_affine_from_str_projective(&e).unwrap();
        vk_gamma_abc_g1.push(g1);
    }

    let vk = VerifyingKey {
        alpha_g1: vk_alpha_1,
        beta_g2: vk_beta_2,
        gamma_g2: vk_gamma_2,
        delta_g2: vk_delta_2,
        gamma_abc_g1: vk_gamma_abc_g1,
    };

    // Convert the verifying key into the prepared form.
    PreparedVerifyingKey::from(vk)
}

/// Load a fixed verifying key from zkLogin.vkey output. This is based on a local setup and should not use in production.
fn global_pvk() -> PreparedVerifyingKey<Bn254> {
    // Convert the Circom G1/G2/GT to arkworks G1/G2/GT
    let vk_alpha_1 = g1_affine_from_str_projective(&vec![
        Bn254FqElement::from_str(
            "21529901943976716921335152104180790524318946701278905588288070441048877064089",
        )
        .unwrap(),
        Bn254FqElement::from_str(
            "7775817982019986089115946956794180159548389285968353014325286374017358010641",
        )
        .unwrap(),
        Bn254FqElement::from_str("1").unwrap(),
    ])
    .unwrap();
    let vk_beta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "6600437987682835329040464538375790690815756241121776438004683031791078085074",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "16207344858883952201936462217289725998755030546200154201671892670464461194903",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "17943105074568074607580970189766801116106680981075272363121544016828311544390",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "18339640667362802607939727433487930605412455701857832124655129852540230493587",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_gamma_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4082367875863433681332203403145435568316851327593401208105741076214120093531",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_delta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "19260309516619721648285279557078789954438346514188902804737557357941293711874",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "2480422554560175324649200374556411861037961022026590718777465211464278308900",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "14489104692423540990601374549557603533921811847080812036788172274404299703364",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "12564378633583954025611992187142343628816140907276948128970903673042690269191",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();

    // Create a vector of G1Affine elements from the IC
    let mut vk_gamma_abc_g1 = Vec::new();
    for e in [
        vec![
            Bn254FqElement::from_str(
                "1607694606386445293170795095076356565829000940041894770459712091642365695804",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "18066827569413962196795937356879694709963206118612267170825707780758040578649",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "20653794344898475822834426774542692225449366952113790098812854265588083247207",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "3296759704176575765409730962060698204792513807296274014163938591826372646699",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
    ] {
        let g1 = g1_affine_from_str_projective(&e).unwrap();
        vk_gamma_abc_g1.push(g1);
    }

    let vk = VerifyingKey {
        alpha_g1: vk_alpha_1,
        beta_g2: vk_beta_2,
        gamma_g2: vk_gamma_2,
        delta_g2: vk_delta_2,
        gamma_abc_g1: vk_gamma_abc_g1,
    };

    // Convert the verifying key into the prepared form.
    PreparedVerifyingKey::from(vk)
}

/// Load the V2 production verifying key from `binaries/prod/v2/zkLogin.vkey` in
/// `MystenLabs/zklogin-circuits` at `1a3c3672`.
fn global_pvk_v2() -> PreparedVerifyingKey<Bn254> {
    // Convert the Circom G1/G2/GT to arkworks G1/G2/GT
    let vk_alpha_1 = g1_affine_from_str_projective(&vec![
        Bn254FqElement::from_str(
            "14032698080097356607422598405685095634801862637622836217980596333445708045456",
        )
        .unwrap(),
        Bn254FqElement::from_str(
            "6546149138077240592388503076513762520678104224161290363273770031374315024795",
        )
        .unwrap(),
        Bn254FqElement::from_str("1").unwrap(),
    ])
    .unwrap();
    let vk_beta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "16900624493650185172610667488676451414499474703243683745073873989618765147095",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "1708220563857759756786186190600297623871868293686824918934736065755332333695",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "8967458813288509518570007981732918222091081790382629525095251632339680261725",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "20959708962295256097766648625866308919727417374145274487653174699538027076091",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_gamma_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4082367875863433681332203403145435568316851327593401208105741076214120093531",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_delta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "1143663938451628348306498506340900203477930394817403086543900506471788650263",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "7964588780498754852380174681691759950606656144267769112359426974252101905680",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "4347637981626923182737300258358320941720847386778983683295268222036806455046",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "14544045703264110021756116040165201398594414778570877784885131607306728505596",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();

    // Create a vector of G1Affine elements from the IC
    let mut vk_gamma_abc_g1 = Vec::new();
    for e in [
        vec![
            Bn254FqElement::from_str(
                "21302313359837221443981539836072701451740227300838700879712536464475411989014",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "21878238618222908306165717767643340701380333079801273890876969504241451220070",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "5097569736697525343786062493376173135921372304573505054730829714247148498133",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "17809979685775863698051141615019077644309234965757532422623540531404175573242",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
    ] {
        let g1 = g1_affine_from_str_projective(&e).unwrap();
        vk_gamma_abc_g1.push(g1);
    }

    let vk = VerifyingKey {
        alpha_g1: vk_alpha_1,
        beta_g2: vk_beta_2,
        gamma_g2: vk_gamma_2,
        delta_g2: vk_delta_2,
        gamma_abc_g1: vk_gamma_abc_g1,
    };

    // Convert the verifying key into the prepared form.
    PreparedVerifyingKey::from(vk)
}

/// Load the V2 development verifying key from `zkLogin.vkey` at `0702bf6`.
fn insecure_pvk_v2() -> PreparedVerifyingKey<Bn254> {
    // Convert the Circom G1/G2/GT to arkworks G1/G2/GT
    let vk_alpha_1 = g1_affine_from_str_projective(&vec![
        Bn254FqElement::from_str(
            "20491192805390485299153009773594534940189261866228447918068658471970481763042",
        )
        .unwrap(),
        Bn254FqElement::from_str(
            "9383485363053290200918347156157836566562967994039712273449902621266178545958",
        )
        .unwrap(),
        Bn254FqElement::from_str("1").unwrap(),
    ])
    .unwrap();
    let vk_beta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "6375614351688725206403948262868962793625744043794305715222011528459656738731",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4252822878758300859123897981450591353533073413197771768651442665752259397132",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "10505242626370262277552901082094356697409835680220590971873171140371331206856",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "21847035105528745403288232691147584728191162732299865338377159692350059136679",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_gamma_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4082367875863433681332203403145435568316851327593401208105741076214120093531",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();
    let vk_delta_2 = g2_affine_from_str_projective(&vec![
        vec![
            Bn254FqElement::from_str(
                "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "4082367875863433681332203403145435568316851327593401208105741076214120093531",
            )
            .unwrap(),
        ],
        vec![
            Bn254FqElement::from_str("1").unwrap(),
            Bn254FqElement::from_str("0").unwrap(),
        ],
    ])
    .unwrap();

    // Create a vector of G1Affine elements from the IC
    let mut vk_gamma_abc_g1 = Vec::new();
    for e in [
        vec![
            Bn254FqElement::from_str(
                "2604693091120928089668503265725660484768315233480997420978812569800456259891",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "9707335097702507627712728353144376540022320592318742115867331717105682097097",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
        vec![
            Bn254FqElement::from_str(
                "10433718164938587218651880592661304784487303592249595403831730771819462482824",
            )
            .unwrap(),
            Bn254FqElement::from_str(
                "1715834194816720509279142787523453997023236975354296235952451750418070735468",
            )
            .unwrap(),
            Bn254FqElement::from_str("1").unwrap(),
        ],
    ] {
        let g1 = g1_affine_from_str_projective(&e).unwrap();
        vk_gamma_abc_g1.push(g1);
    }

    let vk = VerifyingKey {
        alpha_g1: vk_alpha_1,
        beta_g2: vk_beta_2,
        gamma_g2: vk_gamma_2,
        delta_g2: vk_delta_2,
        gamma_abc_g1: vk_gamma_abc_g1,
    };

    // Convert the verifying key into the prepared form.
    PreparedVerifyingKey::from(vk)
}

/// Verify a zkLogin V1 proof.
pub fn verify_zk_login_v1(
    input: &ZkLoginInputs,
    max_epoch: u64,
    eph_pubkey_bytes: &[u8],
    all_jwk: &ImHashMap<JwkId, JWK>,
    env: &ZkLoginEnv,
) -> Result<(), FastCryptoError> {
    let jwk = find_jwk(all_jwk, input.get_iss(), input.get_kid())?;
    let proof = input.get_proof_v1()?;
    let modulus = jwk.decode_modulus()?;
    let all_inputs_hash =
        input.calculate_all_inputs_hash_v1(eph_pubkey_bytes, &modulus, max_epoch)?;
    match verify_zk_login_proof_with_fixed_vk(env, &proof, &[all_inputs_hash], CircuitVersion::V1) {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(FastCryptoError::GeneralError(
            "Groth16 proof verify failed".to_string(),
        )),
    }
}

/// Verify a versioned zkLogin proof.
///
/// Supply trusted issuer keys in `all_jwk`. Verify the ephemeral signature and compute
/// `eph_pubkey_hash` as BLAKE2b-256 over the scheme flag followed by the same public key bytes.
/// Check `max_epoch` against the current epoch. Derive the zkLogin address from the parsed
/// issuer and the 32-byte address seed, then compare it with the expected signer address.
pub fn verify_versioned_zk_login(
    inputs: &VersionedZkLoginInputs,
    max_epoch: u64,
    eph_pubkey_hash: &[u8; 32],
    all_jwk: &ImHashMap<JwkId, JWK>,
    env: &ZkLoginEnv,
) -> Result<(), FastCryptoError> {
    match inputs {
        VersionedZkLoginInputs::V2(inputs_v2) => {
            let (iss, kid) = inputs_v2.parse_iss_and_kid()?;
            let jwk = find_jwk(all_jwk, &iss, &kid)?;
            jwk.validate()?;

            let modulus = jwk.decode_modulus_v2()?;
            let all_inputs_hash =
                inputs_v2.calculate_all_inputs_hash(eph_pubkey_hash, &modulus, max_epoch)?;
            let proof = inputs_v2.get_proof()?;

            match verify_zk_login_proof_with_fixed_vk(
                env,
                proof,
                &[all_inputs_hash],
                CircuitVersion::V2,
            ) {
                Ok(true) => Ok(()),
                Ok(false) | Err(_) => Err(FastCryptoError::GeneralError(
                    "Groth16 proof verify failed".to_string(),
                )),
            }
        }
    }
}

/// Look up a trusted issuer key by issuer and JWT key ID.
fn find_jwk<'a>(
    all_jwk: &'a ImHashMap<JwkId, JWK>,
    iss: &str,
    kid: &str,
) -> Result<&'a JWK, FastCryptoError> {
    all_jwk
        .get(&JwkId::new(iss.to_string(), kid.to_string()))
        .ok_or_else(|| FastCryptoError::GeneralError(format!("JWK not found ({} - {})", iss, kid)))
}

/// Circuit version, which determines the layout of the `all_inputs_hash` public input.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum CircuitVersion {
    /// V1 circuit: the iss claim is folded in as its *base64* value and `index_mod_4` is folded
    /// into the hash. There is no `rsa_num_bits` field.
    V1,
    /// V2 circuit: SHA-256 hashes a fixed-width transcript containing the hash of the flagged
    /// ephemeral public key, address seed, max epoch, decoded extended issuer claim,
    /// base64-encoded header, and padded modulus.
    /// The low 253 digest bits form the public input. `rsa_num_bits` is not a public input because
    /// the circuit validates the modulus size internally.
    V2,
}

const V1_MAX_EXT_ISS_LEN: u16 = 165;
// V2 values must match circuits-v2/zkLogin.circom in zklogin-circuits.
// Source: MystenLabs/zklogin-circuits@0c3b6ec047e03624ca9e9cebfd86f35f02836130.
const V2_MAX_EXT_ISS_LEN: u16 = 174;
const V2_MAX_HEADER_LEN: u16 = 317;

impl CircuitVersion {
    /// Circuit-specific parameters (max field lengths) for this version.
    pub fn config(&self) -> CircuitConfig {
        match self {
            CircuitVersion::V1 => CircuitConfig {
                max_header_len_b64: 248,
                max_iss_len: 4 * (1 + V1_MAX_EXT_ISS_LEN / 3),
                max_rsa_bits: 2048,
            },
            CircuitVersion::V2 => CircuitConfig {
                max_header_len_b64: V2_MAX_HEADER_LEN,
                max_iss_len: V2_MAX_EXT_ISS_LEN,
                max_rsa_bits: 8192,
            },
        }
    }
}

/// Circuit-specific parameters, obtained via [CircuitVersion::config].
#[derive(Debug, Copy, Clone)]
pub struct CircuitConfig {
    /// Maximum header length in base64.
    pub max_header_len_b64: u16,
    /// Maximum length passed to the iss hash. For [CircuitVersion::V1] this is the base64 length
    /// of the iss claim; for [CircuitVersion::V2] it is the byte length of the *decoded* extended
    /// iss claim (the circuit's `maxExtIssLength`).
    pub max_iss_len: u16,
    /// Maximum RSA key size in bits. The modulus is padded to this size before hashing.
    pub max_rsa_bits: u16,
}

/// Verify a proof against its public inputs using the fixed verifying key.
pub fn verify_zk_login_proof_with_fixed_vk(
    usage: &ZkLoginEnv,
    proof: &Proof<Bn254>,
    public_inputs: &[Bn254Fr],
    version: CircuitVersion,
) -> Result<bool, FastCryptoError> {
    let vk = match (usage, version) {
        (ZkLoginEnv::Prod, CircuitVersion::V1) => &GLOBAL_VERIFYING_KEY,
        (ZkLoginEnv::Test, CircuitVersion::V1) => &INSECURE_VERIFYING_KEY,
        (ZkLoginEnv::Prod, CircuitVersion::V2) => &GLOBAL_VERIFYING_KEY_V2,
        (ZkLoginEnv::Test, CircuitVersion::V2) => &INSECURE_VERIFYING_KEY_V2,
    };

    Groth16::<Bn254>::verify_with_processed_vk(vk, public_inputs, proof)
        .map_err(|e| FastCryptoError::GeneralError(e.to_string()))
}

/// Verify that the given parameters (name, value, aud, iss and salt_hash) were used to generate the
/// given address.
pub fn verify_zk_login_id(
    address: &[u8],
    name: &str,
    value: &str,
    aud: &str,
    iss: &str,
    salt_hash: &str,
) -> FastCryptoResult<()> {
    let address_seed = gen_address_seed_with_salt_hash(salt_hash, name, value, aud)?;
    verify_zk_login_iss(address, &address_seed, iss)
}

/// Verify that the given parameters (address_seed and iss) were used to generate the given address.
pub fn verify_zk_login_iss(address: &[u8], address_seed: &str, iss: &str) -> FastCryptoResult<()> {
    let reconstructed_address =
        get_zk_login_address(&Bn254FrElement::from_str(address_seed)?, iss)?;
    match reconstructed_address == address {
        true => Ok(()),
        false => Err(FastCryptoError::InvalidProof),
    }
}
