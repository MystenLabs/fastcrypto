// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Implementation of a verifier following RSASSA-PKCS1-v1_5 using SHA-256 (see <https://datatracker.ietf.org/doc/rfc3447/>).

use crate::error::{FastCryptoError, FastCryptoResult};
use crate::hash::{HashFunction, Sha256};
pub use base64ct::{Base64UrlUnpadded, Encoding};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::Signature as ExternalSignature;
use rsa::traits::SignatureScheme;
use rsa::Pkcs1v15Sign;
use rsa::{BigUint, RsaPublicKey as ExternalPublicKey};
use signature::SignatureEncoding;

/// The largest modulus that `RSAPublicKey::from_raw_components` accepts, in bits.
/// OIDC providers may move to keys larger than the 4096-bit default of the `rsa` crate.
pub const MAX_RSA_MODULUS_BITS: usize = 8192;

#[derive(Clone)]
pub struct RSAPublicKey(pub ExternalPublicKey);

#[derive(Clone, PartialEq, Eq)]
pub struct RSASignature(pub ExternalSignature);

impl RSAPublicKey {
    /// Parse an `RSAPublicKey` from an ASN.1 DER (Distinguished Encoding Rules) PKCS #1 encoding.
    pub fn from_der(der: &[u8]) -> FastCryptoResult<Self> {
        Ok(RSAPublicKey(
            rsa::RsaPublicKey::from_pkcs1_der(der).map_err(|_| FastCryptoError::InvalidInput)?,
        ))
    }

    /// Parse an `RSAPublicKey` from its components, eg. the modulus (n) and the exponent (e) from a binary big-endian representation.
    /// The modulus can have at most `MAX_RSA_MODULUS_BITS` bits.
    pub fn from_raw_components(modulus: &[u8], exponent: &[u8]) -> FastCryptoResult<Self> {
        // The Base64 encodings in a JSON Web Key is big-endian encoded (see RFC 7517 and 7518), so we expect the same here.
        Ok(RSAPublicKey(
            rsa::RsaPublicKey::new_with_max_size(
                BigUint::from_bytes_be(modulus),
                BigUint::from_bytes_be(exponent),
                MAX_RSA_MODULUS_BITS,
            )
            .map_err(|_| FastCryptoError::InvalidInput)?,
        ))
    }

    /// Verify a signed message. The verification uses SHA-256 for hashing.
    pub fn verify(&self, msg: &[u8], signature: &RSASignature) -> FastCryptoResult<()> {
        self.verify_prehash(&Sha256::digest(msg).digest, signature)
    }

    /// Verify a signed message. The message, `hashed`, must be the output of a cryptographic hash function.
    pub fn verify_prehash(&self, hashed: &[u8], signature: &RSASignature) -> FastCryptoResult<()> {
        Pkcs1v15Sign::new::<sha2::Sha256>()
            .verify(&self.0, hashed, &signature.0.to_bytes())
            .map_err(|_| FastCryptoError::InvalidSignature)
    }
}

impl RSASignature {
    /// Parse signature from binary representation according to <https://datatracker.ietf.org/doc/html/rfc8017#section-8.2>.
    pub fn from_bytes(bytes: &[u8]) -> FastCryptoResult<Self> {
        Ok(Self(
            ExternalSignature::try_from(bytes).map_err(|_| FastCryptoError::InvalidInput)?,
        ))
    }
}

#[cfg(test)]
mod test {
    use crate::hash::{HashFunction, Sha256};
    use crate::rsa::{Base64UrlUnpadded, Encoding};
    use crate::rsa::{RSAPublicKey, RSASignature};

    #[test]
    fn jwt_test() {
        // Test vector from with RFC 7515 section A.2.1.
        let n_base64 = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";
        let n_bytes = Base64UrlUnpadded::decode_vec(n_base64).unwrap();

        let e_base64 = "AQAB";
        let e_bytes = Base64UrlUnpadded::decode_vec(e_base64).unwrap();

        let pk = RSAPublicKey::from_raw_components(&n_bytes, &e_bytes).unwrap();

        let msg = b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let digest = Sha256::digest(msg).digest;

        let signature_base64 = "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";
        let signature_bytes = Base64UrlUnpadded::decode_vec(signature_base64).unwrap();
        let signature = RSASignature::from_bytes(&signature_bytes).unwrap();

        // Valid signature
        assert!(pk.verify_prehash(&digest, &signature).is_ok());
        assert!(pk.verify(msg, &signature).is_ok());

        // Invalid digest
        let mut other_digest = digest;
        other_digest[0] += 1;
        assert!(pk.verify_prehash(&other_digest, &signature).is_err());

        // Invalid message
        let mut other_msg = *msg;
        other_msg[0] += 1;
        assert!(pk.verify(&other_msg, &signature).is_err());

        // Invalid signature
        let mut other_signature_bytes = signature_bytes;
        other_signature_bytes[7] += 1;
        let other_signature = RSASignature::from_bytes(&other_signature_bytes).unwrap();
        assert!(pk.verify_prehash(&other_digest, &signature).is_err());
        assert!(pk.verify(msg, &other_signature).is_err());
    }

    #[test]
    fn jwt_8192_bit_key_test() {
        // A JWT signed with an insecure 8192-bit dev key. It is the "maximum sizes" login case of
        // test/vectors/v2.json on the v2-main branch of MystenLabs/zklogin-circuits.
        let n_base64 = "vlARdyvoEBWni_kbONBt9UR7HhCSV8zyx-mCraU1MzN0LY_YW_AibuEalBz-NOEnGfECyOQvg7McEvHnQfKbIughy4i_E_Ivzu6N82SIEMNiOMdxw3VfqmQvv6zQgwMYQUBoh5viXOwWOLb3VTwH3DuYli5h7dxGzrQ3EqXGHN_stpkep0dKrMXTKIOaJhKknkFCzNTZlPfoJXAEnedYfS85e74j25g6B23rC3RdwhzX1M98QYGkHAhexNRx7CZBkNUF-7WocU8xN2iUzbVnwR_i7LhOjQkqzI_mXLS0rQ5KTCkUP51douR9BLQ3LUIkI8tuaFpypBmLTGjf5kad5xcfeQoyGppbjIYY9WGit7yV-2GZCpsEiIl89HIom6x3lMvIKJ3_vzUJFWHw1-jUHTD9lM1Sui-3f1w8flJFxNy6sbEgZhylRE1Po5VpDHRJSoI9gJbEfK5aXjPhXjbCfriGp5VYptjBfGfW29PcSToP5cr42sbkd1WSOlGyL9ppfRuXkIWxoYHnxEcn_aou93P_0SUiwat11KmzhgbVKF6HPoregWC7l5h_MEuINasGedhGkpmYLmlciCgYHe0mTKkfb_-tbh8a9_OCYp6zsnwsriqGRoSGOk3APPxmXTYChted6LtJ5RrypBhrSRpSJgofny5MNVYT3Xnt1KhQpQJSOb-66I2pZJQKSL4Y7_OkVzpx3g7LD28t80Nk_NJCB6uhMmnSEkGbdz8Q9YjZm-Yss9Vikkm-u0JMDilNLHE6uyEhSq2Y2miw_DZh5Xs8t1taL63fN1FkWj3G-KqZvH5TjoBkqMgPZvki761CqxhhGZVveCBPW3RmsSNyHVi-BsOBMmDPyPgnWIGKgcNS4pOUtJRhbzXyhdHU9bNIUgPFIavTi5gpF-z9oT-D3FpTbSEWnC46tZZLikbwMEHyb2jQROXSSvOroim0fU5m5P9AF2v_BvPQ_eMaw2IHc8CsQ7au4RTahCh6qrCc4wcqTYlTJv47Qv-b_tv-f32jwsknSXSh7qmsJ35uoEVgtO_diIzlLBj3919OSwTSUbbbvZ0XuxqPHGa7Kctd_fNGWnzCi1X5awhnKmNfwU0lrfL688Z0rtN9TbWDSzdhuJCaPXZAIoAuPeeZk6-nXCvf03Hv634PQAPkqQMtSXjxwF1gKpuHLosMqpY2_bL6jMO602MBsfWnYqvMD4i-Maa0dxO_Vzn4-GDwNkSBS_qwai3N7ITagupuV7u0YNyBsktK_0L-SIk1I7palA1bA-wmO1qJKEyOWjgYfTysdt0L_2zxsMQCl_2fOjq0Jt_d7LoXDeAGFqdn_aHQUVgK7wXljR7Pm5i9xhLkXvKnanyYxwEO3Q";
        let n_bytes = Base64UrlUnpadded::decode_vec(n_base64).unwrap();
        assert_eq!(n_bytes.len() * 8, 8192);
        let e_bytes = Base64UrlUnpadded::decode_vec("AQAB").unwrap();
        let pk = RSAPublicKey::from_raw_components(&n_bytes, &e_bytes).unwrap();

        let msg = b"eyJhbGciOiJSUzI1NiIsImtpZCI6Imtra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2trayIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWkiLCJhdWQiOiJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYSIsInN1YiI6InZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2Iiwibm9uY2UiOiJXaTc0aHQ4d1F3MXBKd2RTZ0NoM3A5aTdEWjAiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMCwicGFkIjoicHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHAifQ";
        let signature_base64 = "KXShFy7QRiBr8hz5syeeLiInnii1Y25ElFHeP9KHAnAgahjeU1nnCqcuYCtWXbDdgLbmzFnnDnn3fhspSFgQb6W37Ko-CYPBQv8eGvGgZ0yT47FUo3RaNZ0U6Oixec6RMARhawhWdj9pVjGJ27dllln-mtxfU0Yw-XbPlnFb4OXtIecL9C38e9kvXr751_GBKhTXof9fn1tVtFw2NiM6gGcwCZe2tXNyBeKyGOrLlkv51a4hSOt8i4RJwDXn6hXeu4lPjCiLf1t9huGg5u5JfYWpMOdcF7dkSLhda6xg7n0ta8n4kOb3KVaXjJXUsyHnGJX1qh_f99LkHnocjMLyulrjbscvw4pnPscVOqRx0DyJMbomvllKqjeQf2z3Snu3MSijlbdbMdDZR57YKmpICwMUDBexLE6vQFu3JWLJAv2zIcJmHFDka-VshzCr1nWtINYaSOIgTDCr04bjZIzCijAzwFNDLRI68a8-4bdEg2G-4Yklrsqmqub2_ro4Q6LUY6YI3csVMHi8NDRtaO4tDEWnDL-7yCK8o4i2ga2mus_RDEI4jIdwO64LeVDhcDQVuSAJIXcRBRkLDJRFrRAvmBSzzPkGfRnb7amNvsBpL7ZyoFcBYMp-jL3kjeDxfEELytubITvCj_90LEaEQc81xEqn_PHOUHIw83_wXrGLx8bSkjLAs6ojbSWdazanLFrs4swY48jdBpVBcSqEJ0bBgozaPYaeutzwPCEJ6bIbCg7-S8NjKlhJEocLtH-2rMroYARXlODq0U3XTf4QppQXF_0MIikP4dpIECQZTfD4HlaPcKN-6h8F9IKtAlpgMGNPekwKXHQBujI_esycpBuPG3dw8o5zIdr7TQpX7zOMoQY4StZDz1ULmfMVCxN0b5Oet_Io_ek7EngkSoawo0TsoesSY2DLe5Nl6dwSwg_kEo8MrrvkZ7pmyGijWiuIueyFteEPcpH9C1hq53UpO7iQwskrdBAnCp1uJtlFVC4-EY6HPgbCHl79m0n3Wy7nutJDgoUDxAd5CqkbE9MEobOeVPBlPNfekD0ya6LuMXF1QDEDetlcaoLCEl9I9rtoFGIQ4x5cujsrZwPoK1RAB1Gdrw8_OEfpQSibGtq7MO6iDElK1z-jjhnl2-eEQT0n6K59_h_Wn9hi288bnCyMAEwJ3ARoDuy_sO2Egs8dEm_cIdeH594aAOIsgf5K5DNIHjrk2-aJB2KyVhOzL3dDXjiCyeqXtypLW7Yd4Cr2x5uly29uvsilIh9ZDcBSjRJl3up6Niz-bMitnZxPSOvAxiL7xtFDoo3bQU6GBuxZyYx1TLQqPHkQmmnJkfO5P4dQ-Qhr2npg3SLa199ZkzOMHNE56g";
        let signature_bytes = Base64UrlUnpadded::decode_vec(signature_base64).unwrap();
        let signature = RSASignature::from_bytes(&signature_bytes).unwrap();
        assert!(pk.verify(msg, &signature).is_ok());

        // Invalid message
        let mut other_msg = *msg;
        other_msg[0] += 1;
        assert!(pk.verify(&other_msg, &signature).is_err());
    }

    #[test]
    fn modulus_size_limit_test() {
        let e_bytes = [1, 0, 1];
        // Returns an odd modulus with exactly `bits` bits.
        let modulus = |bits: usize| {
            let mut n = vec![0u8; bits / 8];
            n[0] = 0x80;
            n[bits / 8 - 1] |= 1;
            n
        };
        assert!(RSAPublicKey::from_raw_components(&modulus(4096), &e_bytes).is_ok());
        assert!(RSAPublicKey::from_raw_components(&modulus(8192), &e_bytes).is_ok());
        assert!(RSAPublicKey::from_raw_components(&modulus(8200), &e_bytes).is_err());
    }
}
