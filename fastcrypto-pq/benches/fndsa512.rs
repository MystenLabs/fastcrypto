// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
#[macro_use]
extern crate criterion;
extern crate rand;

mod fndsa512_benches {
    use super::*;
    use criterion::*;
    use fastcrypto::hash::{Blake2b256, HashFunction};
    use fastcrypto::traits::{KeyPair, Signer, VerifyingKey};
    use fastcrypto_pq::fndsa512::{
        FNDSA512KeyPair, FNDSA512PooledSigner, FNDSA512PublicKey, FNDSA512Signature,
    };
    use rand::{prelude::ThreadRng, thread_rng};

    fn sign(c: &mut Criterion) {
        // Sign a 32-byte digest: Sui signs the Blake2b intent digest, not the transaction.
        let msg = Blake2b256::digest(b"Hello, world!").to_vec();
        let mut csprng: ThreadRng = thread_rng();
        let keypair = FNDSA512KeyPair::generate(&mut csprng);
        let pooled = FNDSA512PooledSigner::from(keypair.copy());

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Sign");
        group.bench_function("FNDSA512", |b| b.iter(|| keypair.sign(&msg)));
        group.bench_function("FNDSA512 pooled", |b| b.iter(|| pooled.sign(&msg)));
    }

    fn verify(c: &mut Criterion) {
        let msg = Blake2b256::digest(b"Hello, world!").to_vec();
        let mut csprng: ThreadRng = thread_rng();
        let keypair = FNDSA512KeyPair::generate(&mut csprng);
        let public_key = keypair.public().clone();
        let signature = keypair.sign(&msg);
        // Fail on a broken fixture rather than time a rejection.
        public_key.verify(&msg, &signature).unwrap();

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Verify");
        group.bench_function("FNDSA512", move |b| {
            b.iter(|| public_key.verify(&msg, &signature))
        });
    }

    fn key_generation(c: &mut Criterion) {
        let mut csprng: ThreadRng = thread_rng();
        let mut group: BenchmarkGroup<_> = c.benchmark_group("Key generation");
        group.bench_function("FNDSA512", move |b| {
            b.iter(|| FNDSA512KeyPair::generate(&mut csprng))
        });
    }

    fn serde(c: &mut Criterion) {
        let mut csprng: ThreadRng = thread_rng();
        let keypair = FNDSA512KeyPair::generate(&mut csprng);
        let msg = Blake2b256::digest(b"Hello, world!").to_vec();
        let signature = keypair.sign(&msg);
        let public = keypair.public().clone();

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Serde");
        let pk_bytes = bincode::serialize(&public).unwrap();
        let sig_bytes = bincode::serialize(&signature).unwrap();
        let kp_bytes = bincode::serialize(&keypair).unwrap();
        // Deserializing a public key decodes it, so verifying does not have to.
        group.bench_function("FNDSA512 public key deserialize", |b| {
            b.iter(|| bincode::deserialize::<FNDSA512PublicKey>(&pk_bytes).unwrap())
        });
        group.bench_function("FNDSA512 signature deserialize", |b| {
            b.iter(|| bincode::deserialize::<FNDSA512Signature>(&sig_bytes).unwrap())
        });
        // Deserializing a key pair decodes the private key twice: to validate it and to derive the
        // public key.
        group.bench_function("FNDSA512 keypair deserialize", |b| {
            b.iter(|| bincode::deserialize::<FNDSA512KeyPair>(&kp_bytes).unwrap())
        });
        group.finish();
    }

    criterion_group! {
        name = fndsa512_benches;
        config = Criterion::default().sample_size(20);
        targets =
            sign,
            verify,
            key_generation,
            serde,
    }
}

criterion_main!(fndsa512_benches::fndsa512_benches,);
