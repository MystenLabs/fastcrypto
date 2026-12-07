// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
#[macro_use]
extern crate criterion;
extern crate rand;

mod mldsa44_benches {
    use super::*;
    use criterion::*;
    use fastcrypto::hash::{Blake2b256, HashFunction};
    use fastcrypto::traits::{KeyPair, Signer, ToFromBytes, VerifyingKey};
    use fastcrypto_pq::mldsa44::{
        MLDSA44KeyPair, MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA44Signature,
    };
    use rand::{prelude::ThreadRng, thread_rng};

    fn sign(c: &mut Criterion) {
        // Sign a 32-byte digest: Sui signs the Blake2b intent digest, not the transaction.
        let msg = Blake2b256::digest(b"Hello, world!").to_vec();
        let mut csprng: ThreadRng = thread_rng();
        let keypair = MLDSA44KeyPair::generate(&mut csprng);

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Sign");
        group.bench_function("MLDSA44", move |b| b.iter(|| keypair.sign(&msg)));
    }

    fn verify(c: &mut Criterion) {
        let msg = Blake2b256::digest(b"Hello, world!").to_vec();
        let mut csprng: ThreadRng = thread_rng();
        let keypair = MLDSA44KeyPair::generate(&mut csprng);
        let public_key = keypair.public().clone();
        let signature = keypair.sign(&msg);
        // Fail on a broken fixture rather than time a rejection.
        public_key.verify(&msg, &signature).unwrap();

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Verify");
        group.bench_function("MLDSA44", move |b| {
            b.iter(|| public_key.verify(&msg, &signature))
        });
    }

    fn key_generation(c: &mut Criterion) {
        let mut csprng: ThreadRng = thread_rng();
        let mut group: BenchmarkGroup<_> = c.benchmark_group("Key generation");
        group.bench_function("MLDSA44", move |b| {
            b.iter(|| MLDSA44KeyPair::generate(&mut csprng))
        });

        // Parsing a private key only stores the 32-byte seed: the seed expands when we derive the
        // public key or build the keypair.
        let mut csprng2: ThreadRng = thread_rng();
        let seed = MLDSA44KeyPair::generate(&mut csprng2).as_ref().to_vec();
        group.bench_function("MLDSA44 private key from bytes", move |b| {
            b.iter(|| MLDSA44PrivateKey::from_bytes(&seed).unwrap())
        });
    }

    fn serde(c: &mut Criterion) {
        let mut csprng: ThreadRng = thread_rng();
        let keypair = MLDSA44KeyPair::generate(&mut csprng);
        let msg = Blake2b256::digest(b"Hello, world!").to_vec();
        let signature = keypair.sign(&msg);
        let public = keypair.public().clone();

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Serde");
        let pk_bytes = bincode::serialize(&public).unwrap();
        let sig_bytes = bincode::serialize(&signature).unwrap();
        let kp_bytes = bincode::serialize(&keypair).unwrap();
        group.bench_function("MLDSA44 public key serialize", |b| {
            b.iter(|| bincode::serialize(&public).unwrap())
        });
        group.bench_function("MLDSA44 public key deserialize", |b| {
            b.iter(|| bincode::deserialize::<MLDSA44PublicKey>(&pk_bytes).unwrap())
        });
        group.bench_function("MLDSA44 signature serialize", |b| {
            b.iter(|| bincode::serialize(&signature).unwrap())
        });
        group.bench_function("MLDSA44 signature deserialize", |b| {
            b.iter(|| bincode::deserialize::<MLDSA44Signature>(&sig_bytes).unwrap())
        });
        // Deserializing a key pair is a seed expansion, so this one is not free.
        group.bench_function("MLDSA44 keypair deserialize", |b| {
            b.iter(|| bincode::deserialize::<MLDSA44KeyPair>(&kp_bytes).unwrap())
        });
        group.finish();
    }

    criterion_group! {
        name = mldsa44_benches;
        config = Criterion::default().sample_size(20);
        targets =
            sign,
            verify,
            key_generation,
            serde,
    }
}

criterion_main!(mldsa44_benches::mldsa44_benches,);
