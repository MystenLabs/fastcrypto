// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
#[macro_use]
extern crate criterion;
extern crate rand;

mod wots_c_benches {
    use super::*;
    use criterion::*;
    use fastcrypto::hash::{Digest, HashFunction, Sha512};
    use fastcrypto::traits::ToFromBytes;
    use fastcrypto_pq::wots_c::{
        WotsCKeyAddress, WotsCPublicSeed, WotsCSecretSeed, WOTS_C_DIGEST_LENGTH, WOTS_C_SEED_LENGTH,
    };
    use rand::thread_rng;

    const KEY: WotsCKeyAddress = WotsCKeyAddress {
        start: 1000,
        index: 5,
    };

    fn public_seed() -> WotsCPublicSeed {
        WotsCPublicSeed::from_bytes(&[7u8; WOTS_C_SEED_LENGTH]).unwrap()
    }

    fn digests(count: u64) -> Vec<Digest<WOTS_C_DIGEST_LENGTH>> {
        (0..count)
            .map(|i| Sha512::digest(i.to_be_bytes()))
            .collect()
    }

    fn sign(c: &mut Criterion) {
        let public_seed = public_seed();
        let secret_seed = WotsCSecretSeed::generate(&mut thread_rng());
        // The number of digests a signer tries depends on the digest, so one digest would time
        // its own luck. Cycling through many makes this the mean over digests.
        let digests = digests(1024);
        let mut next = digests.iter().cycle();

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Sign");
        group.bench_function("WOTS+C", move |b| {
            b.iter(|| secret_seed.sign(&public_seed, KEY, next.next().unwrap()))
        });
    }

    fn verify(c: &mut Criterion) {
        let public_seed = public_seed();
        let secret_seed = WotsCSecretSeed::generate(&mut thread_rng());
        let public_key = secret_seed.public_key(&public_seed, KEY);
        let digest = Sha512::digest(b"Hello, world!");
        let signature = secret_seed.sign(&public_seed, KEY, &digest);

        // Every signature takes the same 328 chain steps, so one is enough here.
        let mut group: BenchmarkGroup<_> = c.benchmark_group("Verify");
        group.bench_function("WOTS+C", move |b| {
            b.iter(|| public_key.verify(&public_seed, KEY, &digest, &signature))
        });
    }

    fn key_generation(c: &mut Criterion) {
        let public_seed = public_seed();
        let secret_seed = WotsCSecretSeed::generate(&mut thread_rng());

        let mut group: BenchmarkGroup<_> = c.benchmark_group("Key generation");
        group.bench_function("WOTS+C public key", move |b| {
            b.iter(|| secret_seed.public_key(&public_seed, KEY))
        });
    }

    criterion_group! {
        name = wots_c_benches;
        config = Criterion::default().sample_size(20);
        targets =
            sign,
            verify,
            key_generation,
    }
}

criterion_main!(wots_c_benches::wots_c_benches,);
