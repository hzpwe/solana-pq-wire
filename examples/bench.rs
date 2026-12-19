use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer, Verifier};
use fn_dsa::{
    signature_size, sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard,
    SigningKey, SigningKeyStandard, VerifyingKey, VerifyingKey512, DOMAIN_NONE, FN_DSA_LOGN_512,
    HASH_ID_RAW,
};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use solana_pq_wire::{
    decode_falcon512_sig, decode_mldsa44_sig, effective_interned_auth_bytes, encode_falcon512_sig,
    encode_mldsa44_sig, simulate_validator, DEFAULT_TX_MSG_BYTES, ED25519_AUTH_BYTES,
    FALCON512_PK_BYTES, FALCON512_SIG_BYTES, MLDSA44_PK_BYTES, MLDSA44_SIG_BYTES,
    SOLANA_SHRED_MTU,
};
use std::hint::black_box;
use std::time::Instant;

const NUM_SIGS: usize = 1000;

fn unpack_z_coeffs(z: &[u8]) -> [u32; 1024] {
    let mut coeffs = [0u32; 1024];
    for g in 0..256 {
        let b = &z[g * 9..(g + 1) * 9];
        coeffs[g * 4] = (b[0] as u32) | ((b[1] as u32) << 8) | (((b[2] & 0x03) as u32) << 16);
        coeffs[g * 4 + 1] =
            ((b[2] >> 2) as u32) | ((b[3] as u32) << 6) | (((b[4] & 0x0f) as u32) << 14);
        coeffs[g * 4 + 2] =
            ((b[4] >> 4) as u32) | ((b[5] as u32) << 4) | (((b[6] & 0x3f) as u32) << 12);
        coeffs[g * 4 + 3] =
            ((b[6] >> 6) as u32) | ((b[7] as u32) << 2) | ((b[8] as u32) << 10);
    }
    coeffs
}

fn main() {
    println!("=== solana-pq-wire Empirical Benchmark ({NUM_SIGS} real sigs each) ===");

    // 1. Generate 1,000 real FIPS-204 ML-DSA-44 signatures
    let t0 = Instant::now();
    let mldsa_sigs: Vec<[u8; MLDSA44_SIG_BYTES]> = (0..NUM_SIGS)
        .into_par_iter()
        .map(|i| {
            let mut rng = ChaCha20Rng::seed_from_u64(0xDEAD_BEEF_0000 + i as u64);
            let (pk, sk) = ml_dsa_44::try_keygen_with_rng(&mut rng).unwrap();
            let mut msg = [0u8; DEFAULT_TX_MSG_BYTES];
            rng.fill_bytes(&mut msg);
            let sig = sk.try_sign_with_rng(&mut rng, &msg, &[]).unwrap();
            assert!(pk.verify(&msg, &sig, &[]));
            let _ = pk.into_bytes();
            sig
        })
        .collect();
    println!(
        "Generated & verified {NUM_SIGS} FIPS-204 ML-DSA-44 sigs in {:.2}s",
        t0.elapsed().as_secs_f64()
    );

    // Honest z-vector entropy audit across 1,024,000 coefficients
    let mut z_min = u32::MAX;
    let mut z_max = 0u32;
    let mut hist = vec![0u32; 1 << 18];
    let mut total_hints = 0usize;
    let mut min_hints = usize::MAX;
    let mut max_hints = 0usize;

    let mut mldsa_enc_lens = Vec::with_capacity(NUM_SIGS);
    let mut mldsa_encoded = Vec::with_capacity(NUM_SIGS);
    for sig in &mldsa_sigs {
        for c in unpack_z_coeffs(&sig[32..2336]) {
            z_min = z_min.min(c);
            z_max = z_max.max(c);
            hist[c as usize] += 1;
        }
        let nh = sig[2336 + 83] as usize;
        total_hints += nh;
        min_hints = min_hints.min(nh);
        max_hints = max_hints.max(nh);

        let enc = encode_mldsa44_sig(sig).unwrap();
        let dec = decode_mldsa44_sig(&enc).unwrap();
        assert_eq!(dec, *sig, "ML-DSA-44 bit-exact roundtrip mismatch");
        mldsa_enc_lens.push(enc.len());
        mldsa_encoded.push(enc);
    }

    let z_range = (z_max - z_min + 1) as f64;
    let z_bits = z_range.log2();
    let total_z = (NUM_SIGS * 1024) as f64;
    let mut buckets = [0u64; 256];
    for (v, &cnt) in hist.iter().enumerate() {
        if cnt > 0 {
            let b = ((v as u64 - z_min as u64) * 256) / (z_max as u64 - z_min as u64 + 1);
            buckets[b.min(255) as usize] += cnt as u64;
        }
    }
    let bucket_entropy: f64 = buckets
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / total_z;
            -p * p.log2()
        })
        .sum();

    let avg_mldsa_sig = mldsa_enc_lens.iter().sum::<usize>() as f64 / NUM_SIGS as f64;
    let min_mldsa_sig = *mldsa_enc_lens.iter().min().unwrap();
    let max_mldsa_sig = *mldsa_enc_lens.iter().max().unwrap();

    // Benchmark 1-core ML-DSA-44 encode/decode throughput (10 passes over 1,000 sigs)
    const PASSES: usize = 10;
    let te = Instant::now();
    for _ in 0..PASSES {
        for sig in &mldsa_sigs {
            black_box(encode_mldsa44_sig(black_box(sig)).unwrap());
        }
    }
    let mldsa_enc_us = te.elapsed().as_secs_f64() * 1e6 / (NUM_SIGS * PASSES) as f64;

    let td = Instant::now();
    for _ in 0..PASSES {
        for enc in &mldsa_encoded {
            black_box(decode_mldsa44_sig(black_box(enc)).unwrap());
        }
    }
    let mldsa_dec_us = td.elapsed().as_secs_f64() * 1e6 / (NUM_SIGS * PASSES) as f64;

    println!("
--- ML-DSA-44 (FIPS-204) ---");
    println!(
        "z coeffs (1,024,000 samples): range [{z_min}..={z_max}] ({} vals -> {z_bits:.4} bits/coeff; 256-bucket entropy {bucket_entropy:.5}/8.00000)",
        z_max - z_min + 1
    );
    println!(
        "h hints (84 B raw): avg {:.2} active (min {min_hints}, max {max_hints} / 80)",
        total_hints as f64 / NUM_SIGS as f64
    );
    println!(
        "ML-DSA-44 Rice-delta k=3 : avg {avg_mldsa_sig:.2} B (min {min_mldsa_sig}, max {max_mldsa_sig}) | saved {:.2} B ({:.2}%)",
        MLDSA44_SIG_BYTES as f64 - avg_mldsa_sig,
        (1.0 - avg_mldsa_sig / MLDSA44_SIG_BYTES as f64) * 100.0
    );
    println!(
        "ML-DSA-44 1-core speed   : encode {mldsa_enc_us:.2} us/sig ({:.0} sigs/s) | decode {mldsa_dec_us:.2} us/sig ({:.0} sigs/s)",
        1e6 / mldsa_enc_us,
        1e6 / mldsa_dec_us
    );
    println!("ML-DSA-44 roundtrip      : {NUM_SIGS}/{NUM_SIGS} BIT-EXACT PASS");

    // 2. Generate 1,000 real FN-DSA-512 (Falcon-512) signatures
    let tf = Instant::now();
    let sk_len = sign_key_size(FN_DSA_LOGN_512);
    let vk_len = vrfy_key_size(FN_DSA_LOGN_512);
    let sig_len = signature_size(FN_DSA_LOGN_512);
    assert_eq!(vk_len, FALCON512_PK_BYTES);
    assert_eq!(sig_len, FALCON512_SIG_BYTES);

    let falcon_sigs: Vec<[u8; FALCON512_SIG_BYTES]> = (0..NUM_SIGS)
        .into_par_iter()
        .map(|i| {
            let mut rng = ChaCha20Rng::seed_from_u64(0xFA1C_0512_0000 + i as u64);
            let mut kg = KeyPairGeneratorStandard::default();
            let mut sk = vec![0u8; sk_len];
            let mut vk = vec![0u8; vk_len];
            kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut vk);
            let mut signer = SigningKeyStandard::decode(&sk).unwrap();
            let mut msg = [0u8; DEFAULT_TX_MSG_BYTES];
            rng.fill_bytes(&mut msg);
            let mut sig = [0u8; FALCON512_SIG_BYTES];
            signer.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
            let verifier = VerifyingKey512::decode(&vk).unwrap();
            assert!(verifier.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, &msg));
            sig
        })
        .collect();
    println!(
        "
Generated & verified {NUM_SIGS} FN-DSA-512 (Falcon-512) sigs in {:.2}s",
        tf.elapsed().as_secs_f64()
    );

    let mut falcon_enc_lens = Vec::with_capacity(NUM_SIGS);
    let mut falcon_encoded = Vec::with_capacity(NUM_SIGS);
    for sig in &falcon_sigs {
        let enc = encode_falcon512_sig(sig);
        let dec = decode_falcon512_sig(&enc).unwrap();
        assert_eq!(dec, *sig, "Falcon-512 bit-exact roundtrip mismatch");
        falcon_enc_lens.push(enc.len());
        falcon_encoded.push(enc);
    }
    let avg_falcon_sig = falcon_enc_lens.iter().sum::<usize>() as f64 / NUM_SIGS as f64;
    let min_falcon_sig = *falcon_enc_lens.iter().min().unwrap();
    let max_falcon_sig = *falcon_enc_lens.iter().max().unwrap();

    let tfe = Instant::now();
    for _ in 0..PASSES {
        for sig in &falcon_sigs {
            black_box(encode_falcon512_sig(black_box(sig)));
        }
    }
    let falcon_enc_us = tfe.elapsed().as_secs_f64() * 1e6 / (NUM_SIGS * PASSES) as f64;

    let tfd = Instant::now();
    for _ in 0..PASSES {
        for enc in &falcon_encoded {
            black_box(decode_falcon512_sig(black_box(enc)).unwrap());
        }
    }
    let falcon_dec_us = tfd.elapsed().as_secs_f64() * 1e6 / (NUM_SIGS * PASSES) as f64;

    println!(
        "Falcon-512 zero-strip    : avg {avg_falcon_sig:.2} B (min {min_falcon_sig}, max {max_falcon_sig}) | saved {:.2} B ({:.2}%)",
        FALCON512_SIG_BYTES as f64 - avg_falcon_sig,
        (1.0 - avg_falcon_sig / FALCON512_SIG_BYTES as f64) * 100.0
    );
    println!(
        "Falcon-512 1-core speed  : encode {falcon_enc_us:.2} us/sig ({:.0} sigs/s) | decode {falcon_dec_us:.2} us/sig ({:.0} sigs/s)",
        1e6 / falcon_enc_us,
        1e6 / falcon_dec_us
    );
    println!("Falcon-512 roundtrip     : {NUM_SIGS}/{NUM_SIGS} BIT-EXACT PASS");

    // 3. 4-Core Validator Bandwidth, Shred & Hot-State RAM Table
    println!("
--- 4-Core Validator Model ({DEFAULT_TX_MSG_BYTES} B Tx Msg | {SOLANA_SHRED_MTU} B Shred MTU | 2x Turbine FEC) ---");
    println!(
        "{:<32} | {:>8} | {:>8} | {:>6} | {:>8} | {:>9} | {:>9} | {:>10}",
        "Profile", "Auth B", "Tx B", "Shreds", "Pack/1k", "1k 2xFEC", "3k 2xFEC", "1M RAM MiB"
    );

    let rows: Vec<(&str, f64, f64)> = vec![
        ("Ed25519 (Baseline)", ED25519_AUTH_BYTES, ED25519_AUTH_BYTES),
        (
            "Raw ML-DSA-44",
            (MLDSA44_PK_BYTES + MLDSA44_SIG_BYTES) as f64,
            (MLDSA44_PK_BYTES + MLDSA44_SIG_BYTES) as f64,
        ),
        (
            "pq-wire ML-DSA-44 (80% hit)",
            effective_interned_auth_bytes(MLDSA44_PK_BYTES, avg_mldsa_sig, 0.80),
            32.0,
        ),
        (
            "pq-wire ML-DSA-44 (95% hit)",
            effective_interned_auth_bytes(MLDSA44_PK_BYTES, avg_mldsa_sig, 0.95),
            32.0,
        ),
        (
            "pq-wire ML-DSA-44 (100% warm)",
            effective_interned_auth_bytes(MLDSA44_PK_BYTES, avg_mldsa_sig, 1.00),
            32.0,
        ),
        (
            "Raw Falcon-512",
            (FALCON512_PK_BYTES + FALCON512_SIG_BYTES) as f64,
            (FALCON512_PK_BYTES + FALCON512_SIG_BYTES) as f64,
        ),
        (
            "pq-wire Falcon-512 (80% hit)",
            effective_interned_auth_bytes(FALCON512_PK_BYTES, avg_falcon_sig, 0.80),
            32.0,
        ),
        (
            "pq-wire Falcon-512 (95% hit)",
            effective_interned_auth_bytes(FALCON512_PK_BYTES, avg_falcon_sig, 0.95),
            32.0,
        ),
        (
            "pq-wire Falcon-512 (100% warm)",
            effective_interned_auth_bytes(FALCON512_PK_BYTES, avg_falcon_sig, 1.00),
            32.0,
        ),
    ];

    for (name, auth_b, ram_b) in rows {
        let r = simulate_validator(auth_b, DEFAULT_TX_MSG_BYTES, ram_b);
        println!(
            "{:<32} | {:>8.2} | {:>8.2} | {:>6} | {:>8} | {:>6.2} Mb | {:>6.2} Mb | {:>10.2}",
            name,
            r.auth_bytes,
            r.tx_bytes,
            r.shreds_per_tx,
            r.packed_shreds_per_1k,
            r.fec2x_mbps_1k,
            r.fec2x_mbps_3k,
            r.hot_ram_1m_mib
        );
    }
}
