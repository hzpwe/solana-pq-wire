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
    decode_falcon512_sig, decode_frame, decode_mldsa44_sig, decode_verify_and_prune,
    encode_falcon512_sig, encode_frame, encode_mldsa44_sig, EpochKeyTable, HotStateTracker,
    KeyKind, WireError, FALCON512_PK_BYTES, FALCON512_SIG_BYTES, MLDSA44_PK_BYTES,
    MLDSA44_SIG_BYTES,
};

#[test]
fn mldsa44_2000_real_signatures_bit_exact_roundtrip() {
    let count = 2000usize;
    let passed: usize = (0..count)
        .into_par_iter()
        .map(|i| {
            let mut rng = ChaCha20Rng::seed_from_u64(0x51A0_0000 + i as u64);
            let (pk, sk) = ml_dsa_44::try_keygen_with_rng(&mut rng).unwrap();
            let mut msg = [0u8; 256];
            rng.fill_bytes(&mut msg);
            let sig = sk.try_sign_with_rng(&mut rng, &msg, &[]).unwrap();
            assert!(pk.verify(&msg, &sig, &[]));

            let enc = encode_mldsa44_sig(&sig).unwrap();
            let dec = decode_mldsa44_sig(&enc).unwrap();
            assert_eq!(dec, sig);
            assert!(pk.verify(&msg, &dec, &[]));
            1
        })
        .sum();
    assert_eq!(passed, count);
}

#[test]
fn falcon512_2000_real_signatures_bit_exact_roundtrip() {
    let count = 2000usize;
    let num_keys = 64usize;
    let sk_len = sign_key_size(FN_DSA_LOGN_512);
    let vk_len = vrfy_key_size(FN_DSA_LOGN_512);
    let sig_len = signature_size(FN_DSA_LOGN_512);
    assert_eq!(vk_len, FALCON512_PK_BYTES);
    assert_eq!(sig_len, FALCON512_SIG_BYTES);

    // Generate 64 unique FN-DSA-512 keypairs cleanly on the heap-backed generator
    let mut rng = ChaCha20Rng::seed_from_u64(0xFA1C_9000);
    let mut kg = Box::new(KeyPairGeneratorStandard::default());
    let mut keys: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(num_keys);
    for _ in 0..num_keys {
        let mut sk = vec![0u8; sk_len];
        let mut vk = vec![0u8; vk_len];
        kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut vk);
        keys.push((sk, vk));
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .stack_size(8 * 1024 * 1024)
        .build()
        .unwrap();

    let passed: usize = pool.install(|| {
        (0..count)
            .into_par_iter()
            .map(|i| {
                let (sk, vk) = &keys[i % num_keys];
                let mut local_rng = ChaCha20Rng::seed_from_u64(0xFA1C_A000 + i as u64);
                let mut signer = Box::new(SigningKeyStandard::decode(sk).unwrap());
                let mut msg = [0u8; 256];
                local_rng.fill_bytes(&mut msg);
                let mut sig = [0u8; FALCON512_SIG_BYTES];
                signer.sign(&mut local_rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);

                let enc = encode_falcon512_sig(&sig);
                let dec = decode_falcon512_sig(&enc).unwrap();
                assert_eq!(dec, sig);

                let verifier = VerifyingKey512::decode(vk).unwrap();
                assert!(verifier.verify(&dec, &DOMAIN_NONE, &HASH_ID_RAW, &msg));
                1
            })
            .sum()
    });
    assert_eq!(passed, count);
}

#[test]
fn end_to_end_interning_frame_verify_and_witness_pruning() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xCAFE_BABE);
    let (pk, sk) = ml_dsa_44::try_keygen_with_rng(&mut rng).unwrap();
    let pk_bytes = pk.into_bytes();
    let msg = b"solana-pq-wire end-to-end transaction";
    let sig1 = sk.try_sign_with_rng(&mut rng, msg, &[]).unwrap();
    let sig2 = sk.try_sign_with_rng(&mut rng, msg, &[]).unwrap();

    let mut table = EpochKeyTable::new(720, 1024);
    assert!(table.is_empty());
    assert_eq!(table.epoch(), 720);

    // First tx: cache miss -> inline full PK, auto-registers Key-ID 0
    let frame1 = encode_frame(&mut table, KeyKind::MlDsa44, &pk_bytes, &sig1).unwrap();
    assert_eq!(table.len(), 1);
    let dec1 = decode_frame(&table, &frame1).unwrap();
    assert!(!dec1.was_interned);
    assert_eq!(dec1.pk, pk_bytes);
    assert_eq!(dec1.sig, sig1);

    // Second tx from same wallet: cache hit -> 5-byte Key-ID header!
    let frame2 = encode_frame(&mut table, KeyKind::MlDsa44, &pk_bytes, &sig2).unwrap();
    assert!(frame2.len() < frame1.len() - 1250);
    let dec2 = decode_frame(&table, &frame2).unwrap();
    assert!(dec2.was_interned);
    assert_eq!(dec2.pk, pk_bytes);
    assert_eq!(dec2.sig, sig2);

    // Verify & prune witness -> 32 B hot state (-99.14% RAM)
    let mut tracker = HotStateTracker::new();
    let pruned = decode_verify_and_prune(
        &table,
        &frame2,
        false,
        Some(&mut tracker),
        |kind, pk_raw, sig_raw| {
            assert_eq!(kind, KeyKind::MlDsa44);
            let pk_arr: [u8; MLDSA44_PK_BYTES] = pk_raw.try_into().unwrap();
            let sig_arr: [u8; MLDSA44_SIG_BYTES] = sig_raw.try_into().unwrap();
            let vk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr).unwrap();
            vk.verify(msg, &sig_arr, &[])
        },
    )
    .unwrap()
    .expect("signature must verify");

    assert_eq!(pruned.hot_bytes(), 32);
    assert_eq!(tracker.verified_txs(), 1);
    assert_eq!(
        tracker.raw_witness_bytes(),
        (MLDSA44_PK_BYTES + MLDSA44_SIG_BYTES) as u64
    );
    assert_eq!(tracker.retained_hot_bytes(), 32);
    assert!(tracker.ram_reduction_pct() > 99.14);
}

#[test]
fn epoch_table_capacity_and_standalone_pubkey_codec() {
    let mut table = EpochKeyTable::new(1, 1);
    let pk_a = [0xAAu8; MLDSA44_PK_BYTES];
    let pk_b = [0xBBu8; MLDSA44_PK_BYTES];

    let (id_a, existed) = table.intern(KeyKind::MlDsa44, &pk_a).unwrap();
    assert_eq!(id_a, 0);
    assert!(!existed);

    let err = table.intern(KeyKind::MlDsa44, &pk_b).unwrap_err();
    assert_eq!(err, WireError::TableFull { capacity: 1 });

    // Standalone encode/decode for interned hit (5 B)
    let wire_hit = table.encode_pubkey(KeyKind::MlDsa44, &pk_a).unwrap();
    assert_eq!(wire_hit.len(), 5);
    assert_eq!(
        table.decode_pubkey(KeyKind::MlDsa44, &wire_hit).unwrap(),
        &pk_a[..]
    );

    // Wrong scheme lookup must fail cleanly
    assert_eq!(
        table.get_by_id(KeyKind::Falcon512, 0).unwrap_err(),
        WireError::UnknownKeyId(0)
    );
    assert!(table.memory_bytes() >= MLDSA44_PK_BYTES);
}
