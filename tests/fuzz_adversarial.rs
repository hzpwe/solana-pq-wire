use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer};
use fn_dsa::{
    KeyPairGenerator, KeyPairGeneratorStandard, SigningKey, SigningKeyStandard, DOMAIN_NONE,
    FN_DSA_LOGN_512, HASH_ID_RAW,
};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use solana_pq_wire::{
    decode_falcon512_sig, decode_frame, decode_mldsa44_sig, encode_falcon512_sig, encode_frame,
    encode_mldsa44_sig, EpochKeyTable, KeyKind, WireError, FALCON512_PK_BYTES, FALCON512_SIG_BYTES,
    MLDSA44_SIG_BYTES,
};

#[test]
fn fuzz_100k_adversarial_frames_never_panic() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x00F0_2210_0000);

    // Build one valid ML-DSA-44 and one valid Falcon-512 frame as mutation seeds
    let (pk_m, sk_m) = ml_dsa_44::try_keygen_with_rng(&mut rng).unwrap();
    let pk_m_bytes = pk_m.into_bytes();
    let sig_m = sk_m.try_sign_with_rng(&mut rng, b"seed", &[]).unwrap();
    let enc_m = encode_mldsa44_sig(&sig_m).unwrap();

    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk_f = vec![0u8; fn_dsa::sign_key_size(FN_DSA_LOGN_512)];
    let mut pk_f = vec![0u8; FALCON512_PK_BYTES];
    kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk_f, &mut pk_f);
    let mut signer_f = SigningKeyStandard::decode(&sk_f).unwrap();
    let mut sig_f = [0u8; FALCON512_SIG_BYTES];
    signer_f.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, b"seed", &mut sig_f);
    let enc_f = encode_falcon512_sig(&sig_f);

    let mut table = EpochKeyTable::new(1, 16);
    table.intern(KeyKind::MlDsa44, &pk_m_bytes).unwrap();
    table.intern(KeyKind::Falcon512, &pk_f).unwrap();
    let frame_m = encode_frame(&mut table, KeyKind::MlDsa44, &pk_m_bytes, &sig_m).unwrap();
    let frame_f = encode_frame(&mut table, KeyKind::Falcon512, &pk_f, &sig_f).unwrap();

    // 100,000 adversarial mutations across all decoders
    let mut buf = Vec::with_capacity(4096);
    for i in 0..100_000usize {
        match i % 5 {
            0 => {
                // Random garbage bytes into decode_frame
                let len = rng.gen_range(0..128);
                buf.resize(len, 0);
                rng.fill_bytes(&mut buf);
                let _ = decode_frame(&table, &buf);
            }
            1 => {
                // Mutated/truncated ML-DSA-44 encoded signature (hint region & length byte)
                buf.clear();
                buf.extend_from_slice(&enc_m);
                match rng.gen_range(0..4) {
                    0 => {
                        let cut = rng.gen_range(0..buf.len());
                        buf.truncate(cut);
                        assert!(decode_mldsa44_sig(&buf).is_err());
                    }
                    1 => {
                        buf.push(rng.gen());
                        assert_eq!(decode_mldsa44_sig(&buf).unwrap_err(), WireError::TrailingBytes);
                    }
                    2 => {
                        let idx = rng.gen_range(2336..buf.len());
                        buf[idx] ^= 1u8 << rng.gen_range(0..8);
                        let _ = decode_mldsa44_sig(&buf);
                    }
                    _ => {
                        // Randomize entire h payload
                        for b in &mut buf[2337..] {
                            *b = rng.gen();
                        }
                        let _ = decode_mldsa44_sig(&buf);
                    }
                }
            }
            2 => {
                // Mutated/truncated Falcon-512 encoded signature
                buf.clear();
                buf.extend_from_slice(&enc_f);
                match rng.gen_range(0..3) {
                    0 => {
                        let cut = rng.gen_range(0..buf.len());
                        buf.truncate(cut);
                        assert!(decode_falcon512_sig(&buf).is_err());
                    }
                    1 => {
                        buf.push(0);
                        assert_eq!(decode_falcon512_sig(&buf).unwrap_err(), WireError::TrailingBytes);
                    }
                    _ => {
                        let idx = rng.gen_range(0..2);
                        buf[idx] ^= 1u8 << rng.gen_range(0..8);
                        let _ = decode_falcon512_sig(&buf);
                    }
                }
            }
            3 => {
                // Mutated full ML-DSA-44 wire frame (header / Key-ID / truncation)
                buf.clear();
                buf.extend_from_slice(&frame_m);
                let idx = rng.gen_range(0..6);
                buf[idx] ^= 1u8 << rng.gen_range(0..8);
                let _ = decode_frame(&table, &buf);
            }
            _ => {
                // Mutated full Falcon-512 wire frame
                buf.clear();
                buf.extend_from_slice(&frame_f);
                let cut = rng.gen_range(0..buf.len());
                buf.truncate(cut);
                assert!(decode_frame(&table, &buf).is_err());
            }
        }
    }
}

#[test]
fn rejects_non_canonical_mldsa44_hints_and_falcon_padding() {
    // 1. Unsorted hint indices in ML-DSA-44 must be rejected
    let mut bad_sig = [0u8; MLDSA44_SIG_BYTES];
    bad_sig[2336] = 10;
    bad_sig[2337] = 10; // duplicate index!
    bad_sig[2336 + 80] = 2;
    bad_sig[2336 + 81] = 2;
    bad_sig[2336 + 82] = 2;
    bad_sig[2336 + 83] = 2;
    assert_eq!(encode_mldsa44_sig(&bad_sig).unwrap_err(), WireError::NonCanonicalHint);

    // 2. Non-zero unused hint padding byte must be rejected
    let mut bad_pad = [0u8; MLDSA44_SIG_BYTES];
    bad_pad[2336 + 5] = 1; // unused slot non-zero while omega=0
    assert_eq!(encode_mldsa44_sig(&bad_pad).unwrap_err(), WireError::NonCanonicalHint);

    // 3. Non-minimal Falcon-512 zero-strip (trailing 0x00 inside active_len > 41) must be rejected
    let mut bad_falcon = vec![0u8; 2 + 50];
    bad_falcon[0..2].copy_from_slice(&50u16.to_le_bytes());
    bad_falcon[2 + 49] = 0; // trailing zero not stripped!
    assert_eq!(
        decode_falcon512_sig(&bad_falcon).unwrap_err(),
        WireError::NonCanonicalFalconLength(50)
    );
}
