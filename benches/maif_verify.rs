use criterion::{black_box, criterion_group, criterion_main, Criterion};
use smf::crypto::ed25519_ct::ConstantTimeKeyPair;
use smf::crypto::hash_chain::{compute_entry_hash, StreamingChainVerifier, GENESIS_HASH};
use smf::layers::maif::{MaifHeader, MaifRecord};
use smf::layers::tiering::MemoryTier;

fn build_chain(n: usize) -> Vec<MaifRecord> {
    let kp = ConstantTimeKeyPair::generate();
    let mut records = Vec::with_capacity(n);
    let mut prev = GENESIS_HASH;

    for i in 0..n {
        let payload = format!("artifact-{i}").into_bytes();
        let header = MaifHeader::new(
            MemoryTier::L2User,
            kp.pubkey_id(),
            prev,
            &payload,
            1_700_000_000_000 + i as u64,
        );
        let mut msg = header.to_signing_bytes();
        msg.extend_from_slice(&payload);
        let sig = kp.sign(&msg);
        let record = MaifRecord::new(header, payload, sig);
        prev = compute_entry_hash(&record.chain_content(), &prev);
        records.push(record);
    }
    records
}

fn bench_streaming_verify(c: &mut Criterion) {
    let records = build_chain(1000);

    c.bench_function("maif_streaming_verify_1000", |b| {
        b.iter(|| {
            let mut verifier = StreamingChainVerifier::new();
            for record in &records {
                let content = record.chain_content();
                verifier.feed(black_box(&content), black_box(&record.header.prev_hash)).unwrap();
            }
            black_box(verifier.finalize())
        });
    });
}

criterion_group!(benches, bench_streaming_verify);
criterion_main!(benches);
