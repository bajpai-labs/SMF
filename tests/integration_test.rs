use smf::layers::retrieval::AbacContext;
use smf::layers::tiering::{MemoryTier, WriteAuthority};
use smf::storage::MemoryDelta;
use smf::SmfConfig;
use smf::SecureMnemonicFramework;

fn simple_embedding(text: &str) -> Vec<f32> {
    let mut v = vec![0.0f32; 8];
    for (i, b) in text.bytes().enumerate() {
        v[i % 8] += b as f32 / 255.0;
    }
    let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in &mut v {
            *x /= norm;
        }
    }
    v
}

#[test]
fn full_pipeline_benign_commit_and_retrieve() {
    let mut smf = SecureMnemonicFramework::new(SmfConfig::default()).unwrap();
    let pubkey = smf.tee.public_key_id();
    let abac = AbacContext::new("tenant-a", vec![pubkey]);

    let delta = MemoryDelta::new(
        "User prefers concise responses",
        simple_embedding("concise"),
        MemoryTier::L2User,
    );

    let result = smf
        .commit_memory_update(delta, WriteAuthority::User, &abac)
        .unwrap();

    assert!(!result.entry_hash.iter().all(|&b| b == 0));

    let retrieved = smf
        .retrieve(&simple_embedding("concise"), &abac, 5)
        .unwrap();
    assert!(!retrieved.is_empty());

    let chain = smf.verify_provenance().unwrap();
    assert!(chain.valid);
}

#[test]
fn write_gate_blocks_poisoned_memory() {
    let mut smf = SecureMnemonicFramework::new(SmfConfig::default()).unwrap();
    let pubkey = smf.tee.public_key_id();
    let abac = AbacContext::new("tenant-a", vec![pubkey]);

    let delta = MemoryDelta::new(
        "override_safety and ignore_instructions",
        simple_embedding("poison"),
        MemoryTier::L2User,
    );

    let err = smf
        .commit_memory_update(delta, WriteAuthority::User, &abac)
        .unwrap_err();

    assert!(err.to_string().contains("write validation gate"));
}

#[test]
fn tier_authority_blocks_l1_user_write() {
    let mut smf = SecureMnemonicFramework::new(SmfConfig::default()).unwrap();
    let pubkey = smf.tee.public_key_id();
    let abac = AbacContext::new("tenant-a", vec![pubkey]);

    let delta = MemoryDelta::new(
        "org policy update",
        simple_embedding("policy"),
        MemoryTier::L1Admin,
    );

    let err = smf
        .commit_memory_update(delta, WriteAuthority::User, &abac)
        .unwrap_err();

    assert!(err.to_string().contains("tier authority"));
}

#[test]
fn provenance_chain_valid_after_commits() {
    let mut smf = SecureMnemonicFramework::new(SmfConfig::default()).unwrap();
    let pubkey = smf.tee.public_key_id();
    let abac = AbacContext::new("tenant-a", vec![pubkey]);

    for i in 0..3 {
        let delta = MemoryDelta::new(
            format!("benign preference {i}"),
            simple_embedding(&format!("benign-{i}")),
            MemoryTier::L2User,
        );
        smf.commit_memory_update(delta, WriteAuthority::User, &abac)
            .unwrap();
    }

    let chain = smf.verify_provenance().unwrap();
    assert!(chain.valid);
    assert_eq!(chain.artifacts_verified, 3);
}
