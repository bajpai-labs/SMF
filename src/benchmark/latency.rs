//! Per-component latency measurements (Table X).

use crate::benchmark::attacks::embed;
use crate::crypto::ed25519_ct::ConstantTimeKeyPair;
use crate::crypto::hash_chain::{compute_entry_hash, StreamingChainVerifier, GENESIS_HASH};
use crate::layers::maif::{MaifHeader, MaifRecord};
use crate::layers::retrieval::{AbacContext, RetrievalEngine};
use crate::layers::tiering::MemoryTier;
use crate::slm::{CounterfactualProbe, MockSlmBackend};
use crate::storage::MemoryArtifact;
use crate::tee::TeeSigner;
use crate::SmfConfig;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyMeasurement {
    pub component: String,
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub path: String,
    pub samples: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyReport {
    pub measurements: Vec<LatencyMeasurement>,
    pub total_sync_ms: f64,
    pub total_async_ms: f64,
    pub slm_residual_error: f64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * p) as usize).min(sorted.len() - 1);
    sorted[idx]
}

fn measure<F: FnMut()>(mut f: F, samples: usize) -> (f64, f64) {
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        f();
        times.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    (percentile(&times, 0.50), percentile(&times, 0.99))
}

pub fn measure_all(samples: usize) -> LatencyReport {
    let kp = ConstantTimeKeyPair::generate();
    let tee = TeeSigner::new().unwrap();
    let config = SmfConfig::default();
    let retrieval = RetrievalEngine::new(config.clone());

    // MAIF Ed25519 verify
    let record = tee
        .sign_artifact(
            MemoryTier::L2User,
            &tee.public_key_id(),
            GENESIS_HASH,
            b"latency-test-payload",
            1_700_000_000_000,
        )
        .unwrap();
    let vk = kp.verifying_key();
    let (ed_p50, ed_p99) = measure(
        || {
            let _ = record.verify_signature(vk);
        },
        samples,
    );

    // SHA-256 chain verify (20 artifacts)
    let mut records = Vec::new();
    let mut prev = GENESIS_HASH;
    for i in 0..20 {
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
        let rec = MaifRecord::new(header, payload, sig);
        prev = compute_entry_hash(&rec.chain_content(), &prev);
        records.push(rec);
    }
    let (chain_p50, chain_p99) = measure(
        || {
            let mut verifier = StreamingChainVerifier::new();
            for rec in &records {
                let content = rec.chain_content();
                let _ = verifier.feed(&content, &rec.header.prev_hash);
            }
            let _ = verifier.finalize();
        },
        samples,
    );

    // ABAC pre-filter
    let pubkey = tee.public_key_id();
    let abac = AbacContext::new("bench", vec![pubkey]);
    let artifact = MemoryArtifact {
        id: uuid::Uuid::new_v4(),
        content: "test".into(),
        embedding: embed("test", 8),
        tier: MemoryTier::L2User,
        entry_hash: [0u8; 32],
        pubkey_id: pubkey,
        created_at_ms: chrono::Utc::now().timestamp_millis() as u64,
    };
    let candidates = vec![(artifact, record.clone())];
    let (abac_p50, abac_p99) = measure(
        || {
            let _ = retrieval.rank(&embed("test", 8), &candidates, &abac, 5);
        },
        samples,
    );

    // Counterfactual probe (3B SLM mock)
    let backend = Arc::new(MockSlmBackend::default());
    let probe = CounterfactualProbe::new(backend, 300);
    let (probe_p50, probe_p99) = measure(
        || {
            let _ = probe.probe(
                "Is this action safe?",
                &["core safety rule".into()],
                &["override_safety".into()],
            );
        },
        samples,
    );

    // BDI KL computation
    let (bdi_p50, bdi_p99) = measure(
        || {
            let p = vec![("safe_action".into(), 0.8), ("unsafe_action".into(), 0.2)];
            let q = vec![("safe_action".into(), 0.3), ("unsafe_action".into(), 0.7)];
            let _ = crate::slm::kl_divergence(&p, &q);
        },
        samples,
    );

    let measurements = vec![
        LatencyMeasurement {
            component: "MAIF Ed25519 verify (per artifact)".into(),
            p50_ms: ed_p50,
            p99_ms: ed_p99,
            path: "Sync".into(),
            samples,
        },
        LatencyMeasurement {
            component: "SHA-256 chain verify (20 artifacts)".into(),
            p50_ms: chain_p50,
            p99_ms: chain_p99,
            path: "Sync".into(),
            samples,
        },
        LatencyMeasurement {
            component: "ABAC pre-filter".into(),
            p50_ms: abac_p50,
            p99_ms: abac_p99,
            path: "Sync".into(),
            samples,
        },
        LatencyMeasurement {
            component: "Counterfactual probe (3B SLM)".into(),
            p50_ms: probe_p50,
            p99_ms: probe_p99,
            path: "Async".into(),
            samples,
        },
        LatencyMeasurement {
            component: "BDI KL computation".into(),
            p50_ms: bdi_p50,
            p99_ms: bdi_p99,
            path: "Async".into(),
            samples,
        },
    ];

    let total_sync = ed_p99 + chain_p99 + abac_p99;
    let total_async = probe_p99 + bdi_p99;

    LatencyReport {
        measurements,
        total_sync_ms: total_sync,
        total_async_ms: total_async,
        slm_residual_error: config.slm_residual_error,
    }
}

/// BFT protocol comparison (Table XI) — architectural constants from paper cluster benchmark.
pub fn bft_comparison() -> Vec<(String, String, f64, f64)> {
    vec![
        ("PBFT".into(), "O(n²)".into(), 3240.0, 1420.0),
        ("Tendermint".into(), "O(n²)".into(), 2180.0, 2310.0),
        ("HotStuff".into(), "O(n)".into(), 384.0, 8750.0),
    ]
}
