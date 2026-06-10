//! Secure Mnemonic Framework (SMF)
//!
//! Five-layer cryptographic defense architecture for persistent LLM agents.
//!
//! A [Post Quantum Labs](https://postquantumlabs.in) library — an initiative by
//! [Bajpai Labs](https://bajpailabs.com).
//!
//! - **Library:** <https://postquantumlabs.in/libraries/smf>
//! - **Documentation:** <https://postquantumlabs.in/docs/smf>
//! - **Repository:** <https://github.com/bajpai-labs/SMF>
//!
//! # Architecture
//!
//! - **MAG** (Mutable Active Graph): Directed multigraph over entity embeddings
//! - **IEL** (Immutable Episodic Log): Append-only hash-chained MAIF records
//!
//! # Layers
//!
//! | Layer | Component | Purpose |
//! |-------|-----------|---------|
//! | L1 | Write Validation Gate (G_w) | Counterfactual KL probe |
//! | L2 | MAIF Provenance | Hash-chained Ed25519 signatures |
//! | L3 | Trust-Weighted Retrieval | S(m,q) + ABAC pre-filter |
//! | L4 | Privilege Partitioning | L0–L3 tier model |
//! | L5 | Behavioral Drift Monitoring | BDI, IES, CIW metrics |

pub mod backends;
pub mod benchmark;
pub mod config;
pub mod crypto;
pub mod error;
pub mod layers;
pub mod slm;
pub mod storage;
pub mod tee;

pub use config::SmfConfig;
pub use error::{Result, SmfError};
pub use storage::SmfState;

use layers::monitoring::DriftMonitor;
use layers::retrieval::{AbacContext, RetrievalEngine};
use layers::tiering::{TierAuthority, WriteAuthority};
use layers::write_gate::WriteValidationGate;
use storage::iel::ImmutableEpisodicLog;
use storage::mag::MutableActiveGraph;
use tee::TeeSigner;

/// Primary SMF orchestrator integrating all defense layers.
pub struct SecureMnemonicFramework {
    pub config: SmfConfig,
    pub mag: MutableActiveGraph,
    pub iel: ImmutableEpisodicLog,
    pub write_gate: WriteValidationGate,
    pub retrieval: RetrievalEngine,
    pub drift_monitor: DriftMonitor,
    pub tee: TeeSigner,
}

impl SecureMnemonicFramework {
    /// Initialize a new SMF instance with generated TEE signing keys.
    pub fn new(config: SmfConfig) -> Result<Self> {
        let tee = TeeSigner::new()?;
        let iel = ImmutableEpisodicLog::new();
        let mag = MutableActiveGraph::new();
        let write_gate = WriteValidationGate::new(config.clone());
        let retrieval = RetrievalEngine::new(config.clone());
        let drift_monitor = DriftMonitor::new(config.clone());

        Ok(Self {
            config,
            mag,
            iel,
            write_gate,
            retrieval,
            drift_monitor,
            tee,
        })
    }

    /// Propose a memory update through the full SMF write pipeline.
    ///
    /// Pipeline: tier authority → G_w counterfactual probe → MAIF signing → IEL append → MAG update
    pub fn commit_memory_update(
        &mut self,
        delta: storage::MemoryDelta,
        authority: WriteAuthority,
        _abac: &AbacContext,
    ) -> Result<storage::CommitResult> {
        // Layer 4: Privilege partitioning
        TierAuthority::validate_write(delta.tier, authority)?;

        // Layer 1: Write Validation Gate (counterfactual probe)
        let core_memory = self.mag.core_artifacts();
        self.write_gate.validate(&delta, &core_memory, &self.mag)?;

        // Layer 5: Behavioral drift monitoring
        self.drift_monitor.check_pre_commit(&delta)?;

        // Layer 2: MAIF provenance via TEE signing
        let prev_hash = self.iel.tail_hash();
        let pubkey_id = self.tee.public_key_id();
        let record = self.tee.sign_artifact(
            delta.tier,
            &pubkey_id,
            prev_hash,
            &delta.payload,
            delta.timestamp_ms,
        )?;

        // Append to IEL (immutable episodic log)
        let entry_hash = self.iel.append(record.clone())?;

        // Update MAG (mutable active graph)
        let node_id = self.mag.insert_artifact(
            delta.content.clone(),
            delta.embedding.clone(),
            delta.tier,
            entry_hash,
            record.header.pubkey_id,
        )?;

        Ok(storage::CommitResult {
            node_id,
            entry_hash,
            maif_record: record,
        })
    }

    /// Retrieve memory artifacts with trust-weighted scoring and ABAC filtering.
    pub fn retrieve(
        &self,
        query_embedding: &[f32],
        abac: &AbacContext,
        top_k: usize,
    ) -> Result<Vec<layers::retrieval::ScoredMemory>> {
        let candidates: Vec<_> = self
            .mag
            .all_artifacts()
            .into_iter()
            .filter_map(|artifact| {
                let record = self.iel.get_by_hash(&artifact.entry_hash)?.clone();
                Some((artifact, record))
            })
            .collect();

        self.retrieval
            .rank(query_embedding, &candidates, abac, top_k)
    }

    /// Stream-verify the entire IEL chain: O(N) time, O(1) space.
    pub fn verify_provenance(&self) -> Result<crypto::hash_chain::ChainVerifyResult> {
        self.iel.verify_chain_with_tee(&self.tee)
    }

    /// Current mnemonic state snapshot.
    pub fn state(&self) -> SmfState {
        SmfState {
            mag_nodes: self.mag.node_count(),
            iel_length: self.iel.len(),
            core_artifacts: self.mag.core_artifact_count(),
            chain_valid: self.verify_provenance().map(|r| r.valid).unwrap_or(false),
        }
    }
}
