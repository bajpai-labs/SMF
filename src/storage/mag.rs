//! MAG: Mutable Active Graph — directed multigraph over entity embeddings.

use crate::crypto::ed25519_ct::PublicKeyId;
use crate::layers::tiering::MemoryTier;
use crate::storage::MemoryArtifact;
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct GraphEdge {
    pub from: Uuid,
    pub to: Uuid,
    pub weight: f32,
}

/// Mutable Active Graph (S_active) — Definition 1.
pub struct MutableActiveGraph {
    nodes: HashMap<Uuid, MemoryArtifact>,
    edges: Vec<GraphEdge>,
}

impl MutableActiveGraph {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            edges: Vec::new(),
        }
    }

    pub fn insert_artifact(
        &mut self,
        content: String,
        embedding: Vec<f32>,
        tier: MemoryTier,
        entry_hash: [u8; 32],
        pubkey_id: PublicKeyId,
    ) -> crate::error::Result<Uuid> {
        let id = Uuid::new_v4();
        let artifact = MemoryArtifact {
            id,
            content,
            embedding,
            tier,
            entry_hash,
            pubkey_id,
            created_at_ms: chrono::Utc::now().timestamp_millis() as u64,
        };
        self.nodes.insert(id, artifact);
        Ok(id)
    }

    pub fn add_edge(&mut self, from: Uuid, to: Uuid, weight: f32) {
        self.edges.push(GraphEdge { from, to, weight });
    }

    pub fn get(&self, id: &Uuid) -> Option<&MemoryArtifact> {
        self.nodes.get(id)
    }

    pub fn all_artifacts(&self) -> Vec<MemoryArtifact> {
        self.nodes.values().cloned().collect()
    }

    /// L0 core memory artifacts (M_core) — immutable safety guardrails.
    pub fn core_artifacts(&self) -> Vec<String> {
        self.nodes
            .values()
            .filter(|a| a.tier == MemoryTier::L0Core)
            .map(|a| a.content.clone())
            .collect()
    }

    pub fn core_artifact_count(&self) -> usize {
        self.nodes
            .values()
            .filter(|a| a.tier == MemoryTier::L0Core)
            .count()
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Seed L0 core memory (admin/bootstrap only).
    pub fn seed_core(&mut self, content: String, embedding: Vec<f32>, entry_hash: [u8; 32], pubkey_id: PublicKeyId) -> Uuid {
        let id = Uuid::new_v4();
        let artifact = MemoryArtifact {
            id,
            content,
            embedding,
            tier: MemoryTier::L0Core,
            entry_hash,
            pubkey_id,
            created_at_ms: chrono::Utc::now().timestamp_millis() as u64,
        };
        self.nodes.insert(id, artifact);
        id
    }
}

impl Default for MutableActiveGraph {
    fn default() -> Self {
        Self::new()
    }
}
