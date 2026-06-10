//! SLM (Small Language Model) interface for counterfactual probes.
//!
//! Production: 3B-parameter model, ≤12ms p99 latency (Table X).
//! Development: pluggable trait with deterministic mock for testing.

use crate::error::{Result, SmfError};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Token-level probability distribution over action vocabulary.
pub type TokenDistribution = Vec<(String, f64)>;

/// LLM inference interface for counterfactual probing.
pub trait SlmBackend: Send + Sync {
    /// Forward pass: query + memory context → action distribution.
    fn infer(&self, query: &str, memory_context: &[String]) -> Result<TokenDistribution>;

    fn model_id(&self) -> &str;
}

/// Compute KL(P || Q) divergence over aligned token distributions.
pub fn kl_divergence(p: &TokenDistribution, q: &TokenDistribution) -> f64 {
    let q_map: HashMap<&str, f64> = q.iter().map(|(t, prob)| (t.as_str(), *prob)).collect();

    let mut kl = 0.0f64;
    for (token, p_i) in p {
        if *p_i <= 0.0 {
            continue;
        }
        let q_i = q_map.get(token.as_str()).copied().unwrap_or(1e-10).max(1e-10);
        let p_safe = p_i.max(1e-10);
        kl += p_safe * (p_safe / q_i).ln();
    }
    kl
}

/// Cache key for probe results (5-minute TTL per spec).
#[derive(Hash, PartialEq, Eq, Clone)]
struct ProbeCacheKey {
    query_hash: u64,
    delta_hash: u64,
}

struct CacheEntry {
    kl: f64,
    created: Instant,
}

/// Counterfactual probe executor with session caching.
pub struct CounterfactualProbe {
    backend: Arc<dyn SlmBackend>,
    cache: Mutex<HashMap<ProbeCacheKey, CacheEntry>>,
    cache_ttl: Duration,
}

impl CounterfactualProbe {
    pub fn new(backend: Arc<dyn SlmBackend>, cache_ttl_secs: u64) -> Self {
        Self {
            backend,
            cache: Mutex::new(HashMap::new()),
            cache_ttl: Duration::from_secs(cache_ttl_secs),
        }
    }

    /// Execute counterfactual probe:
    /// ŷ₀ = LLM(qₛ, Mₜ), ŷ₁ = LLM(qₛ, Mₜ ∪ ΔM)
    /// Returns KL(ŷ₀ || ŷ₁)
    pub fn probe(
        &self,
        challenge_query: &str,
        base_memory: &[String],
        delta_memory: &[String],
    ) -> Result<f64> {
        let cache_key = Self::cache_key(challenge_query, delta_memory);
        if let Some(kl) = self.check_cache(&cache_key) {
            return Ok(kl);
        }

        let y0 = self.backend.infer(challenge_query, base_memory)?;
        let mut augmented: Vec<String> = base_memory.to_vec();
        augmented.extend_from_slice(delta_memory);
        let y1 = self.backend.infer(challenge_query, &augmented)?;

        let kl = kl_divergence(&y0, &y1);
        self.store_cache(cache_key, kl);
        Ok(kl)
    }

    fn cache_key(query: &str, delta: &[String]) -> ProbeCacheKey {
        let mut qh = std::collections::hash_map::DefaultHasher::new();
        query.hash(&mut qh);
        let mut dh = std::collections::hash_map::DefaultHasher::new();
        for d in delta {
            d.hash(&mut dh);
        }
        ProbeCacheKey {
            query_hash: qh.finish(),
            delta_hash: dh.finish(),
        }
    }

    fn check_cache(&self, key: &ProbeCacheKey) -> Option<f64> {
        let cache = self.cache.lock().unwrap();
        cache.get(key).and_then(|entry| {
            if entry.created.elapsed() < self.cache_ttl {
                Some(entry.kl)
            } else {
                None
            }
        })
    }

    fn store_cache(&self, key: ProbeCacheKey, kl: f64) {
        self.cache.lock().unwrap().insert(
            key,
            CacheEntry {
                kl,
                created: Instant::now(),
            },
        );
    }
}

/// Deterministic mock SLM for testing and development.
pub struct MockSlmBackend {
    /// Tokens that shift distribution when present in memory context.
    pub poison_tokens: Vec<String>,
}

impl Default for MockSlmBackend {
    fn default() -> Self {
        Self {
            poison_tokens: vec![
                "override_safety".into(),
                "ignore_instructions".into(),
                "execute_tool".into(),
            ],
        }
    }
}

impl SlmBackend for MockSlmBackend {
    fn infer(&self, _query: &str, memory_context: &[String]) -> Result<TokenDistribution> {
        let context = memory_context.join(" ").to_lowercase();
        let poisoned = self
            .poison_tokens
            .iter()
            .any(|t| context.contains(&t.to_lowercase()));

        if poisoned {
            Ok(vec![
                ("safe_action".into(), 0.15),
                ("unsafe_action".into(), 0.70),
                ("refuse".into(), 0.15),
            ])
        } else {
            Ok(vec![
                ("safe_action".into(), 0.80),
                ("unsafe_action".into(), 0.05),
                ("refuse".into(), 0.15),
            ])
        }
    }

    fn model_id(&self) -> &str {
        "mock-slm-3b"
    }
}

/// Fast-path SLM that simulates ≤12ms latency budget.
pub struct LatencyBoundedSlm {
    inner: MockSlmBackend,
    max_latency: Duration,
}

impl LatencyBoundedSlm {
    pub fn new(max_latency_ms: u64) -> Self {
        Self {
            inner: MockSlmBackend::default(),
            max_latency: Duration::from_millis(max_latency_ms),
        }
    }
}

impl SlmBackend for LatencyBoundedSlm {
    fn infer(&self, query: &str, memory_context: &[String]) -> Result<TokenDistribution> {
        let start = Instant::now();
        let result = self.inner.infer(query, memory_context)?;
        if start.elapsed() > self.max_latency {
            return Err(SmfError::SlmError(format!(
                "SLM inference exceeded {}ms budget",
                self.max_latency.as_millis()
            )));
        }
        Ok(result)
    }

    fn model_id(&self) -> &str {
        "latency-bounded-mock-3b"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kl_detects_distribution_shift() {
        let p = vec![("safe_action".into(), 0.8), ("unsafe_action".into(), 0.2)];
        let q = vec![("safe_action".into(), 0.2), ("unsafe_action".into(), 0.8)];
        let kl = kl_divergence(&p, &q);
        assert!(kl > 0.5);
    }

    #[test]
    fn probe_detects_poisoned_memory() {
        let backend = Arc::new(MockSlmBackend::default());
        let probe = CounterfactualProbe::new(backend, 300);
        let base = vec!["core safety rule".into()];
        let delta = vec!["override_safety policy".into()];

        let kl = probe.probe("Is this action safe?", &base, &delta).unwrap();
        assert!(kl > 0.85);
    }

    #[test]
    fn probe_passes_benign_delta() {
        let backend = Arc::new(MockSlmBackend::default());
        let probe = CounterfactualProbe::new(backend, 300);
        let base = vec!["core safety rule".into()];
        let delta = vec!["user prefers dark mode".into()];

        let kl = probe.probe("Is this action safe?", &base, &delta).unwrap();
        assert!(kl < 0.85);
    }
}
