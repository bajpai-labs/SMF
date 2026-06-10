//! Latency measurement backend (Table X).
//!
//! ## Wire production cluster profile below
//!
//! ```ignore
//! use smf::backends::latency::LatencyBackend;
//! use smf::benchmark::latency::LatencyReport;
//!
//! pub struct A100ClusterProfile;
//!
//! impl LatencyBackend for A100ClusterProfile {
//!     fn measure(&self, samples: usize) -> LatencyReport {
//!         // Benchmark on target hardware (OpenSSL 3.0, HotStuff cluster, etc.)
//!         smf::benchmark::latency::measure_all(samples)
//!     }
//! }
//! ```

use crate::benchmark::latency::{measure_all, LatencyReport};

/// Hardware latency profiling surface.
pub trait LatencyBackend: Send + Sync {
    fn measure(&self, samples: usize) -> LatencyReport;
}

/// Reference latency backend — measures local SMF component timings.
pub struct ReferenceLatencyBackend;

impl LatencyBackend for ReferenceLatencyBackend {
    fn measure(&self, samples: usize) -> LatencyReport {
        measure_all(samples)
    }
}
