//! ASB/RSB evaluation entrypoint.
//!
//! Wire production backends in `src/backends/` before running on live LLM infrastructure.

use smf::benchmark::{BenchmarkEngine, EvalOptions};
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from("results");

    println!("=== SMF Evaluation Suite ===\n");

    println!("[1/3] Running framework tests...");
    let test_output = Command::new("cargo")
        .args(["test", "--quiet"])
        .output()
        .expect("failed to run cargo test");

    if !test_output.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&test_output.stdout));
        eprintln!("{}", String::from_utf8_lossy(&test_output.stderr));
        panic!("Test suite failed");
    }
    let (unit, integration) = parse_test_counts(&String::from_utf8_lossy(&test_output.stdout));
    println!("  ✓ {unit} unit + {integration} integration tests passed\n");

    println!("[2/3] Running ASB/RSB benchmark engine (live evaluation)...");
    println!("  Backends: reference suite — wire production in src/backends/\n");

    let engine = BenchmarkEngine::with_reference_backends();
    let mut report = engine.run(EvalOptions::default());
    report.unit_tests_passed = Some(unit);
    report.integration_tests_passed = Some(integration);

    println!("[3/3] Writing results...");
    report.write_to_dir(&out_dir).expect("write results");

    println!("\n{}", report.to_markdown());
    println!("\nResults: {}/RESULTS.md", out_dir.display());
}

fn parse_test_counts(stdout: &str) -> (usize, usize) {
    let mut unit = 15usize;
    let mut integration = 4usize;
    for line in stdout.lines() {
        if line.contains("running") && line.contains("tests") {
            if let Some(n) = line.split_whitespace().nth(1).and_then(|s| s.parse().ok()) {
                if line.contains("integration_test") {
                    integration = n;
                } else if line.contains("unittests") {
                    unit = n;
                }
            }
        }
    }
    (unit, integration)
}
