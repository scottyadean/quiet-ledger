//! Compare signature schemes: sizes, signing time, verification throughput.

use std::time::{Duration, Instant};

use serde::Serialize;

use ql_core::{Address, Scheme, SignedTransfer, Transfer};

use crate::BoxResult;
use crate::metrics::{mean_ms, ops_per_sec};

#[derive(Debug, Serialize)]
pub struct BenchResult {
    pub scheme: &'static str,
    pub iterations: u32,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    pub signed_transfer_bytes: usize,
    pub sign_ms_mean: f64,
    pub verify_ms_mean: f64,
    pub verify_per_sec: f64,
}

pub fn bench_scheme(scheme: Scheme, iterations: u32) -> BoxResult<BenchResult> {
    let iterations = iterations.max(1);
    let from = scheme.generate()?;
    let to = scheme.generate()?;
    let base = Transfer {
        chain_id: "ql-bench".into(),
        sender: Address::of(&from),
        recipient: Address::of(&to),
        amount: 10,
        nonce: 0,
    };

    let mut signed = Vec::with_capacity(iterations as usize);
    let start = Instant::now();
    for nonce in 0..u64::from(iterations) {
        let t = Transfer { nonce, ..base.clone() };
        signed.push(SignedTransfer::sign(t, &from)?);
    }
    let sign_total = start.elapsed();

    let mut verify_total = Duration::ZERO;
    for st in &signed {
        let start = Instant::now();
        st.verify()?;
        verify_total += start.elapsed();
    }

    let sample = &signed[0];
    Ok(BenchResult {
        scheme: scheme.name(),
        iterations,
        public_key_bytes: sample.public_key.len(),
        signature_bytes: sample.signature.len(),
        signed_transfer_bytes: sample.wire_size(),
        sign_ms_mean: mean_ms(sign_total, iterations),
        verify_ms_mean: mean_ms(verify_total, iterations),
        verify_per_sec: ops_per_sec(verify_total, iterations),
    })
}

pub fn bench_all(iterations: u32) -> BoxResult<Vec<BenchResult>> {
    Scheme::ALL.iter().map(|s| bench_scheme(*s, iterations)).collect()
}

pub fn print_table(results: &[BenchResult]) {
    println!(
        "{:<20} {:>8} {:>9} {:>10} {:>12} {:>12} {:>12}",
        "scheme", "pk B", "sig B", "tx B", "sign ms", "verify ms", "verify/s"
    );
    for r in results {
        println!(
            "{:<20} {:>8} {:>9} {:>10} {:>12.3} {:>12.3} {:>12.0}",
            r.scheme, r.public_key_bytes, r.signature_bytes, r.signed_transfer_bytes,
            r.sign_ms_mean, r.verify_ms_mean, r.verify_per_sec
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_reports_expected_sizes() {
        let r = bench_scheme(Scheme::MlDsa44, 2).unwrap();
        assert_eq!(r.signature_bytes, 2420);
        assert_eq!(r.public_key_bytes, 1312);
        assert!(r.signed_transfer_bytes > r.signature_bytes + r.public_key_bytes);
        assert!(r.verify_per_sec > 0.0);
    }
}
