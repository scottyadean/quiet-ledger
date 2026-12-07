//! Timing helpers used by the CLI, web UI and benchmark.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Duration as fractional milliseconds.
pub fn duration_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Run `f` and return its result plus the elapsed milliseconds.
pub fn timed<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let start = Instant::now();
    let out = f();
    (out, duration_ms(start.elapsed()))
}

/// Mean milliseconds per operation.
pub fn mean_ms(total: Duration, ops: u32) -> f64 {
    if ops == 0 { 0.0 } else { duration_ms(total) / f64::from(ops) }
}

/// Operations per second.
pub fn ops_per_sec(total: Duration, ops: u32) -> f64 {
    let secs = total.as_secs_f64();
    if secs == 0.0 { 0.0 } else { f64::from(ops) / secs }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates() {
        let d = Duration::from_millis(500);
        assert_eq!(mean_ms(d, 5), 100.0);
        assert_eq!(ops_per_sec(d, 5), 10.0);
        assert_eq!(mean_ms(d, 0), 0.0);
        assert_eq!(ops_per_sec(Duration::ZERO, 5), 0.0);
        assert_eq!(duration_ms(Duration::from_micros(1500)), 1.5);
    }

    #[test]
    fn timed_returns_value() {
        let (v, ms) = timed(|| 7);
        assert_eq!(v, 7);
        assert!(ms >= 0.0);
    }
}
