//! Latency aggregates for the candlestick charts.
//!
//! Traceroute RTT is the round trip from this host to a hop, not the delay of
//! the link between two hops (queueing and asymmetric return paths make the
//! difference of two RTTs a poor edge metric). Samples are therefore stored
//! on the responding node. The incoming edge carries the same sample so a
//! chart on the edge matches the hop you land on, which is what operators
//! usually mean by "how slow is this step".
//!
//! p90 uses the nearest-rank method: sort the successful RTTs and take index
//! `ceil(0.90 * n) - 1`. Losses are counted beside the percentile and are not
//! given a fake RTT, because a timeout is not a large number — it is a
//! missing reply. Empty buckets are omitted so the chart shows gaps instead
//! of zero candles.

use crate::model::{LatencyBucket, LatencySummary};

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub ts_ms: i64,
    /// `None` means the probe at this timestamp got no reply.
    pub rtt_us: Option<u64>,
}

/// Nearest-rank percentile. `p` is in percent, so 90.0 is p90.
/// `samples` must already be sorted ascending.
pub fn percentile_nearest_rank(sorted_asc: &[u64], p: f64) -> Option<u64> {
    if sorted_asc.is_empty() || !(0.0..=100.0).contains(&p) {
        return None;
    }
    let n = sorted_asc.len() as f64;
    let rank = ((p / 100.0) * n).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted_asc.len() - 1);
    Some(sorted_asc[idx])
}

pub fn summarize(samples: &[Sample]) -> LatencySummary {
    let rtts: Vec<u64> = samples.iter().filter_map(|s| s.rtt_us).collect();
    let losses = samples.iter().filter(|s| s.rtt_us.is_none()).count() as u64;
    let responded = rtts.len() as u64;
    let total = responded + losses;
    let loss_pct = if total == 0 {
        0.0
    } else {
        (losses as f64) * 100.0 / (total as f64)
    };
    if rtts.is_empty() {
        return LatencySummary {
            min_us: None,
            max_us: None,
            avg_us: None,
            p90_us: None,
            samples: 0,
            losses,
            loss_pct,
        };
    }
    let min_us = rtts.iter().copied().min();
    let max_us = rtts.iter().copied().max();
    let sum: u128 = rtts.iter().map(|v| *v as u128).sum();
    let avg_us = Some(sum as f64 / rtts.len() as f64);
    let mut sorted = rtts;
    sorted.sort_unstable();
    LatencySummary {
        min_us,
        max_us,
        avg_us,
        p90_us: percentile_nearest_rank(&sorted, 90.0),
        samples: responded,
        losses,
        loss_pct,
    }
}

/// Group samples into buckets aligned to the unix epoch.
///
/// Alignment (rather than "buckets start at the first sample") keeps a chart
/// stable when the window scrolls: a sample does not jump from one candle to
/// the next just because an older sample aged out.
pub fn aggregate_buckets(samples: &[Sample], bucket_ms: i64) -> Vec<LatencyBucket> {
    if bucket_ms <= 0 || samples.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<Sample> = samples.to_vec();
    ordered.sort_by_key(|s| s.ts_ms);
    let mut out: Vec<LatencyBucket> = Vec::new();
    let mut current_start: Option<i64> = None;
    let mut group: Vec<Sample> = Vec::new();

    let flush = |start: i64, group: &mut Vec<Sample>, out: &mut Vec<LatencyBucket>| {
        if group.is_empty() {
            return;
        }
        let summary = summarize(group);
        out.push(LatencyBucket {
            start_ms: start,
            end_ms: start + bucket_ms,
            min_us: summary.min_us,
            max_us: summary.max_us,
            avg_us: summary.avg_us,
            p90_us: summary.p90_us,
            samples: summary.samples,
            losses: summary.losses,
        });
        group.clear();
    };

    for sample in ordered {
        let start = bucket_start(sample.ts_ms, bucket_ms);
        match current_start {
            None => {
                current_start = Some(start);
                group.push(sample);
            }
            Some(cur) if cur == start => group.push(sample),
            Some(cur) => {
                flush(cur, &mut group, &mut out);
                current_start = Some(start);
                group.push(sample);
            }
        }
    }
    if let Some(cur) = current_start {
        flush(cur, &mut group, &mut out);
    }
    out
}

pub fn bucket_start(ts_ms: i64, bucket_ms: i64) -> i64 {
    ts_ms.div_euclid(bucket_ms) * bucket_ms
}

/// A spike is an RTT well above the recent average, and above a floor so that
/// noise on a 1 ms LAN hop does not page anyone. `baseline_avg_us` is the
/// average of earlier successful samples, not including the point under test.
pub fn is_latency_spike(
    rtt_us: u64,
    baseline_avg_us: Option<f64>,
    floor_us: u64,
    factor: f64,
) -> bool {
    let Some(avg) = baseline_avg_us else {
        return false;
    };
    if avg <= 0.0 || factor <= 0.0 {
        return false;
    }
    (rtt_us as f64) > factor * avg && rtt_us > floor_us
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_p90() {
        // 1..=10, ceil(0.9*10)-1 = 8, value 9.
        let samples: Vec<u64> = (1..=10).collect();
        assert_eq!(percentile_nearest_rank(&samples, 90.0), Some(9));
        assert_eq!(percentile_nearest_rank(&[42], 90.0), Some(42));
        assert_eq!(percentile_nearest_rank(&[], 90.0), None);
    }

    #[test]
    fn summary_ignores_losses_in_the_percentile() {
        let samples = vec![
            Sample {
                ts_ms: 1,
                rtt_us: Some(1000),
            },
            Sample {
                ts_ms: 2,
                rtt_us: Some(2000),
            },
            Sample {
                ts_ms: 3,
                rtt_us: Some(3000),
            },
            Sample {
                ts_ms: 4,
                rtt_us: Some(4000),
            },
            Sample {
                ts_ms: 5,
                rtt_us: Some(10_000),
            },
            Sample {
                ts_ms: 6,
                rtt_us: None,
            },
        ];
        let s = summarize(&samples);
        assert_eq!(s.samples, 5);
        assert_eq!(s.losses, 1);
        assert_eq!(s.min_us, Some(1000));
        assert_eq!(s.max_us, Some(10_000));
        assert_eq!(s.p90_us, Some(10_000));
        assert!((s.loss_pct - (100.0 / 6.0)).abs() < 1e-9);
        assert!(s.avg_us.unwrap() > 1000.0);
    }

    #[test]
    fn buckets_align_to_epoch_and_skip_empties() {
        let bucket = 100;
        let samples = vec![
            Sample {
                ts_ms: 50,
                rtt_us: Some(10),
            },
            Sample {
                ts_ms: 80,
                rtt_us: Some(30),
            },
            Sample {
                ts_ms: 90,
                rtt_us: None,
            },
            Sample {
                ts_ms: 250,
                rtt_us: Some(5),
            },
        ];
        let buckets = aggregate_buckets(&samples, bucket);
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].start_ms, 0);
        assert_eq!(buckets[0].min_us, Some(10));
        assert_eq!(buckets[0].max_us, Some(30));
        assert_eq!(buckets[0].samples, 2);
        assert_eq!(buckets[0].losses, 1);
        assert_eq!(buckets[0].p90_us, Some(30));
        assert_eq!(buckets[1].start_ms, 200);
        assert_eq!(buckets[1].min_us, Some(5));
        // The gap (100..200) is not emitted.
        assert_ne!(buckets[1].start_ms, 100);
    }

    #[test]
    fn spike_needs_a_baseline_and_a_floor() {
        assert!(!is_latency_spike(100_000, None, 20_000, 2.0));
        assert!(!is_latency_spike(5_000, Some(1_000.0), 20_000, 2.0));
        assert!(!is_latency_spike(15_000, Some(10_000.0), 1_000, 2.0));
        assert!(is_latency_spike(50_000, Some(10_000.0), 20_000, 2.0));
    }
}
