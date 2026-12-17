mod tests {
    #[test]
    fn prometheus_bounds_are_inclusive_and_cumulative() {
        let hist = super::Hist::new();
        for us in [0, 1, 2, 3, 4, 1 << 32] {
            hist.record(std::time::Duration::from_micros(us));
        }
        let mut out = String::new();
        hist.export(&mut out, "test_seconds");
        assert!(out.contains("test_seconds_bucket{le=\"0\"} 1\n"));
        assert!(out.contains("test_seconds_bucket{le=\"0.000003\"} 4\n"));
        assert!(out.contains("test_seconds_bucket{le=\"+Inf\"} 6\n"));
        assert!(out.contains("test_seconds_count{} 6\n"));
    }

    use super::*;

    #[test]
    fn phase_buckets_capture_grant_tail() {
        let h = Hist::new();
        for _ in 0..990 {
            h.record(Duration::from_micros(1));
        }
        let before = h.phase_json();
        for _ in 0..9 {
            h.record(Duration::from_micros(8));
        }
        h.record(Duration::from_micros(64));
        let after = h.phase_json();
        assert_eq!(after["count"], 1000);
        assert_eq!(after["sum_us"], 1126);
        assert_eq!(after["p99_us_under"], 2);
        assert_eq!(after["p999_us_under"], 16);
        let delta: Vec<_> = (0..32)
            .map(|i| after["buckets"][i].as_u64().unwrap() - before["buckets"][i].as_u64().unwrap())
            .collect();
        assert_eq!(Hist::quantile(&delta, 0.99), 128);
    }

    #[test]
    fn quantiles_are_bucket_bounds() {
        let h = Hist::new();
        for us in [0, 1, 3, 100, 100, 100, 100, 100, 100, 5000] {
            h.record(Duration::from_micros(us));
        }
        let v = h.json();
        assert_eq!(v["count"], 10);
        assert_eq!(v["p50_us_under"], 128);
        assert_eq!(v["p99_us_under"], 8192);
        assert_eq!(v["max_us_under"], 8192);
    }
}
