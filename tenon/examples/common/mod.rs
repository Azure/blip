use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Coordinate wall clocks once, after fixture setup. Measure elapsed time on the
// monotonic clock, and report actual starts so a driver pause stays visible.
pub async fn start() -> Result<Instant, String> {
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string());
    if let Some(epoch) = std::env::var_os("TENON_BENCH_START") {
        let secs =
            epoch.to_str().and_then(|s| s.parse().ok()).ok_or("invalid TENON_BENCH_START")?;
        let wait = Duration::from_secs(secs).checked_sub(now()?).ok_or("missed benchmark start")?;
        tokio::time::sleep(wait).await;
    }
    println!("start_us={}", now()?.as_micros());
    Ok(Instant::now())
}
