//! A distribution that keeps every sample: for tail latency the tail is the
//! measurement, and a mean over a bimodal set describes neither mode.

pub struct Dist {
    samples: Vec<u64>,
}

impl Dist {
    pub fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    pub fn push(&mut self, value: u64) {
        self.samples.push(value);
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn sum(&self) -> u64 {
        self.samples.iter().sum()
    }

    fn sorted(&self) -> Vec<u64> {
        let mut copy = self.samples.clone();
        copy.sort_unstable();
        copy
    }

    /// Nearest-rank percentile: the smallest sample at or above `p` of the
    /// distribution. No interpolation, because a latency that happened is the
    /// number a user waited.
    pub fn pct(&self, p: u64) -> u64 {
        if self.samples.is_empty() {
            return 0;
        }
        let sorted = self.sorted();
        let rank = ((p as f64 / 100.0) * sorted.len() as f64).ceil() as usize;
        sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
    }

    pub fn max(&self) -> u64 {
        self.samples.iter().copied().max().unwrap_or(0)
    }

    /// `p50_us=… p90_us=… p99_us=… max_us=…` — one fragment a driver can append
    /// to a SUMMARY line without parsing a table.
    pub fn line(&self, unit: &str) -> String {
        format!(
            "n={} p50_{u}={} p90_{u}={} p99_{u}={} max_{u}={} mean_{u}={}",
            self.len(),
            self.pct(50),
            self.pct(90),
            self.pct(99),
            self.max(),
            if self.len() == 0 {
                0
            } else {
                self.sum() / self.len() as u64
            },
            u = unit
        )
    }
}
