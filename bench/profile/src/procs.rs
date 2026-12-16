//! The relay's own CPU and memory, read from the kernel instead of asked of it.
//!
//! Linux only, on purpose: `/proc` is where these numbers are cheap and exact,
//! and the numbers that leave this harness are Linux numbers. A run elsewhere
//! gets `None` and the SUMMARY line says so rather than borrowing a figure.

/// Kernel clock ticks per second (`USER_HZ`). 100 on every architecture this
/// runs on; a driver that wants to be certain can pass `--clk-tck=`.
pub const CLK_TCK: u64 = 100;

/// `utime + stime` in clock ticks, or `None` outside Linux or for a dead pid.
pub fn cpu_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The comm field is parenthesised and may contain anything, spaces
        // included, so fields are counted from the last ')'.
        let rest = &stat[stat.rfind(')')? + 1..];
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let utime: u64 = fields.get(11)?.parse().ok()?;
        let stime: u64 = fields.get(12)?.parse().ok()?;
        Some(utime + stime)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

pub fn ticks_to_us(ticks: u64, clk_tck: u64) -> u64 {
    ticks.saturating_mul(1_000_000) / clk_tck
}

/// Resident set size in bytes from `/proc/<pid>/status`, or `None`.
pub fn rss_bytes(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
        let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kb * 1024)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}
