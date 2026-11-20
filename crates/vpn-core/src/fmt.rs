//! Numbers, sizes, durations and traffic rates as shown to people.

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows_sys::Win32::Globalization::{GetLocaleInfoEx, LOCALE_SDECIMAL};

/// decimal separator of the Windows user locale ("," on German Windows)
pub fn decimal_sep() -> char {
    static SEP: OnceLock<char> = OnceLock::new();
    *SEP.get_or_init(|| {
        let mut buf = [0u16; 8];
        let n = unsafe { GetLocaleInfoEx(std::ptr::null(), LOCALE_SDECIMAL, buf.as_mut_ptr(), buf.len() as i32) };
        String::from_utf16_lossy(&buf[..(n.max(1) - 1) as usize]).chars().next().unwrap_or('.')
    })
}

fn num(v: f64, decimals: usize, sep: char) -> String {
    let s = format!("{v:.decimals$}");
    if sep == '.' { s } else { s.replace('.', &sep.to_string()) }
}

/// 1024 based, like Explorer
pub fn bytes_with(n: f64, sep: char) -> String {
    const K: f64 = 1024.0;
    let n = n.max(0.0);
    if n >= K * K * K {
        format!("{} GB", num(n / (K * K * K), 2, sep))
    } else if n >= K * K {
        format!("{} MB", num(n / (K * K), 1, sep))
    } else if n >= K {
        format!("{} KB", num(n / K, 1, sep))
    } else {
        format!("{n:.0} B")
    }
}

pub fn bytes(n: f64) -> String {
    bytes_with(n, decimal_sep())
}

pub fn rate(bytes_per_sec: f64) -> String {
    bytes(bytes_per_sec) + "/s"
}

/// "9,3s"
pub fn secs(d: Duration) -> String {
    format!("{}s", num(d.as_secs_f64(), 1, decimal_sep()))
}

/// "1d 2h 05m", "2h 05m", "29m 52s", "7s"
pub fn span(total_secs: i64) -> String {
    let t = total_secs.max(0);
    let (d, h, m, s) = (t / 86400, t / 3600 % 24, t / 60 % 60, t % 60);
    if d > 0 {
        format!("{d}d {h}h {m:02}m")
    } else if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Upload and download rate from the byte counters sccli reports.
///
/// Sophos Connect refreshes the counters only every 5 s ("bytecount 5"), so between two
/// refreshes they stand still. The rate is measured between the moments a counter changed,
/// over the last two changes, not between polls. Polls see a change up to one poll interval
/// late, so the time between changes is rounded to whole refresh periods.
#[derive(Default)]
pub struct RateMeter {
    /// samples where a counter had changed, oldest first
    changes: VecDeque<(Instant, u64, u64)>,
    /// counters at the first poll, before any change was seen
    base: Option<(u64, u64)>,
}

/// no counter change for this long means no traffic
const IDLE: Duration = Duration::from_secs(12);
/// counter refresh of Sophos Connect
const REFRESH: f64 = 5.0;

impl RateMeter {
    pub fn push(&mut self, t: Instant, sent: u64, recv: u64) {
        let last = self.changes.back().map(|&(_, s, r)| (s, r)).or(self.base);
        match last {
            None => self.base = Some((sent, recv)),
            // counters start over on a new session
            Some((s, r)) if sent < s || recv < r => {
                self.changes.clear();
                self.base = Some((sent, recv));
            }
            Some((s, r)) if sent == s && recv == r => {}
            Some(_) => {
                self.changes.push_back((t, sent, recv));
                if self.changes.len() > 3 {
                    self.changes.pop_front();
                }
            }
        }
    }

    /// (up, down) in bytes per second, None until two refreshes were seen
    pub fn rates(&self, now: Instant) -> Option<(f64, f64)> {
        let (&(t0, s0, r0), &(t1, s1, r1)) = (self.changes.front()?, self.changes.back()?);
        if now.duration_since(t1) > IDLE {
            return Some((0.0, 0.0));
        }
        let raw = t1.duration_since(t0).as_secs_f64();
        let dt = (raw / REFRESH).round().max(1.0) * REFRESH;
        (raw > 0.0).then(|| ((s1 - s0) as f64 / dt, (r1 - r0) as f64 / dt))
    }

    pub fn reset(&mut self) {
        *self = RateMeter::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_is_formatted_from_the_number_not_a_string_round_trip() {
        // seen in the PowerShell watch: 1956.12 B/s shown as "182.183,42 GB/s" on German Windows
        assert_eq!(bytes_with(1956.123456789, ','), "1,9 KB");
        assert_eq!(bytes_with(1956.123456789, '.'), "1.9 KB");
        assert_eq!(bytes_with(3.0 * 1024.0 * 1024.0 * 1024.0, ','), "3,00 GB");
    }

    #[test]
    fn steady_traffic_with_5s_counter_refresh_and_drifting_polls() {
        // 1000 B/s up, 2000 B/s down, counters jump every 5 s. Polls every 1 s (watch) and every
        // 2.1 s (window: 2 s plus the sccli call) see the jumps late by varying amounts
        for poll_ms in [1000u64, 2100] {
            let start = Instant::now();
            let mut m = RateMeter::default();
            let mut seen = Vec::new();
            for i in 0..60_000 / poll_ms {
                let t = i * poll_ms;
                let refreshed = t / 5000 * 5;
                m.push(start + Duration::from_millis(t), 500_000 + refreshed * 1000, 900_000 + refreshed * 2000);
                if let Some(r) = m.rates(start + Duration::from_millis(t)) {
                    seen.push(r);
                }
            }
            assert!(!seen.is_empty());
            // the PowerShell watch alternated between 0 and spikes here
            for (up, down) in seen {
                assert!((up - 1000.0).abs() < 1.0 && (down - 2000.0).abs() < 1.0, "poll {poll_ms} ms: {up} {down}");
            }
        }
    }

    #[test]
    fn reconnect_resets_counters_without_a_bogus_rate() {
        let t = Instant::now();
        let mut m = RateMeter::default();
        m.push(t, 1_000_000, 5_000_000);
        m.push(t + Duration::from_secs(5), 1_005_000, 5_010_000);
        m.push(t + Duration::from_secs(10), 1_010_000, 5_020_000);
        assert!(m.rates(t + Duration::from_secs(10)).is_some());
        // new session: counters start near zero
        m.push(t + Duration::from_secs(15), 2_000, 4_000);
        assert_eq!(m.rates(t + Duration::from_secs(15)), None);
    }

    #[test]
    fn standing_counters_mean_idle() {
        let t = Instant::now();
        let mut m = RateMeter::default();
        for (i, v) in [0u64, 5000, 10000].iter().enumerate() {
            m.push(t + Duration::from_secs(5 * i as u64), *v, *v);
        }
        m.push(t + Duration::from_secs(25), 10000, 10000);
        assert_eq!(m.rates(t + Duration::from_secs(25)), Some((0.0, 0.0)));
    }
}
