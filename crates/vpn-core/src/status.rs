//! Connection state as sccli reports it, and the connection we control.

use std::io;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, NaiveDateTime};

use crate::config::Config;
use crate::sccli::{self, Connection, Fields, Sccli};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Up,
    Down,
    /// connecting, reconnecting, anything unknown
    Busy,
}

/// Unknown states count as busy, never as down: `vpn up` resets a busy session first,
/// a half-open session treated as down would make the new login fail.
pub fn kind(state: &str) -> Kind {
    match state.trim().to_lowercase().as_str() {
        "connected" => Kind::Up,
        "" | "disconnected" | "disabled" | "not connected" | "none" | "off" | "idle" => Kind::Down,
        _ => Kind::Busy,
    }
}

/// "3 (connected)" from `get`, "connected" from `list`
pub fn state_name(v: &str) -> String {
    let v = v.trim();
    let name = match (v.find('('), v.rfind(')')) {
        (Some(a), Some(b)) if b > a => &v[a + 1..b],
        _ => v,
    };
    name.trim().to_lowercase()
}

/// what `sccli get -n <name>` says about a connection
#[derive(Clone, Debug, Default)]
pub struct Details {
    pub state: String,
    pub ip: String,
    pub dns: Vec<String>,
    pub dns_suffixes: Vec<String>,
    pub since: Option<DateTime<Local>>,
    pub sent: u64,
    pub recv: u64,
}

impl Details {
    pub fn from_fields(f: &Fields) -> Details {
        let num = |k| f.get(k).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        Details {
            state: state_name(f.get("VPN State").unwrap_or("")),
            ip: f.get("Virtual IP").unwrap_or("").to_owned(),
            dns: bracket_list(f.get("DNS Servers").unwrap_or("")),
            dns_suffixes: bracket_list(f.get("DNS Suffixes").unwrap_or("")),
            since: f.get("Connected").and_then(epoch),
            sent: num("Bytes Sent"),
            recv: num("Bytes Received"),
        }
    }

    pub fn kind(&self) -> Kind {
        kind(&self.state)
    }
}

/// "[10.0.0.53, 10.0.0.54]"
fn bracket_list(v: &str) -> Vec<String> {
    v.trim_matches(|c| c == '[' || c == ']' || c == ' ')
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// "1794836569 (Mon Nov 16 14:42:49 2026)", 0 = not connected
pub fn epoch(v: &str) -> Option<DateTime<Local>> {
    let digits: String = v.trim().chars().take_while(char::is_ascii_digit).collect();
    let secs: i64 = digits.parse().ok().filter(|s| *s > 0)?;
    DateTime::from_timestamp(secs, 0).map(|t| t.with_timezone(&Local))
}

/// ctime style "Mon Nov 16 14:42:55 2026" (local time), days below 10 are space padded
pub fn ctime(v: &str) -> Option<NaiveDateTime> {
    let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
    NaiveDateTime::parse_from_str(&v, "%a %b %e %H:%M:%S %Y").ok()
}

/// `get -n <name>`: IP, DNS, since, counters. No state, the full get has no Dynamic section
pub fn details(sc: &Sccli, name: &str) -> io::Result<(sccli::Output, Details)> {
    get(sc, &["get", "-n", name])
}

/// `get -n <name> -t dynamic`: state, IP, counters
pub fn dynamic(sc: &Sccli, name: &str) -> io::Result<(sccli::Output, Details)> {
    get(sc, &["get", "-n", name, "-t", "dynamic"])
}

/// `get -n <name> -t endpoints`: connected since
pub fn since(sc: &Sccli, name: &str) -> Option<DateTime<Local>> {
    get(sc, &["get", "-n", name, "-t", "endpoints"]).ok().and_then(|(_, d)| d.since)
}

fn get(sc: &Sccli, args: &[&str]) -> io::Result<(sccli::Output, Details)> {
    let out = sc.run(args)?;
    let d = Details::from_fields(&Fields::parse(&out.lines));
    Ok((out, d))
}

pub fn list(sc: &Sccli) -> Result<Vec<Connection>, Problem> {
    let out = sc.run(&["list", "-d"]).map_err(Problem::Spawn)?;
    if !out.ok() {
        return Err(Problem::Sccli(out.code));
    }
    Ok(sccli::parse_list(&out.lines))
}

/// busy for longer than this: the Sophos Connect service hangs
pub const STUCK_AFTER: Duration = Duration::from_secs(60);

/// `list`, repeated while Sophos Connect is busy with a disconnect. No pause between the calls:
/// each one blocks until the service is free or drops it. `waiting` gets the time spent.
pub fn list_patient(
    sc: &Sccli,
    limit: Duration,
    waiting: &mut dyn FnMut(Duration),
) -> Result<Vec<Connection>, Problem> {
    let t0 = Instant::now();
    loop {
        let call = {
            let sc = sc.clone();
            std::thread::spawn(move || list(&sc))
        };
        while !call.is_finished() {
            waiting(t0.elapsed());
            std::thread::sleep(Duration::from_millis(80));
        }
        match call.join() {
            Ok(Err(Problem::Sccli(sccli::BUSY))) if t0.elapsed() < limit => {}
            Ok(Err(Problem::Sccli(sccli::BUSY))) => return Err(Problem::Stuck),
            Ok(result) => return result,
            Err(_) => return Err(Problem::Spawn(io::Error::other("sccli call failed"))),
        }
    }
}

#[derive(Debug)]
pub enum Problem {
    Spawn(io::Error),
    Sccli(i32),
    NoConnections,
    /// more than one connection and none chosen yet
    Choose(Vec<Connection>),
    /// busy with a disconnect for longer than STUCK_AFTER
    Stuck,
}

impl Problem {
    pub fn message(&self) -> String {
        match self {
            Problem::Spawn(e) => format!("sccli.exe could not be started: {e}"),
            Problem::Sccli(c) => format!("sccli list failed: {}", sccli::error_text(*c)),
            Problem::NoConnections => {
                "Sophos Connect has no connections. Import the provisioning file first (vpn import <file>).".into()
            }
            Problem::Choose(_) => "Several Sophos Connect connections. Choose one with: vpn use".into(),
            Problem::Stuck => STUCK.into(),
        }
    }

    pub fn hint(&self) -> Option<&'static str> {
        match self {
            Problem::Sccli(c) if sccli::service_down(*c) => {
                Some("Is the Sophos Connect service running? (services.msc)")
            }
            Problem::Stuck => Some(STUCK_HINT),
            _ => None,
        }
    }

    /// Sophos Connect is still finishing a disconnect, worth asking again
    pub fn busy(&self) -> bool {
        matches!(self, Problem::Sccli(sccli::BUSY))
    }
}

pub const STUCK: &str = "Sophos Connect has not answered for a minute, its service hangs.";
pub const STUCK_HINT: &str = "Restart Windows to get it working again. Unfortunately there is no other fix :(";

/// The connection we control: the configured one, else the only one. Remembered in the config.
pub fn resolve(list: Vec<Connection>, cfg: &mut Config) -> Result<Connection, Problem> {
    if list.is_empty() {
        return Err(Problem::NoConnections);
    }
    if let Some(c) = list.iter().find(|c| !cfg.connection.is_empty() && c.name == cfg.connection) {
        return Ok(c.clone());
    }
    if list.len() == 1 {
        let c = list.into_iter().next().unwrap_or_default();
        cfg.connection = c.name.clone();
        return Ok(c);
    }
    Err(Problem::Choose(list))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctime_with_space_padded_day() {
        // sccli prints "Tue Nov  3 09:05:01 2026" in the first nine days of a month
        let t = ctime("Tue Nov  3 09:05:01 2026").unwrap();
        assert_eq!(t.format("%Y-%m-%d %H:%M").to_string(), "2026-11-03 09:05");
        assert!(ctime("Mon Nov 16 14:42:55 2026").is_some());
    }

    #[test]
    fn unknown_states_are_busy_not_down() {
        assert_eq!(kind("reconnecting"), Kind::Busy);
        assert_eq!(kind("some future state"), Kind::Busy);
        assert_eq!(kind(&state_name("0 (disconnected)")), Kind::Down);
        assert_eq!(kind(&state_name("3 (connected)")), Kind::Up);
    }

    #[test]
    fn a_dropped_configured_connection_falls_back_to_the_only_one() {
        // the profile was re-imported under a new name: don't get stuck on the old one
        let mut cfg = Config { connection: "old-gateway".into(), ..Config::default() };
        let list = vec![Connection { name: "new-gateway".into(), fields: vec![] }];
        assert_eq!(resolve(list, &mut cfg).unwrap().name, "new-gateway");
        assert_eq!(cfg.connection, "new-gateway");
    }
}
