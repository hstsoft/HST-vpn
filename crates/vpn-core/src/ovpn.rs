//! The OpenVPN log Sophos Connect writes (openvpn.log, openvpn.log.old). Read-only.
//!
//! Lines look like "2026-11-17 10:24:42 MANAGEMENT: >STATE:1794907482,AUTH,,,,,,".
//! Sophos masks the password there ("password [...]").

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use chrono::NaiveDateTime;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};

/// open a log the VPN service keeps open for writing
fn open_shared(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).open(path)
}

/// whole file, empty if missing
pub fn read_text(path: &Path) -> String {
    let mut buf = Vec::new();
    if let Ok(mut f) = open_shared(path) {
        let _ = f.read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// path of the rotated log next to it
pub fn old_log(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".old");
    PathBuf::from(p)
}

/// "2026-11-17 10:24:42 message"
pub fn parse_line(line: &str) -> Option<(NaiveDateTime, &str)> {
    let ts = line.get(..19)?;
    let t = NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S").ok()?;
    Some((t, line.get(20..).unwrap_or("")))
}

/// Reads only what was appended since the last call. A half-written last line waits for
/// the next call. A shorter or recreated file counts as rotated and is read from the start.
pub struct LogTail {
    path: PathBuf,
    offset: u64,
    created: u64,
    partial: Vec<u8>,
}

impl LogTail {
    /// start at the current end, so only new lines are returned
    pub fn at_end(path: &Path) -> LogTail {
        let (len, created) = std::fs::metadata(path).map(|m| (m.len(), m.creation_time())).unwrap_or((0, 0));
        // the directory entry lags while the service writes, the open file knows the real length
        let len = open_shared(path).and_then(|f| f.metadata()).map(|m| m.len()).unwrap_or(len);
        LogTail { path: path.to_owned(), offset: len, created, partial: Vec::new() }
    }

    pub fn read_new(&mut self) -> Vec<String> {
        let Ok(mut f) = open_shared(&self.path) else { return Vec::new() };
        let Ok(meta) = f.metadata() else { return Vec::new() };
        if meta.len() < self.offset || meta.creation_time() != self.created {
            self.offset = 0;
            self.created = meta.creation_time();
            self.partial.clear();
        }
        let mut buf = Vec::new();
        if f.seek(SeekFrom::Start(self.offset)).is_err() || f.read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        self.offset += buf.len() as u64;
        self.partial.extend_from_slice(&buf);
        let Some(last_nl) = self.partial.iter().rposition(|b| *b == b'\n') else { return Vec::new() };
        let rest = self.partial.split_off(last_nl + 1);
        let done = std::mem::replace(&mut self.partial, rest);
        String::from_utf8_lossy(&done).lines().map(|l| l.trim_end().to_owned()).filter(|l| !l.is_empty()).collect()
    }
}

/// OpenVPN states that mean a connect attempt is under way
const ATTEMPT_STATES: [&str; 8] =
    ["RESOLVE", "TCP_CONNECT", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES", "CONNECTED"];

/// what the log told us about one connect attempt
#[derive(Clone, Debug, Default)]
pub struct Events {
    pub stage: Option<String>,
    pub ip: Option<String>,
    pub started: bool,
    pub connected: bool,
    pub exited: bool,
    pub auth_failed: bool,
    pub errors: Vec<String>,
}

impl Events {
    pub fn feed(&mut self, msg: &str) {
        if let Some((st, _desc, ip)) = state_line(msg) {
            if ATTEMPT_STATES.contains(&st) {
                self.started = true;
            }
            // an EXITING left over from the previous session is no failure of this attempt
            if st == "EXITING" && self.started && !self.connected {
                self.exited = true;
            }
            if st == "CONNECTED" {
                self.connected = true;
            }
            if !ip.is_empty() {
                self.ip = Some(ip.to_owned());
            }
            self.stage = Some(st.to_owned());
        } else if msg.contains("AUTH_FAILED") {
            self.auth_failed = true;
        } else if is_error(msg) {
            self.errors.push(msg.to_owned());
        }
    }
}

/// ">STATE:<time>,<state>,<detail>,<local ip>,..." -> (state, detail, local ip)
pub fn state_line(msg: &str) -> Option<(&str, &str, &str)> {
    let rest = &msg[msg.find(">STATE:")? + 7..];
    let mut parts = rest.split(',');
    let _time = parts.next()?;
    let st = parts.next()?;
    Some((st, parts.next().unwrap_or(""), parts.next().unwrap_or("")))
}

/// Tells a requested disconnect from a drop: a disable by any program ends OpenVPN with SIGTERM,
/// a drop logs SIGUSR1 and a fatal error.
#[derive(Clone, Copy, Debug, Default)]
pub struct StopRequest {
    seen: bool,
}

impl StopRequest {
    pub fn feed(&mut self, line: &str) {
        if line.contains("SIGTERM") {
            self.seen = true;
        } else if state_line(line).is_some_and(|(st, _, _)| st == "CONNECTED") {
            self.seen = false;
        }
    }

    /// the last session ended on request, no new one is up yet
    pub fn seen(&self) -> bool {
        self.seen
    }
}

/// OpenVPN closed the tunnel adapter
pub fn tunnel_closed(line: &str) -> bool {
    line.contains("Closing TUN/TAP interface") || state_line(line).is_some_and(|(st, _, _)| st == "EXITING")
}

fn is_error(msg: &str) -> bool {
    ["TLS Error", "TLS key negotiation failed", "Exiting due to", "ERROR:", "Fatal"].iter().any(|p| msg.contains(p))
}

/// what a stage looks like in the progress line
pub fn stage_label(stage: Option<&str>) -> &'static str {
    match stage.unwrap_or("") {
        "RESOLVE" => "resolving gateway",
        "TCP_CONNECT" => "connecting",
        "WAIT" => "waiting for gateway",
        "AUTH" => "authenticating",
        "GET_CONFIG" => "getting config",
        "ASSIGN_IP" => "assigning IP",
        "ADD_ROUTES" => "adding routes",
        "CONNECTED" => "connected",
        "RECONNECTING" => "reconnecting",
        "EXITING" => "exiting",
        _ => "starting",
    }
}

/// the VPN username Sophos Connect used last ("CMD 'username "Auth" vpn-jdoe'")
pub fn last_username(text: &str) -> Option<String> {
    const KEY: &str = "CMD 'username \"Auth\" ";
    let start = text.rfind(KEY)? + KEY.len();
    let end = text[start..].find('\'')? + start;
    let u = text[start..end].trim().trim_matches('"').trim();
    (!u.is_empty()).then(|| u.to_owned())
}

/// gateway policy from the last PUSH_REPLY
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    /// (seconds, bytes): drop after this long with less traffic
    pub idle: Option<(u32, u64)>,
    pub ping_restart: Option<u32>,
    /// networks routed through the tunnel, "10.20.0.0/22"
    pub routes: Vec<String>,
}

pub fn last_policy(text: &str) -> Option<Policy> {
    let start = text.rfind("PUSH_REPLY,")? + "PUSH_REPLY,".len();
    let end = text[start..].find('\'').map_or(text.len(), |e| e + start);
    let mut p = Policy::default();
    for opt in text[start..end].split(',') {
        let w: Vec<&str> = opt.split_whitespace().collect();
        match w.as_slice() {
            ["inactive", secs, bytes, ..] => p.idle = secs.parse().ok().zip(bytes.parse().ok()),
            ["inactive", secs] => p.idle = secs.parse().ok().map(|s| (s, 0)),
            ["ping-restart", s, ..] => p.ping_restart = s.parse().ok(),
            // "route remote_host 255.255.255.255 net_gateway" keeps the gateway itself off the tunnel
            ["route", net, mask, ..] if net.parse::<std::net::Ipv4Addr>().is_ok() => {
                if let Some(bits) = prefix_len(mask) {
                    p.routes.push(format!("{net}/{bits}"));
                }
            }
            _ => {}
        }
    }
    Some(p)
}

/// "255.255.252.0" -> 22, None for anything that isn't a netmask
fn prefix_len(mask: &str) -> Option<u32> {
    let ip: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(ip);
    (bits.leading_ones() + bits.trailing_zeros() == 32).then_some(bits.leading_ones())
}

/// lines `vpn log` shows without -r
pub fn is_event(msg: &str) -> bool {
    [
        ">STATE:",
        "AUTH_FAILED",
        "Inactivity timeout",
        "Initialization Sequence Completed",
        "Connection reset",
        "SIGTERM[",
        "process exiting",
    ]
    .iter()
    .any(|p| msg.contains(p))
        || is_error(msg)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Good,
    Warn,
    Bad,
}

pub fn tone(msg: &str) -> Tone {
    if let Some((st, _, _)) = state_line(msg) {
        return match st {
            "CONNECTED" => Tone::Good,
            "EXITING" | "RECONNECTING" => Tone::Warn,
            _ => Tone::Plain,
        };
    }
    if msg.contains("AUTH_FAILED") || is_error(msg) || msg.contains("negotiation failed") {
        Tone::Bad
    } else if ["Inactivity", "restart", "SIGTERM", "exiting"].iter().any(|p| msg.contains(p)) {
        Tone::Warn
    } else if msg.contains("Initialization Sequence Completed") {
        Tone::Good
    } else {
        Tone::Plain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previous_session_exit_is_not_a_failure() {
        // the disconnect of the last session is logged right before the new attempt
        let mut ev = Events::default();
        for m in [
            "MANAGEMENT: >STATE:1794907635,EXITING,exit-with-notification,,,,,",
            "MANAGEMENT: >STATE:1794907731,WAIT,,,,,,",
            "MANAGEMENT: >STATE:1794907731,AUTH,,,,,,",
            "MANAGEMENT: >STATE:1794907733,ASSIGN_IP,,10.0.0.2,,,,",
        ] {
            ev.feed(m);
        }
        assert!(ev.started && !ev.exited && !ev.connected);
        assert_eq!(ev.ip.as_deref(), Some("10.0.0.2"));
        assert_eq!(stage_label(ev.stage.as_deref()), "assigning IP");
    }

    #[test]
    fn exit_during_setup_and_auth_failure() {
        let mut ev = Events::default();
        ev.feed("MANAGEMENT: >STATE:1794907731,AUTH,,,,,,");
        ev.feed("AUTH: Received control message: AUTH_FAILED");
        ev.feed("MANAGEMENT: >STATE:1794907732,EXITING,auth-failure,,,,,");
        assert!(ev.auth_failed && ev.exited);
    }

    #[test]
    fn requested_disconnect_is_no_drop() {
        // real lines: `vpn re`, then a drop on the new session
        let mut stop = StopRequest::default();
        stop.feed("2026-12-21 17:30:44 SIGTERM received, sending exit notification to peer");
        assert!(stop.seen());
        stop.feed("2026-12-21 17:31:08 MANAGEMENT: >STATE:1797868268,CONNECTED,SUCCESS,10.0.0.2,203.0.113.10,8443,,");
        for l in [
            "2026-12-21 12:11:52 SIGUSR1[soft,ping-restart] received, process restarting",
            "2026-12-21 12:11:52 MANAGEMENT: >STATE:1797851512,RECONNECTING,ping-restart,,,,,",
            "2026-12-21 12:12:44 Exiting due to fatal error",
        ] {
            stop.feed(l);
        }
        assert!(!stop.seen());
    }

    #[test]
    fn tail_waits_for_complete_lines_and_survives_rotation() {
        let dir = std::env::temp_dir().join(format!("vpn-core-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("openvpn.log");
        std::fs::write(&path, "2026-11-17 10:24:41 old line\n").unwrap();
        let mut tail = LogTail::at_end(&path);

        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        io::Write::write_all(&mut f, b"2026-11-17 10:28:51 MANAGEMENT: >STATE:1794907731,WA").unwrap();
        assert!(tail.read_new().is_empty(), "half a line must not be parsed");
        io::Write::write_all(&mut f, b"IT,,,,,,\r\n").unwrap();
        drop(f);
        assert_eq!(tail.read_new(), ["2026-11-17 10:28:51 MANAGEMENT: >STATE:1794907731,WAIT,,,,,,"]);

        // service restart: log rotated, the new file is shorter than our offset
        std::fs::write(&path, "2026-11-17 11:00:00 fresh\n").unwrap();
        assert_eq!(tail.read_new(), ["2026-11-17 11:00:00 fresh"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_from_real_push_reply() {
        let line = "2026-11-17 10:28:53 PUSH: Received control message: 'PUSH_REPLY,route-gateway 10.0.0.1,\
                    sndbuf 0,rcvbuf 0,ping 25,ping-restart 100,compress stub-v2,route 10.20.0.0 255.255.252.0,\
                    topology subnet,route remote_host 255.255.255.255 net_gateway,inactive 900 7680,ifconfig 10.0.0.2 255.255.255.0'";
        let p = last_policy(line).unwrap();
        assert_eq!(p.idle, Some((900, 7680)));
        assert_eq!(p.ping_restart, Some(100));
        assert_eq!(p.routes, ["10.20.0.0/22"]);
    }

    #[test]
    fn last_username_wins() {
        let text = "MANAGEMENT: CMD 'username \"Auth\" first'\nMANAGEMENT: CMD 'password [...]'\n\
                    MANAGEMENT: CMD 'username \"Auth\" \"vpn-jdoe\"'\n";
        assert_eq!(last_username(text).as_deref(), Some("vpn-jdoe"));
    }
}
