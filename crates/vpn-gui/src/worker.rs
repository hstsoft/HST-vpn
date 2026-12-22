//! Work off the UI thread: polling the state, connect and disconnect.
//!
//! Every poll starts an sccli process, so the rate follows the window: 2 s when focused, 5 s
//! when visible, 30 s when minimized. A new state line in the OpenVPN log (a drop, a reconnect)
//! triggers a poll right away, that file read costs no process.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, NaiveDateTime};
use eframe::egui;
use vpn_core::config::{Config, PasswordVia};
use vpn_core::connect::{self, DownError, Job, OTP_ONCE, Outcome, Step};
use vpn_core::fmt::{self, RateMeter};
use vpn_core::ovpn::{LogTail, StopRequest};
use vpn_core::sccli::{self, Sccli};
use vpn_core::secret::Secret;
use vpn_core::status::{self, Kind, Problem};

pub const FOCUSED: u8 = 0;
pub const VISIBLE: u8 = 1;
pub const HIDDEN: u8 = 2;
const DOWN_TIMEOUT: Duration = Duration::from_secs(30);
/// Sophos Connect reports our disconnect about 14 s after the log, its sccli calls block until then
const HOLD: Duration = Duration::from_secs(40);

#[derive(Clone)]
pub struct Snap {
    pub state: String,
    pub kind: Kind,
    pub ip: String,
    pub dns: Vec<String>,
    pub since: Option<DateTime<Local>>,
    pub sent: u64,
    pub recv: u64,
    pub rates: Option<(f64, f64)>,
}

#[derive(Clone)]
pub struct Busy {
    pub what: &'static str,
    pub stage: String,
    pub started: Instant,
    pub cancel: Arc<AtomicBool>,
    /// the finished connect's note: its busy view stays until a poll has the state after it
    pub done: Option<Note>,
}

#[derive(Clone)]
pub struct Note {
    pub good: bool,
    pub text: String,
    pub hints: Vec<String>,
}

impl Note {
    fn bad(text: impl Into<String>, hints: Vec<String>) -> Note {
        Note { good: false, text: text.into(), hints }
    }
}

#[derive(Clone, Default)]
pub struct Shared {
    /// the connection being watched, None until resolved
    pub name: Option<String>,
    /// configured connection name
    pub wanted: String,
    pub choices: Vec<String>,
    pub problem: Option<String>,
    pub snap: Option<Snap>,
    pub last_connect: Option<NaiveDateTime>,
    pub busy: Option<Busy>,
    pub note: Option<Note>,
    /// sccli showed no password prompt: offer the -p fallback
    pub fallback: bool,
    pub lost_at: Option<String>,
    pub refresh: bool,
    /// set by our own actions so their result doesn't count as a drop
    pub expect: Option<Kind>,
    /// our disconnect is done, show down until Sophos Connect agrees
    pub held: Option<Instant>,
    /// set while Sophos Connect drops our polls because a disconnect is still running
    pub sc_busy: Option<Instant>,
    /// after a successful login: username and the typed password if it should be saved
    pub saved_login: Option<(String, Option<Secret>)>,
}

pub type State = Arc<Mutex<Shared>>;

pub fn lock(st: &State) -> MutexGuard<'_, Shared> {
    st.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn start_poller(sc: Sccli, st: State, ctx: egui::Context, mode: Arc<AtomicU8>) {
    std::thread::spawn(move || {
        let mut tail = LogTail::at_end(&sc.openvpn_log());
        let mut meter = RateMeter::default();
        let mut last: Option<Instant> = None;
        let mut prev: Option<Kind> = None;
        let mut since = None;
        let mut dns = Vec::new();
        let mut stop = StopRequest::default();
        loop {
            let name = lock(&st).name.clone();
            let Some(name) = name else {
                resolve(&sc, &st);
                ctx.request_repaint();
                if lock(&st).name.is_none() {
                    wait(&st, Duration::from_secs(3));
                }
                continue;
            };
            let lines = tail.read_new();
            for l in &lines {
                stop.feed(l);
            }
            let moved = lines.iter().any(|l| l.contains(">STATE:") || l.contains("AUTH_FAILED"));
            let every = match mode.load(Ordering::Relaxed) {
                FOCUSED => Duration::from_secs(2),
                VISIBLE => Duration::from_secs(5),
                _ => Duration::from_secs(30),
            };
            let (busy, settle, refresh) = {
                let s = lock(&st);
                (s.busy.is_some(), s.busy.as_ref().is_some_and(|b| b.done.is_some()), s.refresh)
            };
            if (busy && !settle) || !(refresh || moved || last.is_none_or(|t| t.elapsed() >= every)) {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            if settle {
                // a reconnect starts a new session
                since = None;
            }
            last = Some(Instant::now());
            lock(&st).refresh = false;
            let result = status::dynamic(&sc, &name);
            // checked after the call: it may have started before our disconnect
            let held = holding(&lock(&st));
            match result {
                Ok((out, _)) if out.code == sccli::BUSY => {
                    // the dropped call took 10 s, the pause starts after it
                    last = Some(Instant::now());
                    sophos_busy(&mut lock(&st));
                    ctx.request_repaint();
                    continue;
                }
                Ok((out, d)) if held && !(out.ok() && d.kind() == Kind::Down) => {
                    lock(&st).sc_busy = None;
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                Ok((out, d)) if out.ok() => {
                    let kind = d.kind();
                    if kind == Kind::Up {
                        if since.is_none() {
                            since = status::since(&sc, &name);
                            dns = status::details(&sc, &name).map(|(_, f)| f.dns).unwrap_or_default();
                        }
                        meter.push(Instant::now(), d.sent, d.recv);
                    } else {
                        since = None;
                        meter.reset();
                    }
                    let became_down = kind == Kind::Down && prev != Some(Kind::Down);
                    let last_connect = if became_down { last_connect(&sc, &name) } else { None };
                    let mut s = lock(&st);
                    // our own change can show a busy state before it is done
                    let expected = if kind == Kind::Busy { s.expect } else { s.expect.take() };
                    let by_others = !settle && prev.is_some_and(|p| p != kind) && expected != Some(kind);
                    if by_others {
                        // our last note is about a session that ended
                        s.note = None;
                    }
                    if by_others && prev == Some(Kind::Up) && !stop.seen() {
                        s.lost_at = Some(Local::now().format("%H:%M").to_string());
                        ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                            egui::UserAttentionType::Critical,
                        ));
                    }
                    if kind == Kind::Up {
                        s.lost_at = None;
                    }
                    if became_down && last_connect.is_some() {
                        s.last_connect = last_connect;
                    }
                    let rates = meter.rates(Instant::now());
                    s.snap = Some(Snap {
                        state: d.state,
                        kind,
                        ip: d.ip,
                        dns: dns.clone(),
                        since,
                        sent: d.sent,
                        recv: d.recv,
                        rates,
                    });
                    s.problem = None;
                    s.held = None;
                    prev = Some(kind);
                }
                // the profile was removed or renamed in Sophos Connect
                Ok((out, _)) if out.code == 1024 => lock(&st).name = None,
                Ok((out, _)) => lock(&st).problem = Some(format!("sccli: {}", sccli::error_text(out.code))),
                Err(e) => lock(&st).problem = Some(format!("sccli.exe could not be started: {e}")),
            }
            let mut s = lock(&st);
            // last: the window shows the snapshot as soon as this is cleared
            s.sc_busy = None;
            if settle {
                s.note = s.busy.take().and_then(|b| b.done);
            }
            drop(s);
            ctx.request_repaint();
        }
    });
}

fn holding(s: &Shared) -> bool {
    s.held.is_some_and(|t| t.elapsed() < HOLD)
}

/// a dropped poll: a disconnect is still running, after STUCK_AFTER the service hangs
fn sophos_busy(s: &mut Shared) {
    let since = *s.sc_busy.get_or_insert_with(Instant::now);
    if !holding(s) {
        // another program disconnects, our last note is about the session that ends
        s.note = None;
    }
    s.problem = (since.elapsed() > status::STUCK_AFTER).then(|| format!("{} {}", status::STUCK, status::STUCK_HINT));
}

/// Sophos Connect is busy with a disconnect the window doesn't show as done
pub fn waiting(s: &Shared) -> bool {
    s.busy.is_none() && s.sc_busy.is_some() && !holding(s)
}

/// sleep, cut short by a refresh request
fn wait(st: &State, d: Duration) {
    let t = Instant::now();
    while t.elapsed() < d && !lock(st).refresh {
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn last_connect(sc: &Sccli, name: &str) -> Option<NaiveDateTime> {
    let list = status::list(sc).ok()?;
    list.iter().find(|c| c.name == name).and_then(|c| status::ctime(c.get("Last connect time")))
}

fn resolve(sc: &Sccli, st: &State) {
    let mut cfg = Config { connection: lock(st).wanted.clone(), ..Config::default() };
    let result = status::list(sc);
    let mut s = lock(st);
    s.refresh = false;
    if !result.as_ref().is_err_and(Problem::busy) {
        s.sc_busy = None;
    }
    match result {
        Err(p) if p.busy() => sophos_busy(&mut s),
        Ok(list) => {
            s.choices = list.iter().map(|c| c.name.clone()).collect();
            match status::resolve(list, &mut cfg) {
                Ok(c) => {
                    s.last_connect = status::ctime(c.get("Last connect time"));
                    s.name = Some(c.name);
                    s.problem = None;
                }
                Err(Problem::Choose(_)) => s.problem = Some("Several Sophos Connect connections. Choose one:".into()),
                Err(p) => s.problem = Some(p.message()),
            }
        }
        Err(p) => s.problem = Some(p.hint().map_or(p.message(), |h| format!("{} {h}", p.message()))),
    }
}

pub struct ConnectReq {
    pub name: String,
    pub user: String,
    /// password + OTP
    pub secret: Secret,
    pub via: PasswordVia,
    pub timeout: Duration,
    pub saved_pw: bool,
    /// typed password to save after success
    pub save: Option<Secret>,
}

fn begin(st: &State, what: &'static str, stage: &str) -> Arc<AtomicBool> {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut s = lock(st);
    s.busy = Some(Busy { what, stage: stage.into(), started: Instant::now(), cancel: cancel.clone(), done: None });
    s.note = None;
    s.fallback = false;
    s.lost_at = None;
    s.held = None;
    cancel
}

pub fn connect(sc: Sccli, st: State, ctx: egui::Context, req: ConnectReq) {
    let before = {
        let s = lock(&st);
        // connect then waits for Sophos Connect to finish our disconnect
        if holding(&s) { "disconnecting".into() } else { s.snap.as_ref().map(|s| s.state.clone()).unwrap_or_default() }
    };
    let cancel = begin(&st, "Connecting", "starting");
    std::thread::spawn(move || {
        let job = Job {
            sc: &sc,
            name: &req.name,
            user: &req.user,
            secret: &req.secret,
            via: req.via,
            timeout: req.timeout,
            state: &before,
        };
        let out = connect::connect(&job, &cancel, &mut |step, _| {
            if let Some(b) = lock(&st).busy.as_mut() {
                b.stage = match step {
                    Step::Resetting { .. } => "closing the old session".into(),
                    Step::Connecting { stage } => (*stage).into(),
                };
            }
            ctx.request_repaint();
        });
        let mut s = lock(&st);
        s.refresh = true;
        s.expect = Some(if matches!(out, Outcome::Connected { .. }) { Kind::Up } else { Kind::Down });
        let note = match out {
            Outcome::Connected { took, .. } => {
                s.saved_login = Some((req.user.clone(), req.save.clone()));
                Note { good: true, text: format!("Connected in {}", fmt::secs(took)), hints: vec![] }
            }
            Outcome::AuthFailed => {
                let mut hints = vec![OTP_ONCE.to_owned()];
                if req.saved_pw {
                    hints.push("The saved password was used. If it changed, forget it in Settings.".into());
                }
                Note::bad("Authentication failed: wrong password or OTP.", hints)
            }
            Outcome::NoPrompt { reason } => {
                s.fallback = true;
                Note::bad(format!("sccli didn't take the password at its console prompt: {reason}."), vec![])
            }
            Outcome::Failed { what, details } => Note::bad(format!("Connection failed: {what}"), details),
            Outcome::Timeout { stage, .. } => Note::bad(
                format!(
                    "Not connected after {}s (step: {}).",
                    req.timeout.as_secs(),
                    stage.as_deref().unwrap_or("none")
                ),
                vec!["Sophos Connect may still be trying. Disconnect to stop it.".into()],
            ),
            Outcome::Canceled => Note::bad("Cancelled. The connection was disabled.", vec![]),
        };
        if let Some(b) = s.busy.as_mut() {
            b.done = Some(note);
        }
        drop(s);
        ctx.request_repaint();
    });
}

pub fn disconnect(sc: Sccli, st: State, ctx: egui::Context, name: String) {
    let cancel = begin(&st, "Disconnecting", "closing the tunnel");
    std::thread::spawn(move || {
        let result = connect::disconnect(&sc, &name, DOWN_TIMEOUT, &cancel, &mut |_| ctx.request_repaint());
        let mut s = lock(&st);
        s.busy = None;
        s.refresh = true;
        s.note = Some(match result {
            Ok(took) => {
                s.expect = Some(Kind::Down);
                s.held = Some(Instant::now());
                if let Some(snap) = s.snap.as_mut() {
                    snap.state = "disconnected".into();
                    snap.kind = Kind::Down;
                    snap.since = None;
                    snap.rates = None;
                }
                Note { good: true, text: format!("Disconnected in {}", fmt::secs(took)), hints: vec![] }
            }
            Err(DownError::Canceled) => {
                Note::bad("Stopped waiting. Sophos Connect finishes the disconnect on its own.", vec![])
            }
            Err(DownError::Sccli { code, lines }) => {
                Note::bad(format!("sccli disable failed: {}", sccli::error_text(code)), lines)
            }
            Err(e) => Note::bad(e.message(), vec![]),
        });
        drop(s);
        ctx.request_repaint();
    });
}
