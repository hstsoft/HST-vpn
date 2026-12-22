//! Connect and disconnect, shared by the CLI and the GUI.
//!
//! Connect: start `sccli enable`, then follow the OpenVPN log (stages, AUTH_FAILED, the
//! CONNECTED line) and poll the state until the tunnel is up, fails or times out. On failure
//! the connection is disabled so Sophos Connect stops retrying with a used OTP.

use std::io::Read;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{Local, Timelike};

use crate::config::{ALLOW_PASSWORD_ARG, PasswordVia};
use crate::conpty::{self, PtyChild};
use crate::ovpn::{self, Events, LogTail};
use crate::sccli::{self, Fields, Sccli};
use crate::secret::Secret;
use crate::status::{self, Kind};

/// redraw interval of progress callbacks
pub const TICK: Duration = Duration::from_millis(80);
/// how long sccli may take to show its password prompt on the pseudo console
const PROMPT_WAIT: Duration = Duration::from_secs(10);
/// how long an unknown question may stay on its screen before we give up
const ODD_PROMPT_WAIT: Duration = Duration::from_secs(3);
const RESET_TIMEOUT: Duration = Duration::from_secs(30);

pub const OTP_ONCE: &str = "Each OTP works only once. Wait for the next code before retrying.";

pub struct Job<'a> {
    pub sc: &'a Sccli,
    pub name: &'a str,
    pub user: &'a str,
    /// password + OTP
    pub secret: &'a Secret,
    pub via: PasswordVia,
    pub timeout: Duration,
    /// state before connecting, anything but down is reset first
    pub state: &'a str,
}

impl Job<'_> {
    /// typed into sccli's prompt, `-p` only where the build allows it
    fn console(&self) -> bool {
        self.via == PasswordVia::Console || !ALLOW_PASSWORD_ARG
    }
}

#[derive(Clone, Debug)]
pub enum Step {
    /// disabling a connected or half-open session before the new login
    Resetting {
        state: String,
    },
    Connecting {
        stage: &'static str,
    },
}

#[derive(Debug)]
pub enum Outcome {
    Connected {
        ip: Option<String>,
        took: Duration,
    },
    AuthFailed,
    /// sccli never asked for the password on the pseudo console
    NoPrompt {
        reason: String,
    },
    Failed {
        what: String,
        details: Vec<String>,
    },
    Timeout {
        state: String,
        stage: Option<String>,
    },
    Canceled,
}

pub fn connect(job: &Job, cancel: &AtomicBool, progress: &mut dyn FnMut(&Step, Duration)) -> Outcome {
    let started = Instant::now();
    if status::kind(job.state) != Kind::Down {
        let step = Step::Resetting { state: job.state.to_owned() };
        // our own disconnect returns before Sophos Connect is done
        let spawn = job.state != "disconnecting";
        let mut tick = |_| progress(&step, started.elapsed());
        match wait_down(job.sc, job.name, RESET_TIMEOUT, cancel, &mut tick, spawn, None) {
            Ok(_) => {}
            Err(DownError::Canceled) => return Outcome::Canceled,
            // a still connected old session would look like success
            Err(e) => {
                return Outcome::Failed {
                    what: format!("the old '{}' session did not close", job.state),
                    details: e.lines(),
                };
            }
        }
    }

    let mut tail = LogTail::at_end(&job.sc.openvpn_log());
    let since = Local::now().naive_local().with_nanosecond(0).unwrap_or_default();
    let t0 = Instant::now();
    let mut child = match Enable::start(job) {
        Ok(c) => c,
        Err(e) => return Outcome::Failed { what: format!("sccli.exe could not be started: {e}"), details: vec![] },
    };
    let poll = StatePoll::start(job.sc, job.name, Duration::from_millis(400));
    let mut ev = Events::default();
    let mut exit = None;

    let mut outcome = loop {
        if cancel.load(Ordering::Relaxed) {
            break Outcome::Canceled;
        }
        for line in tail.read_new() {
            if let Some((ts, msg)) = ovpn::parse_line(&line)
                && ts >= since
            {
                ev.feed(msg);
            }
        }
        if ev.auth_failed {
            break Outcome::AuthFailed;
        }
        if exit.is_none() {
            exit = child.try_wait();
        }
        if let Some(code) = exit.filter(|c| *c != 0) {
            if code == 1101 {
                break Outcome::AuthFailed;
            }
            if job.console() && !ev.started && !child.answered() && matches!(code, -1 | 2 | 1016) {
                break Outcome::NoPrompt { reason: format!("it exited with {}", sccli::error_text(code)) };
            }
            break Outcome::Failed { what: sccli::error_text(code), details: vec![] };
        }
        if ev.connected || poll.state().as_deref() == Some("connected") {
            break Outcome::Connected { ip: ev.ip.clone(), took: started.elapsed() };
        }
        if ev.exited {
            break Outcome::Failed { what: "tunnel closed during setup".into(), details: vec![] };
        }
        if job.console() && exit.is_none() && !ev.started && !child.answered() {
            // a question we don't answer stays on screen, no need to wait for the full prompt time
            let text = child.text();
            let stuck = conpty::unanswered_prompt(&text).filter(|_| t0.elapsed() > ODD_PROMPT_WAIT);
            if let Some(q) = stuck {
                break Outcome::NoPrompt { reason: format!("it asked \"{q}\"") };
            }
            if t0.elapsed() > PROMPT_WAIT {
                break Outcome::NoPrompt { reason: "it showed no password prompt".into() };
            }
        }
        if t0.elapsed() > job.timeout {
            break Outcome::Timeout { state: poll.state().unwrap_or_default(), stage: ev.stage.clone() };
        }
        progress(&Step::Connecting { stage: ovpn::stage_label(ev.stage.as_deref()) }, started.elapsed());
        std::thread::sleep(TICK);
    };

    poll.stop();
    // after success sccli usually ends by itself within a moment
    let grace = if matches!(outcome, Outcome::Connected { .. }) { Duration::from_secs(2) } else { Duration::ZERO };
    child.finish(grace);
    // sccli has ended, its pipes can be read without blocking
    if let Outcome::Failed { details: d, .. } = &mut outcome {
        *d = details(&ev, &mut child, job.secret);
    }
    if matches!(outcome, Outcome::AuthFailed | Outcome::Failed { .. } | Outcome::Canceled) {
        let _ = job.sc.run(&["disable", "-n", job.name]);
    }
    outcome
}

/// last log errors and sccli lines, nothing that could contain the password
fn details(ev: &Events, child: &mut Enable, secret: &Secret) -> Vec<String> {
    let mut out: Vec<String> = ev.errors.iter().rev().take(5).rev().cloned().collect();
    let lines: Vec<String> = child
        .output()
        .lines()
        .map(|l| secret.redact(l.trim()))
        .filter(|l| !l.is_empty() && !l.to_lowercase().contains("password"))
        .collect();
    out.extend(lines.iter().rev().take(5).rev().cloned());
    out
}

/// the running `sccli enable`
enum Enable {
    Pty(PtyChild),
    Plain(Child),
}

impl Enable {
    fn start(job: &Job) -> std::io::Result<Enable> {
        if job.console() {
            let args = ["enable", "-n", job.name, "-u", job.user];
            conpty::spawn_answering(&job.sc.exe(), &args, job.user, job.secret.clone()).map(Enable::Pty)
        } else {
            let args = ["enable", "-n", job.name, "-u", job.user, "-p", job.secret.expose()];
            job.sc.spawn(&args).map(Enable::Plain)
        }
    }

    fn try_wait(&mut self) -> Option<i32> {
        match self {
            Enable::Pty(p) => p.try_wait().map(|c| sccli::exit_code(Some(c))),
            Enable::Plain(c) => c.try_wait().ok().flatten().map(|s| sccli::exit_code(s.code())),
        }
    }

    fn answered(&self) -> bool {
        match self {
            Enable::Pty(p) => p.answered(),
            Enable::Plain(_) => true,
        }
    }

    fn text(&self) -> String {
        match self {
            Enable::Pty(p) => p.text(),
            Enable::Plain(_) => String::new(),
        }
    }

    fn output(&mut self) -> String {
        match self {
            Enable::Pty(p) => p.text(),
            Enable::Plain(c) => {
                let mut buf = Vec::new();
                if let Some(o) = c.stdout.as_mut() {
                    let _ = o.read_to_end(&mut buf);
                }
                if let Some(e) = c.stderr.as_mut() {
                    let _ = e.read_to_end(&mut buf);
                }
                sccli::lines(&buf).join("\n")
            }
        }
    }

    /// wait up to `grace` for sccli to end, then stop it
    fn finish(&mut self, grace: Duration) {
        let t = Instant::now();
        while self.try_wait().is_none() && t.elapsed() < grace {
            std::thread::sleep(Duration::from_millis(50));
        }
        if self.try_wait().is_none() {
            match self {
                Enable::Pty(p) => p.kill(),
                Enable::Plain(c) => {
                    let _ = c.kill();
                }
            }
        }
    }
}

#[derive(Debug)]
pub enum DownError {
    Spawn(std::io::Error),
    Sccli { code: i32, lines: Vec<String> },
    Timeout { state: String },
    Canceled,
}

impl DownError {
    pub fn message(&self) -> String {
        match self {
            DownError::Spawn(e) => format!("sccli.exe could not be started: {e}"),
            DownError::Sccli { code, .. } => format!("sccli disable failed: {}", sccli::error_text(*code)),
            DownError::Timeout { state } => format!("still '{state}' after the timeout"),
            DownError::Canceled => "cancelled".into(), // BE spelling kept
        }
    }

    fn lines(&self) -> Vec<String> {
        match self {
            DownError::Sccli { lines, .. } => lines.clone(),
            other => vec![other.message()],
        }
    }
}

/// `sccli disable` and wait until the tunnel is down. OpenVPN logs closing the tunnel about
/// 1 s after the disable, Sophos Connect reports it about 14 s later. Whichever comes first counts.
pub fn disconnect(
    sc: &Sccli,
    name: &str,
    timeout: Duration,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Duration),
) -> Result<Duration, DownError> {
    let tail = LogTail::at_end(&sc.openvpn_log());
    wait_down(sc, name, timeout, cancel, progress, true, Some(tail))
}

fn wait_down(
    sc: &Sccli,
    name: &str,
    timeout: Duration,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(Duration),
    spawn: bool,
    mut tail: Option<LogTail>,
) -> Result<Duration, DownError> {
    let t0 = Instant::now();
    let mut child = if spawn { Some(sc.spawn(&["disable", "-n", name]).map_err(DownError::Spawn)?) } else { None };
    let poll = StatePoll::start(sc, name, Duration::from_millis(300));
    let mut exit = None;
    let result = loop {
        if cancel.load(Ordering::Relaxed) {
            break Err(DownError::Canceled);
        }
        if let Some(child) = child.as_mut() {
            if exit.is_none() {
                exit = child.try_wait().ok().flatten().map(|s| sccli::exit_code(s.code()));
            }
            if let Some(code) = exit.filter(|c| *c != 0) {
                let mut buf = Vec::new();
                if let Some(o) = child.stdout.as_mut() {
                    let _ = o.read_to_end(&mut buf);
                }
                break Err(DownError::Sccli { code, lines: sccli::lines(&buf) });
            }
        }
        if tail.as_mut().is_some_and(|t| t.read_new().iter().any(|l| ovpn::tunnel_closed(l))) {
            break Ok(t0.elapsed());
        }
        // Sophos Connect may report the tunnel down before sccli returns
        if poll.state().is_some_and(|s| status::kind(&s) == Kind::Down) {
            break Ok(t0.elapsed());
        }
        if t0.elapsed() > timeout {
            break Err(DownError::Timeout { state: poll.state().unwrap_or_default() });
        }
        progress(t0.elapsed());
        std::thread::sleep(TICK);
    };
    poll.stop();
    result
}

/// polls the VPN state on its own thread so progress keeps redrawing during sccli calls
struct StatePoll {
    state: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicBool>,
}

impl StatePoll {
    fn start(sc: &Sccli, name: &str, every: Duration) -> StatePoll {
        let state = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let (sc, name, st, stp) = (sc.clone(), name.to_owned(), state.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stp.load(Ordering::Relaxed) {
                let t = Instant::now();
                if let Ok(out) = sc.run(&["get", "-n", &name, "-t", "dynamic"])
                    && out.ok()
                {
                    let s = status::state_name(Fields::parse(&out.lines).get("VPN State").unwrap_or(""));
                    if let Ok(mut g) = st.lock() {
                        *g = Some(s);
                    }
                }
                while t.elapsed() < every && !stp.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        });
        StatePoll { state, stop }
    }

    fn state(&self) -> Option<String> {
        self.state.lock().ok().and_then(|g| g.clone())
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for StatePoll {
    fn drop(&mut self) {
        self.stop();
    }
}
