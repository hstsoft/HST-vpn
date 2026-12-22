//! The vpn commands. Exit codes: 0 ok, 1 failed, 2 usage error.

use std::time::{Duration, Instant};

use chrono::Local;
use vpn_core::config::{self, Config, PasswordVia};
use vpn_core::connect::{self, DownError, Job, OTP_ONCE, Outcome, Step};
use vpn_core::fmt::{self, RateMeter};
use vpn_core::ovpn;
use vpn_core::sccli::{self, Connection, Sccli};
use vpn_core::secret::{self, Secret};
use vpn_core::status::{self, Kind, Problem};

use crate::term::{self, BAD, C};

const ON: &str = "\u{25CF}"; // black circle
const OFF: &str = "\u{25CB}"; // white circle
const BUSY: &str = "\u{25D0}"; // circle with left half black
const UP: &str = "\u{2191}"; // upwards arrow
const DOWN: &str = "\u{2193}"; // downwards arrow
const NEXT: &str = "\u{2192}"; // rightwards arrow
const DOWN_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Ctx {
    pub sc: Sccli,
    pub cfg: Config,
}

impl Ctx {
    /// reads the settings again before saving, the window may have changed them
    fn update(&mut self, change: impl FnOnce(&mut Config)) -> bool {
        let (cfg, saved) = self.cfg.update(change);
        self.cfg = cfg;
        if let Err(e) = &saved {
            term::note(&format!("Settings not saved: {e}"));
        }
        saved.is_ok()
    }
}

fn problem(p: &Problem) -> i32 {
    term::fail(&p.message());
    if let Some(h) = p.hint() {
        term::dim(h);
    }
    1
}

/// `sccli list`, with a spinner while Sophos Connect finishes a disconnect
fn wait_list(sc: &Sccli) -> Result<Vec<Connection>, Problem> {
    let mut spin = term::Spinner::default();
    let mut shown = false;
    let list = status::list_patient(sc, status::STUCK_AFTER, &mut |t| {
        if t > Duration::from_secs(1) {
            shown = true;
            term::inline(&[
                ("  ", C::Plain),
                (spin.next(), C::Cyan),
                (&format!(" Sophos Connect is finishing a disconnect  {}", fmt::secs(t)), C::Plain),
            ]);
        }
    });
    if shown {
        term::clear_inline();
    }
    list
}

/// the connection we control, asks if there are several
fn conn(ctx: &mut Ctx, choose: bool) -> Result<Connection, i32> {
    let list = wait_list(&ctx.sc).map_err(|p| problem(&p))?;
    let before = ctx.cfg.connection.clone();
    let picked = if choose { Err(Problem::Choose(list)) } else { status::resolve(list, &mut ctx.cfg) };
    let c = match picked {
        Ok(c) => c,
        Err(Problem::Choose(list)) if !list.is_empty() => pick(list)?,
        Err(p) => return Err(problem(&p)),
    };
    if c.name != before {
        let name = c.name.clone();
        ctx.update(|cfg| cfg.connection = name);
    }
    Ok(c)
}

fn pick(list: Vec<Connection>) -> Result<Connection, i32> {
    term::heading("Sophos Connect connections:");
    for (i, c) in list.iter().enumerate() {
        term::line(&[
            (&format!("   {}) ", i + 1), C::Gray),
            (&c.name, C::Plain),
            (&format!("   {}", c.state()), C::Gray),
        ]);
    }
    let n: usize = term::read_line("Use which one?", "").and_then(|s| s.parse().ok()).unwrap_or(0);
    list.into_iter().nth(n.wrapping_sub(1)).ok_or_else(|| {
        term::fail("No valid choice.");
        2
    })
}

fn saved_password(ctx: &Ctx) -> Option<Secret> {
    if ctx.cfg.password.is_empty() {
        return None;
    }
    match secret::unprotect(&ctx.cfg.password) {
        Ok(p) => Some(p),
        Err(_) => {
            term::note("Saved password can't be decrypted (other user or PC?), ignoring it.");
            None
        }
    }
}

fn last_username(sc: &Sccli) -> String {
    let log = sc.openvpn_log();
    let text = ovpn::read_text(&ovpn::old_log(&log)) + &ovpn::read_text(&log);
    ovpn::last_username(&text).unwrap_or_default()
}

fn login_row(cfg: &Config) {
    let user = if cfg.username.is_empty() { "(not set)" } else { &cfg.username };
    let pw = if cfg.password.is_empty() { "password not saved" } else { "password saved" };
    term::row("Login", &[(user, C::Plain), (&format!("  |  {pw}"), C::Gray)]);
}

fn when(t: chrono::DateTime<Local>) -> String {
    let f = if t.date_naive() == Local::now().date_naive() { "%H:%M" } else { "%Y-%m-%d %H:%M" };
    t.format(f).to_string()
}

pub fn status(ctx: &mut Ctx, quiet: bool) -> i32 {
    if quiet {
        let up = status::list(&ctx.sc)
            .ok()
            .and_then(|l| status::resolve(l, &mut ctx.cfg).ok())
            .is_some_and(|c| status::kind(&c.state()) == Kind::Up);
        return if up { 0 } else { 1 };
    }
    // details run next to `list`, both take about as long as one sccli start
    let guess = ctx.cfg.connection.clone();
    let early = (!guess.is_empty()).then(|| {
        let (sc, g) = (ctx.sc.clone(), guess.clone());
        std::thread::spawn(move || status::details(&sc, &g))
    });
    let c = match conn(ctx, false) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let state = c.state();
    let kind = status::kind(&state);
    match kind {
        Kind::Up => term::line(&[
            (&format!("  {ON} "), C::Green),
            ("Connected", C::Green),
            (&format!("   {}", c.name), C::Gray),
        ]),
        Kind::Down => term::line(&[
            (&format!("  {OFF} "), C::Red),
            ("Disconnected", C::Red),
            (&format!("   {}", c.name), C::Gray),
        ]),
        Kind::Busy => {
            term::line(&[(&format!("  {BUSY} "), C::Orange), (&state, C::Orange), (&format!("   {}", c.name), C::Gray)])
        }
    }
    if kind == Kind::Up {
        let d = match early {
            Some(h) if c.name == guess => h.join().ok().and_then(Result::ok),
            _ => status::details(&ctx.sc, &c.name).ok(),
        }
        .map(|(_, d)| d)
        .unwrap_or_default();
        term::row("IP", &[(&d.ip, C::White)]);
        if !d.dns.is_empty() {
            let suf =
                if d.dns_suffixes.is_empty() { String::new() } else { format!("  ({})", d.dns_suffixes.join(", ")) };
            term::row("DNS", &[(&d.dns.join(", "), C::Plain), (&suf, C::Gray)]);
        }
        if let Some(t) = d.since {
            term::row(
                "Since",
                &[(&when(t), C::Plain), (&format!("  up {}", fmt::span((Local::now() - t).num_seconds())), C::Gray)],
            );
        }
        term::row(
            "Traffic",
            &[
                (&format!("{UP} "), C::Gray),
                (&fmt::bytes(d.sent as f64), C::Plain),
                (&format!("   {DOWN} "), C::Gray),
                (&fmt::bytes(d.recv as f64), C::Plain),
            ],
        );
    } else {
        if let Some(last) = status::ctime(c.get("Last connect time")) {
            let res = c.get("Last connect result");
            let res = if res.is_empty() || res == "0" { String::new() } else { format!("  result {res}") };
            let ago = fmt::span((Local::now().naive_local() - last).num_seconds());
            term::row(
                "Last",
                &[(&last.format("%Y-%m-%d %H:%M").to_string(), C::Plain), (&format!("  {ago} ago{res}"), C::Gray)],
            );
        }
        if kind == Kind::Busy {
            term::dim("Tunnel is not up. A dropped session needs a fresh login (new OTP).");
        }
    }
    login_row(&ctx.cfg);
    if kind != Kind::Up {
        term::line(&[(&format!("    {NEXT} "), C::Gray), ("vpn up", C::Cyan), (" [otp]", C::Gray)]);
    }
    0
}

/// asks until 6 digits or an empty answer
fn read_otp(given: &str) -> Option<String> {
    if let Some(o) = vpn_core::clean_otp(given) {
        return Some(o);
    }
    if !given.trim().is_empty() {
        term::note(&format!("The OTP must be exactly {} digits.", vpn_core::OTP_DIGITS));
    }
    for _ in 0..3 {
        term::part(&[("  OTP code", C::Plain), (" (blank = cancel)", C::Gray), (": ", C::Plain)]);
        let typed = term::answer().unwrap_or_default();
        if typed.trim().is_empty() {
            return None;
        }
        match vpn_core::clean_otp(&typed) {
            Some(o) => return Some(o),
            None => term::note(&format!("The OTP must be exactly {} digits.", vpn_core::OTP_DIGITS)),
        }
    }
    None
}

fn canceled() -> i32 {
    term::fail("Cancelled."); // keep BE spelling here
    1
}

pub fn up(ctx: &mut Ctx, otp: &str, force: bool) -> i32 {
    let c = match conn(ctx, false) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let state = c.state();
    if status::kind(&state) == Kind::Up && !force {
        term::line(&[
            (&format!("  {ON} "), C::Green),
            ("Already connected", C::Green),
            (&format!("   {}", c.name), C::Gray),
        ]);
        term::dim("Reconnect with: vpn re");
        return 0;
    }

    // everything is asked before the tunnel is touched, a reconnect is offline only briefly
    let user = if ctx.cfg.username.is_empty() {
        match term::read_line("VPN username", &last_username(&ctx.sc)) {
            Some(u) if !u.is_empty() => u,
            _ => return canceled(),
        }
    } else {
        ctx.cfg.username.clone()
    };
    let (pw, typed) = match saved_password(ctx) {
        Some(p) => (p, false),
        None => match term::read_secret(&format!("Password for {user}")) {
            Some(p) => (p, true),
            None => return canceled(),
        },
    };
    let Some(otp) = read_otp(otp) else { return canceled() };
    let secret = pw.join(&otp);

    let mut outcome = run_connect(ctx, &c.name, &user, &secret, &state);
    if config::ALLOW_PASSWORD_ARG
        && let Outcome::NoPrompt { reason } = &outcome
    {
        term::note(&format!("sccli didn't take the password at its console prompt: {reason}."));
        term::dim("Fallback: pass it as \"-p\" argument. That works, but password+OTP are then part of");
        term::dim("the sccli command line for a few seconds, which endpoint protection (EDR) may log.");
        if !term::yes_no("Use the -p fallback from now on?", "", false) {
            term::dim("Not connected. Switch later with: vpn config passvia arg");
            return 1;
        }
        ctx.update(|cfg| cfg.password_via = PasswordVia::Arg);
        let now = status::dynamic(&ctx.sc, &c.name).map(|(_, d)| d.state).unwrap_or_default();
        outcome = run_connect(ctx, &c.name, &user, &secret, &now);
    }
    drop(secret);
    if !report(ctx, &c.name, &outcome, !typed) {
        return 1;
    }

    let mut save_pw = None;
    let mut stop_offering = false;
    if typed && ctx.cfg.offer_save {
        if term::yes_no(
            "Save the password for next time?",
            "(DPAPI-encrypted, only your Windows user can read it)",
            false,
        ) {
            match secret::protect(&pw) {
                Ok(hex) => save_pw = Some(hex),
                Err(e) => term::fail(&format!("Encrypting the password failed: {e}")),
            }
        } else {
            stop_offering = true;
        }
    }
    let pw_saved = save_pw.is_some();
    let written = ctx.update(|cfg| {
        cfg.username = user;
        if let Some(hex) = save_pw {
            cfg.password = hex;
        }
        if stop_offering {
            cfg.offer_save = false;
        }
    });
    if pw_saved && written {
        term::ok("Saved. Next time just type: vpn <otp>");
    } else if stop_offering {
        term::dim("OK, won't ask again. 'vpn login' saves it later.");
    }
    0
}

fn run_connect(ctx: &Ctx, name: &str, user: &str, secret: &Secret, state: &str) -> Outcome {
    let job = Job { sc: &ctx.sc, name, user, secret, via: ctx.cfg.password_via, timeout: ctx.cfg.timeout(), state };
    let _busy = term::Busy::start();
    let mut spin = term::Spinner::default();
    connect::connect(&job, term::cancel_flag(), &mut |step, took| {
        let text = match step {
            Step::Resetting { state } if state == "connected" || state == "disconnecting" => "Disconnecting".to_owned(),
            Step::Resetting { state } => format!("Resetting '{state}' session"),
            Step::Connecting { stage } => (*stage).to_owned(),
        };
        term::inline(&[("  ", C::Plain), (spin.next(), C::Cyan), (&format!(" {text}  {}", fmt::secs(took)), C::Plain)]);
    })
}

/// prints the outcome, true when connected
fn report(ctx: &Ctx, name: &str, outcome: &Outcome, saved_pw: bool) -> bool {
    match outcome {
        Outcome::Connected { ip, took } => {
            let ip = ip.clone().or_else(|| status::dynamic(&ctx.sc, name).ok().map(|(_, d)| d.ip)).unwrap_or_default();
            term::line(&[
                (&format!("  {ON} "), C::Green),
                ("Connected", C::Green),
                (&format!("  {}", fmt::secs(*took)), C::Gray),
                (&format!("   {ip}"), C::White),
            ]);
            return true;
        }
        Outcome::AuthFailed => {
            term::fail("Authentication failed: wrong password or OTP.");
            term::dim(OTP_ONCE);
            if saved_pw {
                term::dim("Using the saved password. If it changed, run 'vpn login'.");
            }
        }
        Outcome::Failed { what, details } => {
            term::fail(&format!("Connection failed: {what}"));
            for d in details {
                term::dim(d);
            }
            term::dim("Details: vpn log");
        }
        Outcome::Timeout { state, stage } => {
            term::fail(&format!(
                "Not connected after {}s (state: {}, step: {}).",
                ctx.cfg.timeout().as_secs(),
                if state.is_empty() { "unknown" } else { state },
                stage.as_deref().unwrap_or("none")
            ));
            term::dim("Sophos Connect may still be trying. Abort with 'vpn down', details: vpn log");
        }
        Outcome::NoPrompt { reason } => term::fail(&format!("sccli showed no password prompt: {reason}.")),
        Outcome::Canceled => term::fail("Cancelled. The connection was disabled."),
    }
    false
}

pub fn down(ctx: &mut Ctx) -> i32 {
    let c = match conn(ctx, false) {
        Ok(c) => c,
        Err(code) => return code,
    };
    if status::kind(&c.state()) == Kind::Down {
        term::line(&[
            (&format!("  {OFF} "), C::Red),
            ("Already disconnected", C::Plain),
            (&format!("   {}", c.name), C::Gray),
        ]);
        return 0;
    }
    // before disable: during the disconnect sccli may already report 0
    let since = status::since(&ctx.sc, &c.name);
    let result = {
        let _busy = term::Busy::start();
        let mut spin = term::Spinner::default();
        connect::disconnect(&ctx.sc, &c.name, DOWN_TIMEOUT, term::cancel_flag(), &mut |took| {
            term::inline(&[
                ("  ", C::Plain),
                (spin.next(), C::Cyan),
                (&format!(" Disconnecting  {}", fmt::secs(took)), C::Plain),
            ]);
        })
    };
    match result {
        Ok(took) => {
            let was =
                since.map(|t| format!("   was up {}", fmt::span((Local::now() - t).num_seconds()))).unwrap_or_default();
            term::line(&[
                (&format!("  {OFF} "), C::Red),
                ("Disconnected", C::Red),
                (&format!("  {}", fmt::secs(took)), C::Gray),
                (&format!("   {}{was}", c.name), C::Gray),
            ]);
            0
        }
        Err(DownError::Canceled) => {
            term::note("Stopped waiting. Sophos Connect finishes the disconnect on its own.");
            1
        }
        Err(DownError::Timeout { state }) => {
            term::note(&format!("Still '{state}' after {}s. Check with: vpn", DOWN_TIMEOUT.as_secs()));
            1
        }
        Err(e) => {
            term::fail(&e.message());
            if let DownError::Sccli { lines, .. } = &e {
                for l in lines {
                    term::dim(l);
                }
            }
            1
        }
    }
}

pub fn toggle(ctx: &mut Ctx, otp: &str) -> i32 {
    match conn(ctx, false) {
        Ok(c) if status::kind(&c.state()) == Kind::Up => down(ctx),
        Ok(_) => up(ctx, otp, false),
        Err(code) => code,
    }
}

pub fn watch(ctx: &mut Ctx) -> i32 {
    let name = match conn(ctx, false) {
        Ok(c) => c.name,
        Err(code) => return code,
    };
    term::dim(&format!("watching {name}, q to quit"));
    let _busy = term::Busy::start();
    let mut prev: Option<Kind> = None;
    let mut since = None;
    let mut meter = RateMeter::default();
    let mut tail = ovpn::LogTail::at_end(&ctx.sc.openvpn_log());
    let mut stop = ovpn::StopRequest::default();
    loop {
        let t = Instant::now();
        for l in tail.read_new() {
            stop.feed(&l);
        }
        match status::dynamic(&ctx.sc, &name) {
            Ok((out, d)) if out.ok() => {
                let kind = d.kind();
                if kind == Kind::Up {
                    if since.is_none() {
                        since = status::since(&ctx.sc, &name);
                    }
                    meter.push(t, d.sent, d.recv);
                } else {
                    since = None;
                    meter.reset();
                }
                if prev.is_some_and(|p| p != kind) {
                    term::clear_inline();
                    let ts = format!("  {}  ", Local::now().format("%H:%M:%S"));
                    if kind == Kind::Up {
                        term::line(&[(&ts, C::Gray), (&format!("{ON} connected"), C::Green)]);
                    } else if prev == Some(Kind::Up) && !stop.seen() {
                        term::line(&[(&ts, C::Gray), (&format!("{BAD}  connection lost ({})", d.state), C::Red)]);
                        term::bell();
                    } else {
                        term::line(&[(&ts, C::Gray), (&d.state, C::Orange)]);
                    }
                }
                match kind {
                    Kind::Up => {
                        let (rs, rr) = match meter.rates(Instant::now()) {
                            Some((s, r)) => (fmt::rate(s), fmt::rate(r)),
                            None => ("-".into(), "-".into()),
                        };
                        let up = since
                            .map(|s| format!("  up {}", fmt::span((Local::now() - s).num_seconds())))
                            .unwrap_or_default();
                        term::inline(&[
                            ("  ", C::Plain),
                            (ON, C::Green),
                            (" connected  ", C::Green),
                            (&d.ip, C::White),
                            (&up, C::Gray),
                            (&format!("   {UP} "), C::Gray),
                            (&rs, C::Plain),
                            (&format!("  {DOWN} "), C::Gray),
                            (&rr, C::Plain),
                        ]);
                    }
                    Kind::Down => term::inline(&[
                        ("  ", C::Plain),
                        (OFF, C::Red),
                        (" disconnected", C::Red),
                        ("   vpn up [otp]", C::Gray),
                    ]),
                    Kind::Busy => {
                        term::inline(&[("  ", C::Plain), (BUSY, C::Orange), (&format!(" {}", d.state), C::Orange)])
                    }
                }
                prev = Some(kind);
            }
            Ok((out, _)) if out.code == sccli::BUSY => term::inline(&[
                ("  ", C::Plain),
                (BUSY, C::Orange),
                (" Sophos Connect is finishing a disconnect", C::Orange),
            ]),
            Ok((out, _)) => {
                term::inline(&[("  ", C::Plain), (&format!("{BAD}  sccli: {}", sccli::error_text(out.code)), C::Red)])
            }
            Err(e) => term::inline(&[("  ", C::Plain), (&format!("{BAD}  sccli: {e}"), C::Red)]),
        }
        if term::wait_quit(Duration::from_secs(1).saturating_sub(t.elapsed())) {
            return 0;
        }
    }
}

/// sccli's own "Key: Value" output, sections as headings
fn block(lines: &[String]) {
    for l in lines {
        if !l.starts_with(' ')
            && let Some(head) = l.trim_end().strip_suffix("---")
        {
            term::heading(head.trim_end_matches('-').trim());
            continue;
        }
        match l.split_once(':') {
            Some((k, v)) if !k.trim().is_empty() => term::kv(k.trim(), v.trim()),
            _ if !l.trim().is_empty() && !l.starts_with("Getting ") => term::dim(l.trim()),
            _ => {}
        }
    }
}

pub fn info(ctx: &mut Ctx) -> i32 {
    let c = match conn(ctx, false) {
        Ok(c) => c,
        Err(code) => return code,
    };
    // the three sccli calls run side by side
    let run = |args: Vec<String>| {
        let sc = ctx.sc.clone();
        std::thread::spawn(move || {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            sc.run(&a).map(|o| o.lines).unwrap_or_default()
        })
    };
    let n = c.name.clone();
    let full = run(vec!["get".into(), "-n".into(), n.clone()]);
    let dynamic = run(vec!["get".into(), "-n".into(), n, "-t".into(), "dynamic".into()]);
    let version = run(vec!["show".into(), "-v".into()]);

    term::heading("Connection");
    term::kv("Name", &c.name);
    for (k, v) in &c.fields {
        term::kv(k, v);
    }
    block(&full.join().unwrap_or_default());
    block(&dynamic.join().unwrap_or_default());

    let log = ctx.sc.openvpn_log();
    let text = ovpn::read_text(&ovpn::old_log(&log)) + &ovpn::read_text(&log);
    if let Some(p) = ovpn::last_policy(&text) {
        term::heading("Gateway policy (last connect)");
        if let Some((secs, bytes)) = p.idle {
            term::kv(
                "Idle disconnect",
                &format!("after {} min with less than {} traffic", secs / 60, fmt::bytes(bytes as f64)),
            );
        }
        if let Some(s) = p.ping_restart {
            term::kv("Dead-peer timeout", &format!("{s} s"));
        }
        if !p.routes.is_empty() {
            term::kv("Routed via VPN", &p.routes.join(", "));
        }
    }
    term::heading("Sophos Connect");
    block(&version.join().unwrap_or_default());
    term::heading("HST-vpn");
    term::kv("Version", vpn_core::VERSION);
    term::kv("Config", &config::path().map(|p| p.display().to_string()).unwrap_or_default());
    term::kv("Password via", via_text(ctx.cfg.password_via));
    0
}

fn via_text(v: PasswordVia) -> &'static str {
    match v {
        PasswordVia::Console => "console (typed into sccli's prompt)",
        PasswordVia::Arg => "arg (sccli -p, on the command line)",
    }
}

pub fn log(sc: &Sccli, lines: usize, raw: bool) -> i32 {
    let path = sc.openvpn_log();
    let text = ovpn::read_text(&ovpn::old_log(&path)) + &ovpn::read_text(&path);
    let all: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let sel: Vec<&str> =
        all.into_iter().filter(|l| raw || ovpn::is_event(ovpn::parse_line(l).map_or(*l, |(_, m)| m))).collect();
    let sel = &sel[sel.len().saturating_sub(lines)..];
    if sel.is_empty() {
        term::dim("No log entries found.");
        return 0;
    }
    for l in sel {
        let (ts, msg) = match l.get(..19).zip(ovpn::parse_line(l)) {
            Some((ts, (_, m))) => (ts, m),
            None => ("", *l),
        };
        let color = match ovpn::tone(msg) {
            ovpn::Tone::Good => C::Green,
            ovpn::Tone::Warn => C::Yellow,
            ovpn::Tone::Bad => C::Red,
            ovpn::Tone::Plain => C::Plain,
        };
        let ts = format!("  {ts}  ");
        match ovpn::state_line(msg).filter(|_| !raw) {
            Some((st, detail, ip)) => {
                let extra = [detail, ip].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ");
                term::line(&[(&ts, C::Gray), (&format!("{st:<13}"), color), (&extra, C::Gray)]);
            }
            None => term::line(&[(&ts, C::Gray), (msg, color)]),
        }
    }
    if !raw {
        term::dim("filtered: 'vpn log -r' for the raw log, 'vpn log 100' for more");
    }
    0
}

pub fn login(ctx: &mut Ctx) -> i32 {
    let default = if ctx.cfg.username.is_empty() { last_username(&ctx.sc) } else { ctx.cfg.username.clone() };
    let Some(user) = term::read_line("VPN username", &default).filter(|u| !u.is_empty()) else { return canceled() };
    let Some(p1) = term::read_secret("Password (without OTP)") else { return canceled() };
    let Some(p2) = term::read_secret("Repeat password") else { return canceled() };
    if p1.expose() != p2.expose() {
        term::fail("Passwords don't match, nothing saved.");
        return 1;
    }
    let hex = match secret::protect(&p1) {
        Ok(hex) => hex,
        Err(e) => {
            term::fail(&format!("Encrypting the password failed: {e}"));
            return 1;
        }
    };
    let name = user.clone();
    if !ctx.update(|cfg| {
        cfg.password = hex;
        cfg.username = name;
    }) {
        return 1;
    }
    let who = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    term::ok(&format!("Saved for {user} (DPAPI-encrypted for {who})."));
    term::dim("Connect with: vpn <otp>");
    0
}

pub fn logout(ctx: &mut Ctx) -> i32 {
    if ctx.cfg.password.is_empty() {
        term::dim("No password saved.");
        return 0;
    }
    if !ctx.update(|cfg| cfg.password.clear()) {
        return 1;
    }
    term::ok("Saved password removed.");
    0
}

pub fn choose(ctx: &mut Ctx) -> i32 {
    match conn(ctx, true) {
        Ok(c) => {
            term::ok(&format!("Controlling: {}", c.name));
            0
        }
        Err(code) => code,
    }
}

const KEYS: [&str; 5] = ["connection", "username", "passvia", "timeout", "offersave"];

pub fn config(ctx: &mut Ctx, key: Option<&str>, value: Option<&str>) -> i32 {
    if let (Some(k), Some(v)) = (key, value) {
        let written = match k {
            "connection" => ctx.update(|cfg| cfg.connection = v.to_owned()),
            "username" => ctx.update(|cfg| cfg.username = v.to_owned()),
            "passvia" => {
                let via = match v.to_lowercase().as_str() {
                    "console" => PasswordVia::Console,
                    "arg" if !config::ALLOW_PASSWORD_ARG => {
                        term::fail("passvia arg is disabled in this build: it puts the password on a command line");
                        return 2;
                    }
                    "arg" => {
                        term::dim("password+OTP are now on the sccli command line while it runs");
                        PasswordVia::Arg
                    }
                    _ => {
                        term::fail("passvia is 'console' or 'arg'");
                        return 2;
                    }
                };
                ctx.update(|cfg| cfg.password_via = via)
            }
            "timeout" => match v.parse::<u32>() {
                Ok(n) if n >= 5 => ctx.update(|cfg| cfg.timeout_sec = n),
                _ => {
                    term::fail("timeout needs a number of seconds (5 or more)");
                    return 2;
                }
            },
            "offersave" => {
                let on = matches!(v.to_lowercase().as_str(), "1" | "true" | "yes" | "y" | "on");
                ctx.update(|cfg| cfg.offer_save = on)
            }
            _ => {
                term::fail(&format!("Unknown setting '{k}'. Settings: {}", KEYS.join(", ")));
                return 2;
            }
        };
        if !written {
            return 1;
        }
        term::ok(&format!("{k} = {v}"));
        return 0;
    }
    let path = config::path().map(|p| p.display().to_string()).unwrap_or_default();
    term::line(&[("  Settings", C::Cyan), (&format!("   {path}"), C::Gray)]);
    let c = &ctx.cfg;
    let auto = |s: &str| if s.is_empty() { "(auto)".to_owned() } else { s.to_owned() };
    let rows = [
        ("connection", auto(&c.connection)),
        ("username", auto(&c.username)),
        ("passvia", via_text(c.password_via).to_owned()),
        ("timeout", c.timeout().as_secs().to_string()),
        ("offersave", c.offer_save.to_string()),
        ("password", if c.password.is_empty() { "not saved".into() } else { "saved (DPAPI)".into() }),
    ];
    for (k, v) in rows {
        term::line(&[(&format!("    {k:<12}"), C::Gray), (&v, C::Plain)]);
    }
    term::dim("change: vpn config <setting> <value>");
    0
}

pub fn import(ctx: &mut Ctx, file: &str, overwrite: bool) -> i32 {
    if file.is_empty() {
        term::fail("Usage: vpn import <file> [-o]   (Sophos Connect provisioning file, .pro or .scx)");
        return 2;
    }
    let path = std::path::absolute(file).unwrap_or_else(|_| file.into());
    if !path.is_file() {
        term::fail(&format!("File not found: {}", path.display()));
        return 1;
    }
    let p = path.to_string_lossy().into_owned();
    let mut args = vec!["add", "-f", p.as_str()];
    if overwrite {
        args.push("-o");
    }
    match ctx.sc.run(&args) {
        Ok(out) if out.ok() => {
            let name =
                out.lines.iter().rev().find(|l| !l.trim().is_empty()).map(|l| l.trim().to_owned()).unwrap_or_default();
            term::ok(&format!("Imported: {name}"));
            if ctx.cfg.connection.is_empty() && !name.is_empty() {
                ctx.update(|cfg| cfg.connection = name);
            }
            0
        }
        Ok(out) => {
            term::fail(&format!("sccli add failed: {}", sccli::error_text(out.code)));
            for l in out.lines.iter().filter(|l| !l.trim().is_empty()) {
                term::dim(l.trim());
            }
            if !overwrite {
                term::dim("Already imported? Replace it with: vpn import <file> -o");
            }
            1
        }
        Err(e) => {
            term::fail(&format!("sccli.exe could not be started: {e}"));
            1
        }
    }
}

pub fn gui() -> i32 {
    let exe = std::env::current_exe().map(|p| p.with_file_name("vpn-gui.exe")).unwrap_or_default();
    match std::process::Command::new(&exe).spawn() {
        Ok(_) => 0,
        Err(e) => {
            term::fail(&format!("{} could not be started: {e}", exe.display()));
            1
        }
    }
}

pub fn version(sc: Option<&Sccli>) -> i32 {
    term::line(&[("  HST-vpn ", C::Cyan), (vpn_core::VERSION, C::Plain)]);
    if let Some(out) = sc.and_then(|s| s.run(&["show", "-v"]).ok()) {
        block(&out.lines);
    }
    0
}

pub fn help() {
    term::line(&[
        ("  HST-vpn", C::White),
        (&format!(" {}  ", vpn_core::VERSION), C::Gray),
        ("Sophos Connect from the command line", C::Plain),
    ]);
    term::line(&[]);
    let rows = [
        ("vpn", "status (default)", "s"),
        ("vpn up [otp] [-f]", "connect, asks for whatever is missing, -f also when connected", "c, on"),
        ("vpn <otp>", "shortcut for: vpn up <otp>", ""),
        ("vpn down", "disconnect", "d, off"),
        ("vpn re [otp]", "reconnect", "r"),
        ("vpn toggle [otp]", "up if down, down if up", "t"),
        ("vpn watch", "live status line, rings the bell when the tunnel drops", "w"),
        ("vpn info", "everything sccli knows + gateway policy", "i"),
        ("vpn log [n] [-r]", "recent tunnel events, -r for the raw OpenVPN log", "l"),
        ("vpn login", "save username + password (DPAPI-encrypted)", ""),
        ("vpn logout", "forget the saved password", ""),
        ("vpn use", "choose which Sophos Connect connection to control", ""),
        ("vpn config [k v]", "show or change settings", ""),
        ("vpn import <file>", "add a Sophos Connect provisioning file (.pro, .scx)", ""),
        ("vpn gui", "open the window", ""),
        ("vpn install", "install for this user (--all-users, --dir <folder>, -y)", ""),
        ("vpn uninstall", "remove it again", ""),
        ("vpn status -q", "silent, exit code 0 = connected (for scripts)", ""),
    ];
    for (cmd, what, alias) in rows {
        let alias = if alias.is_empty() { String::new() } else { format!("  ({alias})") };
        term::line(&[(&format!("  {cmd:<20}"), C::Cyan), (what, C::Plain), (&alias, C::Gray)]);
    }
    term::line(&[]);
    let path = config::path().map(|p| p.display().to_string()).unwrap_or_default();
    term::dim(&format!("Password and OTP are sent as <password><otp>. Config: {path}"));
}
