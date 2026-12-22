//! The window: status, OTP field, connect / disconnect, settings.
//! Typing the sixth OTP digit connects right away when username and password are known.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use chrono::Local;
use eframe::egui::{self, Align, Button, Color32, Key, Layout, RichText, Sense, Spinner, Stroke, TextEdit};
use lucide_icons::Icon;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use vpn_core::config::{self, Config, PasswordVia};
use vpn_core::fmt;
use vpn_core::sccli::Sccli;
use vpn_core::secret::{self, Secret};
use vpn_core::status::Kind;
use zeroize::{Zeroize, Zeroizing};

use crate::theme::{self, Accent};
use crate::win;
use crate::worker::{self, ConnectReq, Shared, State};

pub const TITLE: &str = "HST-vpn";

#[derive(PartialEq)]
enum Page {
    Main,
    Settings,
}

pub struct App {
    sc: Option<Sccli>,
    cfg: Config,
    st: State,
    mode: Arc<AtomicU8>,
    otp: String,
    user: String,
    password: Zeroizing<String>,
    save_pw: bool,
    /// the saved password failed to decrypt (other user or PC)
    pw_broken: bool,
    page: Page,
    reconnect: bool,
    focus_otp: bool,
    /// OTP of the last attempt, still unused when sccli showed no prompt
    pending_otp: String,
    accent: Accent,
    accent_read: Instant,
    icon_for: Option<Option<Kind>>,
    background: Option<Color32>,
    local_note: Option<String>,
    config_seen: Option<SystemTime>,
    config_read: Instant,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> App {
        theme::fonts(&cc.egui_ctx);
        let accent = Accent::read();
        theme::apply(&cc.egui_ctx, accent);
        let config_seen = config::modified();
        let (cfg, warning) = Config::load();
        let sc = Sccli::locate();
        let st: State = Arc::new(Mutex::new(Shared { wanted: cfg.connection.clone(), ..Shared::default() }));
        let mode = Arc::new(AtomicU8::new(worker::FOCUSED));
        match &sc {
            Some(sc) => worker::start_poller(sc.clone(), st.clone(), cc.egui_ctx.clone(), mode.clone()),
            None => worker::lock(&st).problem = Some("sccli.exe not found. Is Sophos Connect installed?".into()),
        }
        App {
            sc,
            user: cfg.username.clone(),
            // saving the password is opt-in
            save_pw: false,
            cfg,
            st,
            mode,
            otp: String::new(),
            password: Zeroizing::new(String::new()),
            pw_broken: false,
            page: Page::Main,
            reconnect: false,
            focus_otp: true,
            pending_otp: String::new(),
            accent,
            accent_read: Instant::now(),
            icon_for: None,
            background: None,
            local_note: warning,
            config_seen,
            config_read: Instant::now(),
        }
    }

    /// reads the settings again before saving, `vpn` may have changed them
    fn update(&mut self, change: impl FnOnce(&mut Config)) {
        let (cfg, saved) = self.cfg.update(change);
        self.adopt(cfg);
        if let Err(e) = saved {
            self.local_note = Some(format!("Settings not saved: {e}"));
        }
    }

    /// takes over the saved settings
    fn adopt(&mut self, cfg: Config) {
        if cfg.connection != self.cfg.connection && !cfg.connection.is_empty() {
            let mut s = worker::lock(&self.st);
            s.wanted = cfg.connection.clone();
            if s.name.as_ref().is_some_and(|n| *n != cfg.connection) {
                s.name = None;
                s.refresh = true;
            }
        }
        // typed usernames stay
        if self.user.trim() == self.cfg.username {
            self.user = cfg.username.clone();
        }
        if cfg.password != self.cfg.password {
            self.pw_broken = false;
        }
        self.cfg = cfg;
    }

    fn has_password(&self) -> bool {
        !self.cfg.password.is_empty() && !self.pw_broken
    }

    fn ready(&self) -> bool {
        (!self.cfg.username.is_empty() || !self.user.trim().is_empty())
            && (self.has_password() || !self.password.is_empty())
    }

    fn connect(&mut self, ctx: &egui::Context, name: &str) {
        self.local_note = None;
        let Some(otp) = vpn_core::clean_otp(&self.otp) else {
            self.local_note = Some(format!("The OTP has {} digits.", vpn_core::OTP_DIGITS));
            return;
        };
        let user = if self.cfg.username.is_empty() { self.user.trim().to_owned() } else { self.cfg.username.clone() };
        if user.is_empty() {
            self.local_note = Some("Enter your VPN username.".into());
            return;
        }
        let saved = if self.has_password() {
            match secret::unprotect(&self.cfg.password) {
                Ok(p) => Some(p),
                Err(_) => {
                    self.pw_broken = true;
                    self.local_note =
                        Some("The saved password can't be decrypted here (other user or PC?). Enter it.".into());
                    return;
                }
            }
        } else {
            None
        };
        let saved_pw = saved.is_some();
        let pw = saved.unwrap_or_else(|| Secret::new(self.password.to_string()));
        if pw.is_empty() {
            self.local_note = Some("Enter your password.".into());
            return;
        }
        let Some(sc) = self.sc.clone() else { return };
        let save = (!saved_pw && self.save_pw).then(|| pw.clone());
        let req = ConnectReq {
            name: name.to_owned(),
            user,
            secret: pw.join(&otp),
            via: self.cfg.password_via,
            timeout: self.cfg.timeout(),
            saved_pw,
            save,
        };
        worker::connect(sc, self.st.clone(), ctx.clone(), req);
        self.pending_otp = otp;
        self.otp.clear();
        self.reconnect = false;
    }

    fn view(&self) -> Shared {
        worker::lock(&self.st).clone()
    }

    fn hwnd(frame: &eframe::Frame) -> Option<isize> {
        match frame.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
            _ => None,
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        let (minimized, focused) = ctx.input(|i| (i.viewport().minimized, i.viewport().focused));
        let mode = if minimized == Some(true) {
            worker::HIDDEN
        } else if focused == Some(false) {
            worker::VISIBLE
        } else {
            worker::FOCUSED
        };
        self.mode.store(mode, Ordering::Relaxed);

        // before the connection name below: a `vpn use` would otherwise be saved over
        if self.config_read.elapsed() > Duration::from_secs(1) {
            self.config_read = Instant::now();
            let seen = config::modified();
            if seen != self.config_seen
                && let Some(cfg) = Config::current()
            {
                self.config_seen = seen;
                self.adopt(cfg);
            }
        }

        let (name, login, kind, busy) = {
            let mut s = worker::lock(&self.st);
            let busy = s.busy.is_some() || worker::waiting(&s);
            (s.name.clone(), s.saved_login.take(), s.snap.as_ref().map(|x| x.kind), busy)
        };
        if let Some(n) = name.filter(|n| *n != self.cfg.connection) {
            self.update(|c| c.connection = n);
        }
        if let Some((user, pw)) = login {
            let hex = match pw.map(|pw| secret::protect(&pw)) {
                Some(Ok(hex)) => Some(hex),
                Some(Err(e)) => {
                    self.local_note = Some(format!("Encrypting the password failed: {e}"));
                    None
                }
                None => None,
            };
            self.update(|c| {
                c.username = user;
                if let Some(hex) = hex {
                    c.password = hex;
                }
            });
            self.password.zeroize();
        }

        // taskbar icon shows the state
        let shown = if busy { Some(Kind::Busy) } else { kind };
        if self.icon_for != Some(shown) {
            if shown == Some(Kind::Down) {
                self.focus_otp = true;
            }
            if let Some(h) = Self::hwnd(frame) {
                let color = match shown {
                    Some(Kind::Up) => vpn_core::icon::GREEN,
                    Some(Kind::Busy) => vpn_core::icon::AMBER,
                    _ => vpn_core::icon::GRAY,
                };
                win::set_icons(h, color);
                self.icon_for = Some(shown);
            }
        }
        let fill = ctx.global_style().visuals.panel_fill;
        if self.background != Some(fill)
            && let Some(h) = Self::hwnd(frame)
        {
            win::set_background(h, [fill.r(), fill.g(), fill.b()]);
            self.background = Some(fill);
        }
        if self.accent_read.elapsed() > Duration::from_secs(5) {
            self.accent_read = Instant::now();
            let a = Accent::read();
            if a != self.accent {
                self.accent = a;
                theme::apply(ctx, a);
            }
        }
    }

    /// eframe's default is see-through
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let dark = ui.visuals().dark_mode;
        let v = self.view();
        egui::Panel::bottom("footer").resizable(false).show(ui, |ui| self.footer(ui));
        egui::CentralPanel::default_margins().show(ui, |ui| match self.page {
            Page::Main => self.main_page(ui, &ctx, &v, dark),
            Page::Settings => self.settings_page(ui, &v),
        });
        if v.busy.is_some() || worker::waiting(&v) {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if v.snap.as_ref().is_some_and(|s| s.kind == Kind::Up) {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}

/// height of rows with text fields and buttons
const ROW: f32 = 30.0;

/// distance from the top of a laid out text to its baseline
fn baseline(g: &egui::Galley) -> f32 {
    g.rows.first().map_or(g.size().y, |r| r.pos.y + r.row.glyphs.first().map_or(r.size.y, |gl| gl.pos.y))
}

/// Dot, state and connection name painted on one shared baseline. The dot spans from the
/// baseline to about cap height, so it sits level with the letters, not with the text box.
fn header(ui: &mut egui::Ui, color: Color32, filled: bool, state: String, name: String) {
    const SIZE: f32 = 20.0;
    let painter = ui.painter().clone();
    let big = painter.layout_no_wrap(state, egui::FontId::proportional(SIZE), color);
    let small = painter.layout_no_wrap(name, egui::FontId::proportional(14.0), ui.visuals().weak_text_color());
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), big.size().y), Sense::hover());
    let base = rect.top() + baseline(&big);
    let r = SIZE * 0.34;
    let center = egui::pos2(rect.left() + r + 1.0, base - r);
    if filled {
        painter.circle_filled(center, r, color);
    } else {
        painter.circle_stroke(center, r - 1.0, egui::Stroke::new(2.0, color));
    }
    painter.galley(egui::pos2(rect.left() + 2.0 * r + 10.0, rect.top()), big, color);
    let x = rect.right() - small.size().x;
    let y = base - baseline(&small);
    painter.galley(egui::pos2(x, y), small, Color32::PLACEHOLDER);
}

/// Spinner + text on one midline: the middle of the lowercase letters, measured from baseline.
fn stage_line(ui: &mut egui::Ui, text: String) {
    const TEXT_X: f32 = 24.0;
    let font = egui::TextStyle::Body.resolve(ui.style());
    let color = ui.visuals().text_color();
    let galley = ui.painter().layout_no_wrap(text, font.clone(), color);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(TEXT_X + galley.size().x, galley.size().y), Sense::hover());
    let mid = rect.top() + baseline(&galley) - font.size * 0.26;
    Spinner::new()
        .size(16.0)
        .paint_at(ui, egui::Rect::from_center_size(egui::pos2(rect.left() + 8.0, mid), egui::vec2(16.0, 16.0)));
    ui.painter().galley(egui::pos2(rect.left() + TEXT_X, rect.top()), galley, color);
}

/// A row whose height is set before anything is placed in it. egui centers each widget in the
/// height the row has when that widget is added, so a row that grows later leaves the first
/// widgets too high.
fn row<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = ROW;
        ui.horizontal(add).inner
    })
    .inner
}

/// Button::fill keeps one color in every state, so the fills go into the widget visuals
fn accent_button(ui: &mut egui::Ui, text: &str, accent: Accent, dark: bool, enabled: bool) -> egui::Response {
    ui.scope(|ui| {
        let w = &mut ui.visuals_mut().widgets;
        for (v, fill) in [&mut w.inactive, &mut w.hovered, &mut w.active].into_iter().zip(accent.fills(dark)) {
            v.weak_bg_fill = fill;
            v.bg_stroke = Stroke::NONE;
        }
        let b = Button::new(RichText::new(text).color(accent.text(dark))).min_size(egui::vec2(96.0, ROW));
        ui.add_enabled(enabled, b)
    })
    .inner
}

impl App {
    fn main_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, v: &Shared, dark: bool) {
        let kind = v.snap.as_ref().map(|s| s.kind);
        let waiting = worker::waiting(v);
        let (color, filled, label) = match (&v.busy, kind) {
            (Some(b), _) => (theme::amber(dark), true, b.what.to_owned()),
            _ if waiting => (theme::amber(dark), true, "Disconnecting".to_owned()),
            (None, Some(Kind::Up)) => (theme::green(dark), true, "Connected".to_owned()),
            (None, Some(Kind::Down)) => (theme::red(dark), false, "Disconnected".to_owned()),
            (None, Some(Kind::Busy)) => {
                (theme::amber(dark), true, v.snap.as_ref().map(|s| s.state.clone()).unwrap_or_default())
            }
            (None, None) => (ui.visuals().weak_text_color(), false, "Checking".to_owned()),
        };
        header(ui, color, filled, label, v.name.clone().unwrap_or_default());
        ui.add_space(4.0);

        if let Some(p) = &v.problem {
            ui.colored_label(theme::red(dark), p);
            if v.name.is_none() && v.choices.len() > 1 {
                for c in &v.choices {
                    if ui.button(c).clicked() {
                        let mut s = worker::lock(&self.st);
                        s.wanted = c.clone();
                        s.refresh = true;
                    }
                }
            }
            return;
        }

        if let Some(b) = &v.busy {
            row(ui, |ui| {
                stage_line(ui, format!("{}   {}", b.stage, fmt::secs(b.started.elapsed())));
            });
            ui.add_space(8.0);
            if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                b.cancel.store(true, Ordering::Relaxed);
            }
        } else if waiting {
            let t = v.sc_busy.map(|t| t.elapsed()).unwrap_or_default();
            row(ui, |ui| stage_line(ui, format!("Sophos Connect is finishing a disconnect   {}", fmt::secs(t))));
        } else if let Some(s) = v.snap.as_ref().filter(|s| s.kind == Kind::Up) {
            egui::Grid::new("details").num_columns(2).spacing([18.0, 6.0]).show(ui, |ui| {
                let row = |ui: &mut egui::Ui, k: &str, val: String| {
                    ui.label(RichText::new(k).weak());
                    ui.label(val);
                    ui.end_row();
                };
                row(ui, "IP", s.ip.clone());
                if !s.dns.is_empty() {
                    row(ui, "DNS", s.dns.join(", "));
                }
                if let Some(t) = s.since {
                    let up = fmt::span((Local::now() - t).num_seconds());
                    row(ui, "Since", format!("{}   up {up}", t.format("%H:%M")));
                }
                let (up, down) = (Icon::ArrowUp.unicode(), Icon::ArrowDown.unicode());
                let rates = s.rates.map_or("measuring".to_owned(), |(a, b)| {
                    format!("{up} {}   {down} {}", fmt::rate(a), fmt::rate(b))
                });
                row(ui, "Traffic", rates);
                row(ui, "Total", format!("{up} {}   {down} {}", fmt::bytes(s.sent as f64), fmt::bytes(s.recv as f64)));
            });
            ui.add_space(8.0);
            let name = v.name.clone().unwrap_or_default();
            if self.reconnect {
                self.login_form(ui, ctx, &name, "Reconnect", dark);
            } else {
                row(ui, |ui| {
                    if accent_button(ui, "Disconnect", self.accent, dark, true).clicked()
                        && let Some(sc) = self.sc.clone()
                    {
                        worker::disconnect(sc, self.st.clone(), ctx.clone(), name.clone());
                    }
                    if ui.button("Reconnect").clicked() {
                        self.reconnect = true;
                        self.focus_otp = true;
                    }
                });
            }
        } else if let Some(name) = v.name.clone().filter(|_| kind.is_some()) {
            if let Some(t) = v.last_connect {
                ui.label(RichText::new(format!("Last connected {}", t.format("%Y-%m-%d %H:%M"))).weak());
                ui.add_space(4.0);
            }
            self.login_form(ui, ctx, &name, "Connect", dark);
        }

        if let Some(t) = &v.lost_at {
            ui.colored_label(theme::red(dark), format!("Connection lost at {t}. A new login needs a fresh OTP."));
        }
        if let Some(n) = &self.local_note {
            ui.colored_label(theme::red(dark), n);
        }
        if let Some(n) = &v.note {
            ui.colored_label(if n.good { theme::green(dark) } else { theme::red(dark) }, &n.text);
            for h in &n.hints {
                ui.label(RichText::new(h).weak());
            }
        }
        if config::ALLOW_PASSWORD_ARG && v.fallback && v.busy.is_none() {
            ui.label(RichText::new(
                "Fallback: pass the password as \"-p\" argument. It works, but password+OTP are then part of \
                 the sccli command line for a few seconds, which endpoint protection (EDR) may log.",
            ));
            if ui.button("Use the -p fallback from now on").clicked() {
                self.update(|c| c.password_via = PasswordVia::Arg);
                self.otp = std::mem::take(&mut self.pending_otp);
                if let Some(name) = v.name.clone() {
                    self.connect(ctx, &name);
                }
            }
        }
    }

    /// bottom bar, in its own panel so content above can't run into it
    fn footer(&mut self, ui: &mut egui::Ui) {
        row(ui, |ui| match self.page {
            Page::Main => {
                let user = if self.cfg.username.is_empty() { "(no username)" } else { &self.cfg.username };
                let pw = if self.has_password() { "password saved" } else { "password not saved" };
                ui.label(RichText::new(format!("{user}  |  {pw}")).weak());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let gear = RichText::new(Icon::Settings.unicode()).size(15.0);
                    if ui.button(gear).on_hover_text("Settings").clicked() {
                        self.page = Page::Settings;
                    }
                });
            }
            Page::Settings => {
                ui.label(RichText::new(format!("HST-vpn {}", vpn_core::VERSION)).small().weak());
            }
        });
    }

    /// username and password when not saved, then the OTP. One grid, so labels and fields line up
    fn login_form(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, name: &str, action: &str, dark: bool) {
        let mut submit = false;
        let ask_pw = !self.has_password();
        egui::Grid::new("login").num_columns(2).spacing([14.0, 8.0]).min_row_height(ROW).show(ui, |ui| {
            if self.cfg.username.is_empty() {
                ui.label("Username");
                ui.add(TextEdit::singleline(&mut self.user).desired_width(206.0));
                ui.end_row();
            }
            if ask_pw {
                ui.label("Password");
                ui.add(TextEdit::singleline(&mut *self.password).password(true).desired_width(206.0));
                ui.end_row();
            }
            ui.label("OTP");
            row(ui, |ui| {
                let before = self.otp.clone();
                let r = ui.add(
                    TextEdit::singleline(&mut self.otp)
                        .hint_text("6 digits")
                        .char_limit(7)
                        .desired_width(96.0)
                        .font(egui::FontId::monospace(18.0)),
                );
                self.otp.retain(|c| c.is_ascii_digit());
                if self.focus_otp {
                    r.request_focus();
                    self.focus_otp = false;
                }
                // the sixth digit connects, like the code boxes of sign-in prompts
                if self.otp != before && self.otp.len() == vpn_core::OTP_DIGITS && self.ready() {
                    submit = true;
                }
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    submit = true;
                }
                if accent_button(ui, action, self.accent, dark, self.otp.len() == vpn_core::OTP_DIGITS).clicked() {
                    submit = true;
                }
            });
            ui.end_row();
        });
        if ask_pw {
            ui.checkbox(&mut self.save_pw, "Save password (encrypted for your Windows user)");
        }
        if submit {
            self.connect(ctx, name);
        }
    }

    fn settings_page(&mut self, ui: &mut egui::Ui, v: &Shared) {
        if ui.button((RichText::new(Icon::ArrowLeft.unicode()), "Back")).clicked() {
            self.page = Page::Main;
        }
        ui.add_space(6.0);
        egui::Grid::new("settings").num_columns(2).spacing([18.0, 8.0]).min_row_height(ROW).show(ui, |ui| {
            ui.label("Connection");
            if v.choices.len() > 1 {
                let current = v.name.clone().unwrap_or_default();
                egui::ComboBox::from_id_salt("conn").selected_text(current.clone()).show_ui(ui, |ui| {
                    for c in &v.choices {
                        if ui.selectable_label(*c == current, c).clicked() && *c != current {
                            let mut s = worker::lock(&self.st);
                            s.wanted = c.clone();
                            s.name = None;
                            s.refresh = true;
                        }
                    }
                });
            } else {
                ui.label(v.name.clone().unwrap_or_default());
            }
            ui.end_row();

            ui.label("Username");
            let r = ui.add(TextEdit::singleline(&mut self.user).desired_width(170.0));
            if r.lost_focus() && self.user.trim() != self.cfg.username {
                let user = self.user.trim().to_owned();
                self.update(|c| c.username = user);
            }
            ui.end_row();

            ui.label("Password");
            ui.horizontal(|ui| {
                if self.has_password() {
                    ui.label("saved (DPAPI)");
                    if ui.small_button("Forget").clicked() {
                        self.update(|c| c.password.clear());
                    }
                } else {
                    ui.label("not saved");
                }
            });
            ui.end_row();

            // one radio per row: a grid centers a two line cell, the label would sit between them
            if config::ALLOW_PASSWORD_ARG {
                let mut via = self.cfg.password_via;
                ui.label("Hand-over");
                ui.radio_value(&mut via, PasswordVia::Console, "console prompt of sccli");
                ui.end_row();
                ui.label("");
                ui.radio_value(&mut via, PasswordVia::Arg, "-p argument (on the command line)");
                ui.end_row();
                if via != self.cfg.password_via {
                    self.update(|c| c.password_via = via);
                }
            }

            ui.label("Timeout");
            let mut t = self.cfg.timeout().as_secs() as u32;
            if ui.add(egui::DragValue::new(&mut t).range(5..=300).suffix(" s")).changed() {
                self.update(|c| c.timeout_sec = t);
            }
            ui.end_row();

            ui.label("Config");
            let path = config::path().map(|p| p.display().to_string()).unwrap_or_default();
            ui.add(egui::Label::new(path).truncate());
            ui.end_row();
        });
    }
}
