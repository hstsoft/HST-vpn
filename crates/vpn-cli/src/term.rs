//! Console output and input: colors, in-place lines, spinner, prompts, Ctrl+C.
//!
//! Colors and in-place redraws only on a real console. NO_COLOR turns colors off.
//! Echo and cursor are restored when Ctrl+C ends the program in the middle of a prompt.

use std::io::{self, Read, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use vpn_core::secret::Secret;
use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, CTRL_BREAK_EVENT, CTRL_C_EVENT, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
    ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetConsoleProcessList,
    GetConsoleScreenBufferInfo, GetNumberOfConsoleInputEvents, GetStdHandle, INPUT_RECORD, KEY_EVENT,
    ReadConsoleInputW, ReadConsoleW, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler, SetConsoleMode,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum C {
    Plain,
    Green,
    Red,
    Orange,
    Yellow,
    Cyan,
    Gray,
    White,
}

pub const OK: &str = "\u{2713}"; // check mark
pub const BAD: &str = "\u{2718}"; // heavy ballot x

struct Term {
    color: bool,
    vt: bool,
    tty: bool,
    /// console output mode before we enabled VT, restored at exit
    out_mode: Option<u32>,
}

static TERM: OnceLock<Term> = OnceLock::new();
/// Ctrl+C is turned into CANCEL instead of ending the program
static CATCH: AtomicBool = AtomicBool::new(false);
static CANCEL: AtomicBool = AtomicBool::new(false);
static CURSOR_HIDDEN: AtomicBool = AtomicBool::new(false);
/// input mode to restore while echo is off, NO_MODE otherwise
static ECHO_MODE: AtomicU32 = AtomicU32::new(NO_MODE);
const NO_MODE: u32 = u32::MAX;

fn term() -> &'static Term {
    TERM.get_or_init(|| Term { color: false, vt: false, tty: false, out_mode: None })
}

fn stdin_handle() -> HANDLE {
    unsafe { GetStdHandle(STD_INPUT_HANDLE) }
}

fn stdout_handle() -> HANDLE {
    unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
}

pub fn init() {
    let out = stdout_handle();
    let mut mode = 0;
    let tty = unsafe { GetConsoleMode(out, &mut mode) } != 0;
    let mut out_mode = None;
    let vt = tty
        && (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 || {
            let ok = unsafe { SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) } != 0;
            if ok {
                out_mode = Some(mode);
            }
            ok
        });
    let color = vt && std::env::var_os("NO_COLOR").is_none();
    let _ = TERM.set(Term { color, vt, tty, out_mode });
    unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
}

/// undo console changes before exit
pub fn finish() {
    restore_input();
    if CURSOR_HIDDEN.swap(false, Ordering::Relaxed) {
        write("\x1b[?25h");
    }
    if let Some(m) = term().out_mode {
        unsafe { SetConsoleMode(stdout_handle(), m) };
    }
}

fn restore_input() {
    let m = ECHO_MODE.swap(NO_MODE, Ordering::Relaxed);
    if m != NO_MODE {
        unsafe { SetConsoleMode(stdin_handle(), m) };
    }
}

unsafe extern "system" fn on_ctrl(ctrl: u32) -> windows_sys::core::BOOL {
    if ctrl != CTRL_C_EVENT && ctrl != CTRL_BREAK_EVENT {
        return 0;
    }
    if CATCH.load(Ordering::Relaxed) {
        CANCEL.store(true, Ordering::Relaxed);
        return 1;
    }
    finish();
    write("\r\n");
    0
}

/// while alive: cursor hidden, Ctrl+C sets the cancel flag. Dropping clears the progress line
pub struct Busy;

impl Busy {
    pub fn start() -> Busy {
        CANCEL.store(false, Ordering::Relaxed);
        CATCH.store(true, Ordering::Relaxed);
        if term().vt && term().tty {
            CURSOR_HIDDEN.store(true, Ordering::Relaxed);
            write("\x1b[?25l");
        }
        Busy
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        clear_inline();
        if CURSOR_HIDDEN.swap(false, Ordering::Relaxed) {
            write("\x1b[?25h");
        }
        CATCH.store(false, Ordering::Relaxed);
    }
}

pub fn cancel_flag() -> &'static AtomicBool {
    &CANCEL
}

fn write(s: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

fn render(parts: &[(&str, C)]) -> String {
    let mut s = String::new();
    for &(text, c) in parts {
        let code = match c {
            _ if !term().color => None,
            C::Plain => None,
            C::Green => Some("92"),
            C::Red => Some("91"),
            C::Orange => Some("38;5;208"),
            C::Yellow => Some("93"),
            C::Cyan => Some("96"),
            C::Gray => Some("90"),
            C::White => Some("97"),
        };
        match code {
            Some(code) => s.push_str(&format!("\x1b[{code}m{text}\x1b[0m")),
            None => s.push_str(text),
        }
    }
    s
}

pub fn line(parts: &[(&str, C)]) {
    write(&(render(parts) + "\n"));
}

pub fn part(parts: &[(&str, C)]) {
    write(&render(parts));
}

fn width() -> usize {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    if unsafe { GetConsoleScreenBufferInfo(stdout_handle(), &mut info) } == 0 {
        return 80;
    }
    (info.srWindow.Right - info.srWindow.Left + 1).max(20) as usize
}

/// redraw the current line in place (spinner, watch), cut to the window width
pub fn inline(parts: &[(&str, C)]) {
    if !term().tty {
        return;
    }
    let mut budget = width() - 1;
    let mut cut: Vec<(String, C)> = Vec::new();
    for &(text, c) in parts {
        let t: String = text.chars().take(budget).collect();
        budget -= t.chars().count();
        cut.push((t, c));
    }
    let refs: Vec<(&str, C)> = cut.iter().map(|(t, c)| (t.as_str(), *c)).collect();
    let tail = if term().vt { "\x1b[K".to_owned() } else { " ".repeat(budget) };
    write(&format!("\r{}{tail}", render(&refs)));
}

pub fn clear_inline() {
    if term().tty {
        write(&if term().vt { "\r\x1b[K".to_owned() } else { format!("\r{}\r", " ".repeat(width() - 1)) });
    }
}

pub fn bell() {
    if term().tty {
        write("\x07");
    }
}

pub fn ok(msg: &str) {
    line(&[(&format!("  {OK}  "), C::Green), (msg, C::Plain)]);
}

pub fn fail(msg: &str) {
    line(&[(&format!("  {BAD}  "), C::Red), (msg, C::Plain)]);
}

pub fn note(msg: &str) {
    line(&[("  !  ", C::Orange), (msg, C::Plain)]);
}

pub fn dim(msg: &str) {
    line(&[(&format!("    {msg}"), C::Gray)]);
}

pub fn heading(msg: &str) {
    line(&[(&format!("  {msg}"), C::Cyan)]);
}

/// "    Label     value..."
pub fn row(label: &str, value: &[(&str, C)]) {
    let label = format!("    {label:<9} ");
    let mut parts = vec![(label.as_str(), C::Gray)];
    parts.extend_from_slice(value);
    line(&parts);
}

pub fn kv(key: &str, value: &str) {
    line(&[(&format!("    {key:<30} "), C::Gray), (value, C::Plain)]);
}

#[derive(Default)]
pub struct Spinner(usize);

impl Spinner {
    pub fn next(&mut self) -> &'static str {
        // braille dots U+280B U+2819 U+2839 U+2838 U+283C U+2834 U+2826 U+2827 U+2807 U+280F
        const FRAMES: [&str; 10] = [
            "\u{280B}", "\u{2819}", "\u{2839}", "\u{2838}", "\u{283C}", "\u{2834}", "\u{2826}", "\u{2827}", "\u{2807}",
            "\u{280F}",
        ];
        self.0 = self.0.wrapping_add(1);
        FRAMES[self.0 % FRAMES.len()]
    }
}

fn stdin_is_console() -> bool {
    let mut m = 0;
    unsafe { GetConsoleMode(stdin_handle(), &mut m) != 0 }
}

/// one line from stdin, None at end of input
pub fn answer() -> Option<String> {
    read_stdin_line()
}

fn read_stdin_line() -> Option<String> {
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(clean_line(&s).to_owned()),
    }
}

/// PowerShell puts a BOM (U+FEFF) in front of text piped to a program
fn clean_line(s: &str) -> &str {
    s.trim_start_matches('\u{FEFF}').trim_end_matches(['\r', '\n'])
}

/// "  Label [default]: ", empty answer = default
pub fn read_line(label: &str, default: &str) -> Option<String> {
    let hint = if default.is_empty() { String::new() } else { format!(" [{default}]") };
    part(&[(&format!("  {label}"), C::Plain), (&hint, C::Gray), (": ", C::Plain)]);
    let v = read_stdin_line()?;
    let v = v.trim();
    Some(if v.is_empty() { default.to_owned() } else { v.to_owned() })
}

/// no echo on a console, the buffer is wiped after use. None if cancelled or empty
pub fn read_secret(label: &str) -> Option<Secret> {
    part(&[(&format!("  {label}: "), C::Plain)]);
    if !stdin_is_console() {
        let mut s = Zeroizing::new(String::new());
        io::stdin().read_line(&mut s).ok()?;
        let v = clean_line(&s).to_owned();
        return (!v.is_empty()).then(|| Secret::new(v));
    }
    let h = stdin_handle();
    let mut mode = 0;
    unsafe { GetConsoleMode(h, &mut mode) };
    ECHO_MODE.store(mode, Ordering::Relaxed);
    unsafe { SetConsoleMode(h, (mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & !ENABLE_ECHO_INPUT) };
    let mut buf = Zeroizing::new(vec![0u16; 1024]);
    let mut n = 0u32;
    let ok = unsafe { ReadConsoleW(h, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n, std::ptr::null()) };
    restore_input();
    write("\n");
    if ok == 0 {
        return None;
    }
    let units = &buf[..n as usize];
    let end = units.iter().position(|&u| u == u16::from(b'\r') || u == u16::from(b'\n')).unwrap_or(units.len());
    let s = String::from_utf16(&units[..end]).ok()?;
    (!s.is_empty()).then(|| Secret::new(s))
}

/// "  ? Question detail [y/N] ", accepts y and j
pub fn yes_no(question: &str, detail: &str, default: bool) -> bool {
    let detail = if detail.is_empty() { String::new() } else { format!(" {detail}") };
    let hint = if default { " [Y/n] " } else { " [y/N] " };
    part(&[("  ? ", C::Cyan), (question, C::Plain), (&detail, C::Gray), (hint, C::Plain)]);
    match read_stdin_line() {
        Some(a) if !a.trim().is_empty() => matches!(a.trim().chars().next(), Some('y' | 'Y' | 'j' | 'J')),
        _ => default,
    }
}

/// waits up to `d`, true if q, Esc or Ctrl+C was pressed
pub fn wait_quit(d: Duration) -> bool {
    let end = Instant::now() + d;
    if !stdin_is_console() {
        while Instant::now() < end && !CANCEL.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
        }
        return CANCEL.load(Ordering::Relaxed);
    }
    let h = stdin_handle();
    loop {
        if CANCEL.load(Ordering::Relaxed) {
            return true;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        if unsafe { WaitForSingleObject(h, left.as_millis().min(100) as u32) } != WAIT_OBJECT_0 {
            continue;
        }
        let mut count = 0u32;
        unsafe { GetNumberOfConsoleInputEvents(h, &mut count) };
        if count == 0 {
            continue;
        }
        let mut recs = [INPUT_RECORD::default(); 16];
        let mut read = 0u32;
        unsafe { ReadConsoleInputW(h, recs.as_mut_ptr(), recs.len() as u32, &mut read) };
        for r in &recs[..read as usize] {
            if u32::from(r.EventType) == KEY_EVENT {
                let k = unsafe { r.Event.KeyEvent };
                // Q or Esc
                if k.bKeyDown != 0 && matches!(k.wVirtualKeyCode, 0x51 | 0x1B) {
                    return true;
                }
            }
        }
    }
}

/// started by double click: no shell shares our console
pub fn own_console() -> bool {
    let mut ids = [0u32; 4];
    unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) == 1 }
}

pub fn pause() {
    line(&[]);
    part(&[("  Press Enter to close ", C::Plain)]);
    let mut b = [0u8; 1];
    let _ = io::stdin().read(&mut b);
}
