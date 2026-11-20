//! Run a console program on a pseudo console (ConPTY) and answer its login prompts.
//!
//! sccli reads the password with ReadConsoleW, so piped STDIN is refused. On a console it asks
//! "Enter username:" (even with -u) and then "Enter password:". Both are typed as keystrokes once
//! the prompt shows up. The password never appears on a command line, in the environment or in a
//! file. Needs Windows 10 1809 or later.

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use zeroize::Zeroizing;

use crate::cmdline;
use crate::secret::Secret;
use crate::win::{Handle, wide};

/// screen text kept for error messages
const MAX_TEXT: usize = 32 * 1024;

pub struct PtyChild {
    process: Handle,
    hpc: HPCON,
    _input: Arc<Handle>,
    reader: Option<JoinHandle<()>>,
    screen: Arc<Mutex<Screen>>,
}

#[derive(Default)]
struct Screen {
    /// what the program printed, escape sequences removed, the password redacted
    text: String,
    user_sent: bool,
    answered: bool,
}

/// start `exe args` on a pseudo console, type `user` at its username prompt and `password` at its
/// password prompt, each followed by Enter
pub fn spawn_answering(exe: &Path, args: &[&str], user: &str, password: Secret) -> io::Result<PtyChild> {
    let (in_read, in_write) = pipe()?;
    let (out_read, out_write) = pipe()?;
    let mut hpc: HPCON = 0;
    // wide enough that sccli's messages don't wrap
    let hr = unsafe { CreatePseudoConsole(COORD { X: 160, Y: 40 }, in_read.0, out_write.0, 0, &mut hpc) };
    // the pseudo console holds its own copies, ours would keep the pipes open forever
    drop(in_read);
    drop(out_write);
    if hr < 0 {
        return Err(io::Error::from_raw_os_error(hr));
    }

    let process = match start(exe, args, hpc) {
        Ok(p) => p,
        Err(e) => {
            unsafe { ClosePseudoConsole(hpc) };
            return Err(e);
        }
    };

    let input = Arc::new(in_write);
    let screen = Arc::new(Mutex::new(Screen::default()));
    let reader = {
        let (input, screen, user) = (input.clone(), screen.clone(), user.to_owned());
        std::thread::spawn(move || read_screen(out_read, &input, &screen, &user, password))
    };
    Ok(PtyChild { process, hpc, _input: input, reader: Some(reader), screen })
}

fn pipe() -> io::Result<(Handle, Handle)> {
    let (mut r, mut w): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    if unsafe { CreatePipe(&mut r, &mut w, std::ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((Handle(r), Handle(w)))
}

fn start(exe: &Path, args: &[&str], hpc: HPCON) -> io::Result<Handle> {
    let exe_str = exe.to_string_lossy();
    let app = wide(exe.as_os_str());
    let mut cmd = wide(cmdline::build(&exe_str, args));
    unsafe {
        let mut size = 0usize;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        let mut attrs = vec![0u8; size];
        let list = attrs.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        // the attribute value is the HPCON itself, not a pointer to it
        let ok = UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const core::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        if ok == 0 {
            let e = io::Error::last_os_error();
            DeleteProcThreadAttributeList(list);
            return Err(e);
        }
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        // empty std handles: the child takes the pseudo console's, not our (maybe redirected) ones
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.lpAttributeList = list;
        let mut pi = PROCESS_INFORMATION::default();
        // explicit application name: no search path, no "C:\Program.exe" for paths with spaces
        let ok = CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &si.StartupInfo,
            &mut pi,
        );
        let e = io::Error::last_os_error();
        DeleteProcThreadAttributeList(list);
        if ok == 0 {
            return Err(e);
        }
        drop(Handle(pi.hThread));
        Ok(Handle(pi.hProcess))
    }
}

fn read_screen(out: Handle, input: &Handle, screen: &Mutex<Screen>, user: &str, answer: Secret) {
    let mut vt = VtStrip::default();
    let mut buf = [0u8; 4096];
    loop {
        let mut n = 0u32;
        let ok = unsafe { ReadFile(out.0, buf.as_mut_ptr(), buf.len() as u32, &mut n, std::ptr::null_mut()) };
        if ok == 0 || n == 0 {
            break;
        }
        let visible = vt.feed(&buf[..n as usize]);
        let Ok(mut s) = screen.lock() else { break };
        s.text.push_str(&visible);
        if s.text.len() > MAX_TEXT {
            let mut cut = s.text.len() - MAX_TEXT;
            while !s.text.is_char_boundary(cut) {
                cut += 1;
            }
            s.text.drain(..cut);
        }
        if !s.user_sent && is_user_prompt(&s.text) {
            write_all(input, format!("{user}\r").as_bytes());
            s.user_sent = true;
        }
        if !s.answered && is_password_prompt(&s.text) {
            let mut keys = Zeroizing::new(Vec::with_capacity(answer.expose().len() + 1));
            keys.extend_from_slice(answer.expose().as_bytes());
            keys.push(b'\r');
            write_all(input, &keys);
            s.answered = true;
        }
        // in case the program echoes what it reads
        if s.answered && !answer.is_empty() && s.text.contains(answer.expose()) {
            s.text = answer.redact(&s.text);
        }
    }
}

fn write_all(h: &Handle, mut data: &[u8]) {
    while !data.is_empty() {
        let mut n = 0u32;
        let ok = unsafe { WriteFile(h.0, data.as_ptr(), data.len() as u32, &mut n, std::ptr::null_mut()) };
        if ok == 0 || n == 0 {
            return;
        }
        data = &data[n as usize..];
    }
}

impl PtyChild {
    /// raw exit code once the program has ended
    pub fn try_wait(&self) -> Option<i32> {
        unsafe {
            if WaitForSingleObject(self.process.0, 0) != WAIT_OBJECT_0 {
                return None;
            }
            let mut code = 0u32;
            GetExitCodeProcess(self.process.0, &mut code);
            Some(code as i32)
        }
    }

    pub fn kill(&self) {
        unsafe { TerminateProcess(self.process.0, 1) };
    }

    /// the password prompt was seen and answered
    pub fn answered(&self) -> bool {
        self.screen.lock().map(|s| s.answered).unwrap_or(false)
    }

    /// printed text so far, without escape sequences, answer redacted
    pub fn text(&self) -> String {
        self.screen.lock().map(|s| s.text.clone()).unwrap_or_default()
    }
}

impl Drop for PtyChild {
    fn drop(&mut self) {
        if self.try_wait().is_none() {
            self.kill();
        }
        // ends the pseudo console, the reader then sees the end of its pipe
        unsafe { ClosePseudoConsole(self.hpc) };
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }
}

/// Only "...password:" at the very end of the screen gets the answer. A username or one-time
/// password prompt must never receive it: the gateway would log it as the username.
pub fn is_password_prompt(text: &str) -> bool {
    let t = text.trim_end().to_lowercase();
    t.ends_with("password:") && !t.ends_with("one-time password:")
}

pub fn is_user_prompt(text: &str) -> bool {
    text.trim_end().to_lowercase().ends_with("username:")
}

/// the screen ends in a question nobody answered, e.g. "Enter one-time password:"
pub fn unanswered_prompt(text: &str) -> Option<String> {
    let last = text.lines().map(str::trim).rfind(|l| !l.is_empty())?;
    last.ends_with(':').then(|| last.to_owned())
}

/// removes VT escape sequences and control characters from pseudo console output
#[derive(Default)]
struct VtStrip {
    state: Vt,
    /// incomplete UTF-8 at the end of the last chunk
    pending: Vec<u8>,
}

#[derive(Default, Clone, Copy)]
enum Vt {
    #[default]
    Text,
    Esc,
    Csi,
    Osc,
    OscEsc,
    SkipOne,
}

impl VtStrip {
    fn feed(&mut self, bytes: &[u8]) -> String {
        let mut out = std::mem::take(&mut self.pending);
        for &b in bytes {
            self.state = match (self.state, b) {
                (Vt::Text, 0x1b) => Vt::Esc,
                (Vt::Text, b'\n' | b'\r' | b'\t') => {
                    out.push(b);
                    Vt::Text
                }
                (Vt::Text, 0x00..=0x1f | 0x7f) => Vt::Text,
                (Vt::Text, _) => {
                    out.push(b);
                    Vt::Text
                }
                (Vt::Esc, b'[') => Vt::Csi,
                (Vt::Esc, b']') => Vt::Osc,
                // character set designations take one more byte
                (Vt::Esc, b'(' | b')' | b'*' | b'+' | b'#' | b'%') => Vt::SkipOne,
                (Vt::Esc, _) => Vt::Text,
                (Vt::Csi, 0x40..=0x7e) => Vt::Text,
                (Vt::Csi, _) => Vt::Csi,
                (Vt::Osc, 0x07) => Vt::Text,
                (Vt::Osc, 0x1b) => Vt::OscEsc,
                (Vt::Osc, _) => Vt::Osc,
                (Vt::OscEsc, b'\\') => Vt::Text,
                (Vt::OscEsc, _) => Vt::Osc,
                (Vt::SkipOne, _) => Vt::Text,
            };
        }
        let keep_from = match std::str::from_utf8(&out) {
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            _ => out.len(),
        };
        self.pending = out.split_off(keep_from);
        String::from_utf8_lossy(&out).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_password_prompt_gets_the_answer() {
        assert!(is_password_prompt("Username / password required.\r\nEnter password: "));
        assert!(!is_password_prompt("Enter username: "));
        assert!(!is_password_prompt("Enter one-time password: "));
        // an error message mentioning the password is no prompt
        assert!(!is_password_prompt("Username / password incorrect.\r\n"));
    }

    #[test]
    fn prompt_found_in_escape_sequences_split_across_reads() {
        // conhost output: title, cursor hide/show, the prompt cut in the middle of a sequence
        let mut vt = VtStrip::default();
        let mut text =
            vt.feed(b"\x1b]0;C:\\Program Files (x86)\\Sophos\\Connect\\sccli.exe\x07\x1b[?25l\x1b[2J\x1b[mEnter pass");
        text += &vt.feed(b"word: \x1b[");
        text += &vt.feed(b"?25h");
        assert_eq!(text, "Enter password: ");
        assert!(is_password_prompt(&text));
        // a UTF-8 character split between two reads
        let mut vt = VtStrip::default();
        let s = vt.feed(b"Verbindung \xc3") + &vt.feed(b"\xa4");
        assert_eq!(s, "Verbindung \u{e4}");
    }
}
