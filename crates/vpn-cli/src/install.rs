//! `vpn install` and `vpn uninstall`. Shows the plan and asks before changing anything.
//!
//! Per user (default, no admin rights): %LOCALAPPDATA%\Programs\HST-vpn, user PATH, the user's
//! Start menu, an entry in Settings > Apps. With --all-users (elevated): %ProgramFiles%\HST-vpn,
//! system PATH, the Start menu of all users. Running it again updates the files.

use std::io;
use std::path::{Path, PathBuf};

use vpn_core::config;
use vpn_core::sccli::Sccli;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IPersistFile,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{HSTRING, Interface};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegGetValueW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};

use crate::args::Setup;
use crate::term::{self, C};

const FILES: [&str; 2] = ["vpn.exe", "vpn-gui.exe"];
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\HST-vpn";
const USER_ENV: &str = "Environment";
const MACHINE_ENV: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const SHORTCUT: &str = "HST-vpn.lnk";

struct Scope {
    machine: bool,
}

impl Scope {
    fn root(&self) -> HKEY {
        if self.machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER }
    }

    fn env_key(&self) -> &'static str {
        if self.machine { MACHINE_ENV } else { USER_ENV }
    }

    fn default_dir(&self) -> Option<PathBuf> {
        if self.machine {
            std::env::var_os("ProgramFiles").map(|p| PathBuf::from(p).join("HST-vpn"))
        } else {
            std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("Programs").join("HST-vpn"))
        }
    }

    fn shortcut(&self) -> Option<PathBuf> {
        let base = if self.machine { std::env::var_os("ProgramData") } else { std::env::var_os("APPDATA") }?;
        Some(PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs").join(SHORTCUT))
    }

    fn installed_dir(&self) -> Option<PathBuf> {
        reg_get(self.root(), UNINSTALL_KEY, "InstallLocation").map(PathBuf::from)
    }

    fn name(&self) -> &'static str {
        if self.machine { "all users" } else { "this user" }
    }
}

fn exe_dir() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_default()
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches('\\').to_lowercase();
    norm(a) == norm(b)
}

/// this exe runs from an installed copy (double click then shows the status, not the installer)
pub fn is_installed_here() -> bool {
    let here = exe_dir();
    [false, true].into_iter().map(|machine| Scope { machine }).any(|s| {
        s.default_dir().is_some_and(|d| same_dir(&d, &here)) || s.installed_dir().is_some_and(|d| same_dir(&d, &here))
    })
}

fn elevated() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

fn ask(question: &str, default: bool, yes: bool) -> bool {
    yes || term::yes_no(question, "", default)
}

pub fn install(s: &Setup) -> i32 {
    term::line(&[]);
    term::line(&[("  HST-vpn installer", C::White)]);
    term::line(&[]);
    let scope = Scope { machine: s.all_users };
    if scope.machine && !elevated() {
        term::fail("--all-users needs an elevated terminal (Run as administrator).");
        return 1;
    }
    let src = exe_dir();
    let Some(dir) = s.dir.clone().or_else(|| scope.default_dir()) else {
        term::fail("No install folder (LOCALAPPDATA / ProgramFiles not set), use --dir <folder>.");
        return 1;
    };
    let dir = std::path::absolute(&dir).unwrap_or(dir);
    let files: Vec<&str> = FILES.iter().copied().filter(|f| src.join(f).is_file()).collect();
    let gui = files.contains(&"vpn-gui.exe");
    let in_place = same_dir(&src, &dir);
    let existing = dir.join("vpn.exe").is_file();
    let raw_path = reg_get(scope.root(), scope.env_key(), "Path").unwrap_or_default();
    let add_path = !s.no_path && !path_has(&raw_path, &dir, &expand);
    let shortcut = scope.shortcut().filter(|_| gui && !s.no_shortcut);

    term::row("Source", &[(&src.display().to_string(), C::Plain)]);
    let note = if in_place {
        "   (runs from here)"
    } else if existing {
        "   (existing install, will be updated)"
    } else {
        ""
    };
    term::row("Target", &[(&dir.display().to_string(), C::Plain), (note, C::Gray)]);
    let old = scope.installed_dir().filter(|d| existing && same_dir(d, &dir));
    let old = old.and_then(|_| reg_get(scope.root(), UNINSTALL_KEY, "DisplayVersion"));
    match old.as_deref() {
        Some(vpn_core::VERSION) => {
            term::row("Version", &[(vpn_core::VERSION, C::Plain), ("   (same as installed)", C::Gray)])
        }
        Some(old) => term::row("Version", &[(&format!("{old} -> "), C::Gray), (vpn_core::VERSION, C::Plain)]),
        None => term::row("Version", &[(vpn_core::VERSION, C::Plain)]),
    }
    term::row("For", &[(scope.name(), C::Plain)]);
    match Sccli::locate() {
        Some(sc) => term::row("Sophos", &[(&format!("sccli.exe found in {}", sc.dir.display()), C::Plain)]),
        None => term::row("Sophos", &[("sccli.exe NOT found: install Sophos Connect, vpn needs it", C::Orange)]),
    }
    if !gui {
        term::row("Window", &[("vpn-gui.exe not next to vpn.exe, command line only", C::Orange)]);
    }

    term::line(&[]);
    term::line(&[("  Planned changes:", C::Plain)]);
    if !in_place {
        term::dim(&format!("copy {} to {}", files.join(", "), dir.display()));
    }
    if add_path {
        term::dim(&format!("add {} to the {} PATH", dir.display(), if scope.machine { "system" } else { "user" }));
    }
    if let Some(lnk) = &shortcut {
        term::dim(&format!("Start menu shortcut {}", lnk.display()));
    }
    term::dim("entry in Settings > Apps (uninstall from there or with: vpn uninstall)");
    if !ask("Proceed?", true, s.yes) {
        term::line(&[("  Nothing changed.", C::Plain)]);
        return 1;
    }

    if !in_place {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            term::fail(&format!("Creating {} failed: {e}", dir.display()));
            return 1;
        }
        for f in &files {
            if let Err(e) = copy_over(&src.join(f), &dir.join(f)) {
                term::fail(&format!("Copying {f} failed: {e}"));
                return 1;
            }
        }
        term::ok(&format!("{} in {}", if existing { "Updated" } else { "Installed" }, dir.display()));
    }
    if add_path {
        let new = path_add(&raw_path, &dir);
        match reg_set(scope.root(), scope.env_key(), "Path", &Value::Expand(&new)) {
            Ok(()) => {
                broadcast_env();
                term::ok("Added to PATH");
            }
            Err(e) => term::fail(&format!("PATH not changed: {e}")),
        }
    }
    if let Some(lnk) = &shortcut {
        match create_shortcut(lnk, &dir.join("vpn-gui.exe")) {
            Ok(()) => term::ok("Start menu: HST-vpn"),
            Err(e) => term::fail(&format!("Start menu shortcut failed: {e}")),
        }
    }
    if let Err(e) = write_entry(&scope, &dir, &files) {
        term::note(&format!("Settings > Apps entry not written: {e}"));
    }
    warn_shadowing(&dir);

    term::line(&[]);
    term::ok("Done. Open a NEW terminal window or tab, then:");
    term::dim("vpn up      connect (asks for username, password and OTP)");
    term::dim("vpn help    all commands");
    if gui {
        term::dim("or open HST-vpn from the Start menu");
    }
    0
}

/// copy, a running vpn-gui.exe is renamed out of the way first. Drops the "downloaded" mark
fn copy_over(src: &Path, dst: &Path) -> io::Result<()> {
    let old = dst.with_extension("exe.old");
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::copy(src, dst) {
        if !dst.exists() {
            return Err(e);
        }
        std::fs::rename(dst, &old)?;
        std::fs::copy(src, dst)?;
    }
    let _ = std::fs::remove_file(format!("{}:Zone.Identifier", dst.display()));
    Ok(())
}

fn write_entry(scope: &Scope, dir: &Path, files: &[&str]) -> io::Result<()> {
    let exe = dir.join("vpn.exe");
    let icon = if files.contains(&"vpn-gui.exe") { dir.join("vpn-gui.exe") } else { exe.clone() };
    let flag = if scope.machine { " --all-users" } else { "" };
    let size_kb = files.iter().filter_map(|f| std::fs::metadata(dir.join(f)).ok()).map(|m| m.len() / 1024).sum::<u64>();
    let k = UNINSTALL_KEY;
    let root = scope.root();
    reg_set(root, k, "DisplayName", &Value::Str("HST-vpn"))?;
    reg_set(root, k, "DisplayVersion", &Value::Str(vpn_core::VERSION))?;
    reg_set(root, k, "InstallLocation", &Value::Str(&dir.display().to_string()))?;
    reg_set(root, k, "DisplayIcon", &Value::Str(&icon.display().to_string()))?;
    reg_set(root, k, "UninstallString", &Value::Str(&format!("\"{}\" uninstall{flag}", exe.display())))?;
    reg_set(root, k, "NoModify", &Value::Dword(1))?;
    reg_set(root, k, "NoRepair", &Value::Dword(1))?;
    reg_set(root, k, "EstimatedSize", &Value::Dword(size_kb as u32))
}

/// another vpn earlier on PATH would win over this one
fn warn_shadowing(dir: &Path) {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for d in std::env::split_paths(&path) {
        if d.as_os_str().is_empty() || same_dir(&d, dir) {
            continue;
        }
        for f in ["vpn.exe", "vpn.ps1", "vpn.cmd", "vpn.bat"] {
            let p = d.join(f);
            if p.is_file() {
                term::note(&format!("Another 'vpn' is on your PATH: {}. Remove it if it's an old copy.", p.display()));
            }
        }
    }
}

pub fn uninstall(s: &Setup) -> i32 {
    term::line(&[]);
    term::line(&[("  HST-vpn uninstaller", C::White)]);
    term::line(&[]);
    let scope = Scope { machine: s.all_users };
    if scope.machine && !elevated() {
        term::fail("--all-users needs an elevated terminal (Run as administrator).");
        return 1;
    }
    let Some(dir) = s.dir.clone().or_else(|| scope.installed_dir()).or_else(|| scope.default_dir()) else {
        term::fail("No install folder found, use --dir <folder>.");
        return 1;
    };
    let present: Vec<PathBuf> = FILES.iter().map(|f| dir.join(f)).filter(|p| p.is_file()).collect();
    let raw_path = reg_get(scope.root(), scope.env_key(), "Path").unwrap_or_default();
    let on_path = !s.no_path && path_has(&raw_path, &dir, &expand);
    let lnk = scope.shortcut().filter(|p| p.is_file());
    let entry = reg_get(scope.root(), UNINSTALL_KEY, "DisplayName").is_some();
    if present.is_empty() && !on_path && lnk.is_none() && !entry {
        term::line(&[(&format!("  Nothing installed in {}.", dir.display()), C::Plain)]);
        return 0;
    }

    term::line(&[("  Planned changes:", C::Plain)]);
    for p in &present {
        term::dim(&format!("delete {}", p.display()));
    }
    if on_path {
        term::dim(&format!("remove {} from PATH", dir.display()));
    }
    if let Some(l) = &lnk {
        term::dim(&format!("delete {}", l.display()));
    }
    if entry {
        term::dim("remove the entry in Settings > Apps");
    }
    if !ask("Uninstall?", true, s.yes) {
        term::line(&[("  Nothing changed.", C::Plain)]);
        return 1;
    }

    let mut left = Vec::new();
    for p in &present {
        if remove_file(p).is_err() {
            left.push(p.clone());
        }
    }
    let _ = std::fs::remove_file(dir.join("vpn-gui.exe.old"));
    let _ = std::fs::remove_file(dir.join("vpn.exe.old"));
    let _ = std::fs::remove_dir(&dir);
    if left.is_empty() {
        term::ok("Files removed");
    } else {
        for p in &left {
            term::note(&format!("Still in use, delete it later: {}", p.display()));
        }
    }
    if on_path {
        match reg_set(scope.root(), scope.env_key(), "Path", &Value::Expand(&path_remove(&raw_path, &dir, &expand))) {
            Ok(()) => {
                broadcast_env();
                term::ok("Removed from PATH");
            }
            Err(e) => term::fail(&format!("PATH not changed: {e}")),
        }
    }
    if let Some(l) = &lnk {
        let _ = std::fs::remove_file(l);
    }
    if entry {
        let w = wide(UNINSTALL_KEY);
        unsafe { RegDeleteTreeW(scope.root(), w.as_ptr()) };
    }
    if let Some(cfg) = config::dir().filter(|d| d.is_dir()) {
        if !s.yes
            && term::yes_no(
                &format!("Also delete your vpn settings and saved password ({})?", cfg.display()),
                "",
                false,
            )
        {
            match std::fs::remove_dir_all(&cfg) {
                Ok(()) => term::ok("Settings deleted"),
                Err(e) => term::fail(&format!("Deleting settings failed: {e}")),
            }
        } else {
            term::dim(&format!("Kept {}", cfg.display()));
        }
    }
    0
}

/// a running exe can't be deleted but moved away, the temp folder gets cleaned eventually
fn remove_file(p: &Path) -> io::Result<()> {
    if std::fs::remove_file(p).is_ok() {
        return Ok(());
    }
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let away = std::env::temp_dir().join(format!("vpn-uninstalled-{}-{name}.old", std::process::id()));
    std::fs::rename(p, away)
}

fn create_shortcut(lnk: &Path, target: &Path) -> windows::core::Result<()> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(target))?;
        if let Some(d) = target.parent() {
            link.SetWorkingDirectory(&HSTRING::from(d))?;
        }
        link.SetDescription(&HSTRING::from("Sophos Connect: connect, disconnect, status"))?;
        link.cast::<IPersistFile>()?.Save(&HSTRING::from(lnk), true)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// %VARIABLES% expanded, for comparing PATH entries
fn expand(s: &str) -> String {
    let w = wide(s);
    let mut buf = vec![0u16; 4096];
    let n = unsafe { ExpandEnvironmentStringsW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize > buf.len() {
        return s.to_owned();
    }
    String::from_utf16_lossy(&buf[..n as usize - 1])
}

fn same_entry(entry: &str, dir: &Path, expand: &dyn Fn(&str) -> String) -> bool {
    let e = expand(entry.trim());
    same_dir(Path::new(&e), dir)
}

pub fn path_has(raw: &str, dir: &Path, expand: &dyn Fn(&str) -> String) -> bool {
    raw.split(';').any(|e| !e.trim().is_empty() && same_entry(e, dir, expand))
}

pub fn path_add(raw: &str, dir: &Path) -> String {
    let raw = raw.trim().trim_end_matches(';');
    if raw.is_empty() { dir.display().to_string() } else { format!("{raw};{}", dir.display()) }
}

/// our entry out, every other entry exactly as it was (unexpanded)
pub fn path_remove(raw: &str, dir: &Path, expand: &dyn Fn(&str) -> String) -> String {
    raw.split(';').filter(|e| !e.trim().is_empty() && !same_entry(e, dir, expand)).collect::<Vec<_>>().join(";")
}

fn reg_get(root: HKEY, key: &str, name: &str) -> Option<String> {
    let (k, n) = (wide(key), wide(name));
    // raw value: %VARIABLES% stay unexpanded
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    let mut size = 0u32;
    let r = unsafe {
        RegGetValueW(root, k.as_ptr(), n.as_ptr(), flags, std::ptr::null_mut(), std::ptr::null_mut(), &mut size)
    };
    if r != ERROR_SUCCESS {
        return None;
    }
    let mut buf = vec![0u16; size as usize / 2 + 1];
    let mut size = (buf.len() * 2) as u32;
    let r = unsafe {
        RegGetValueW(root, k.as_ptr(), n.as_ptr(), flags, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size)
    };
    if r != ERROR_SUCCESS {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

enum Value<'a> {
    Str(&'a str),
    /// REG_EXPAND_SZ keeps entries like %USERPROFILE%\bin working
    Expand(&'a str),
    Dword(u32),
}

fn reg_set(root: HKEY, key: &str, name: &str, value: &Value) -> io::Result<()> {
    let (k, n) = (wide(key), wide(name));
    let mut h: HKEY = std::ptr::null_mut();
    let r = unsafe {
        RegCreateKeyExW(
            root,
            k.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut h,
            std::ptr::null_mut(),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let r = match value {
        Value::Str(s) | Value::Expand(s) => {
            let w = wide(s);
            let t = if matches!(value, Value::Expand(_)) { REG_EXPAND_SZ } else { REG_SZ };
            unsafe { RegSetValueExW(h, n.as_ptr(), 0, t, w.as_ptr().cast(), (w.len() * 2) as u32) }
        }
        Value::Dword(d) => unsafe { RegSetValueExW(h, n.as_ptr(), 0, REG_DWORD, (d as *const u32).cast(), 4) },
    };
    unsafe { RegCloseKey(h) };
    if r != ERROR_SUCCESS { Err(io::Error::from_raw_os_error(r as i32)) } else { Ok(()) }
}

/// Explorer and terminals started from it pick up the new PATH
fn broadcast_env() {
    let w = wide("Environment");
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            3000,
            std::ptr::null_mut(),
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_expand(s: &str) -> String {
        s.replace("%LOCALAPPDATA%", r"C:\Users\jdoe\AppData\Local")
    }

    #[test]
    fn reinstall_finds_its_entry_written_with_a_variable_and_trailing_backslash() {
        // otherwise every update would add one more PATH entry
        let raw = r"C:\Tools;%LOCALAPPDATA%\Programs\vpn\;";
        assert!(path_has(raw, Path::new(r"C:\Users\jdoe\AppData\Local\Programs\vpn"), &fake_expand));
    }

    #[test]
    fn uninstall_keeps_other_entries_unexpanded() {
        let raw = r"%USERPROFILE%\bin;C:\Users\jdoe\AppData\Local\Programs\VPN;C:\Tools";
        let dir = Path::new(r"C:\Users\jdoe\AppData\Local\Programs\vpn");
        assert_eq!(path_remove(raw, dir, &fake_expand), r"%USERPROFILE%\bin;C:\Tools");
    }
}
