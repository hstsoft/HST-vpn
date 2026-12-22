//! sccli.exe: locate it, run it, parse what it prints.
//!
//! Output formats (sccli 2.5):
//!   list -d    "Connections:" then "  <name>" and "    Key: Value" per connection
//!   get -n X   "Section -----" headers, then "  Key: Value"

use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, WaitForSingleObject};

use crate::win;

/// longest one sccli call may take: a hung Sophos Connect service must not hang us
pub const RUN_TIMEOUT: Duration = Duration::from_secs(60);
/// exit code reported for a call stopped after its time limit
pub const TIMED_OUT: i32 = -2;
/// undocumented: dropped after 10 s because a disable is still running, which takes about 25 s
pub const BUSY: i32 = 1044;

/// Sophos Connect install folder with sccli.exe and the OpenVPN log
#[derive(Clone, Debug)]
pub struct Sccli {
    pub dir: PathBuf,
}

/// what one sccli call returned
#[derive(Clone, Debug, Default)]
pub struct Output {
    pub code: i32,
    pub lines: Vec<String>,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

impl Sccli {
    /// the installed Sophos Connect, None if sccli.exe is missing
    pub fn locate() -> Option<Sccli> {
        Self::candidates().into_iter().find(|d| d.join("sccli.exe").is_file()).map(|dir| Sccli { dir })
    }

    /// where sccli.exe is looked for, for error messages
    pub fn candidates() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        // debug builds only: point the tools at a fake sccli for tests
        #[cfg(debug_assertions)]
        if let Some(d) = std::env::var_os("VPN_SOPHOS_DIR") {
            dirs.push(PathBuf::from(d));
        }
        for var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(pf) = std::env::var_os(var) {
                dirs.push(Path::new(&pf).join("Sophos").join("Connect"));
            }
        }
        dirs
    }

    pub fn exe(&self) -> PathBuf {
        self.dir.join("sccli.exe")
    }

    pub fn openvpn_log(&self) -> PathBuf {
        self.dir.join("openvpn.log")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(self.exe());
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // no console window flashing up when started from the GUI
            .creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    /// run and wait at most RUN_TIMEOUT, stdout + stderr as lines
    pub fn run(&self, args: &[&str]) -> io::Result<Output> {
        self.run_for(args, RUN_TIMEOUT)
    }

    /// sccli waits as long as the Sophos Connect service doesn't answer, after `limit` it is
    /// stopped and the code is TIMED_OUT
    pub fn run_for(&self, args: &[&str], limit: Duration) -> io::Result<Output> {
        let mut child = self.command(args).spawn()?;
        // both pipes are read while waiting, a full one would block sccli
        let out = child.stdout.take().map(read_all);
        let err = child.stderr.take().map(read_all);
        let ms = limit.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        let done = unsafe { WaitForSingleObject(child.as_raw_handle(), ms) } == WAIT_OBJECT_0;
        if !done {
            let _ = child.kill();
        }
        let status = child.wait()?;
        let mut bytes = out.and_then(|h| h.join().ok()).unwrap_or_default();
        bytes.extend(err.and_then(|h| h.join().ok()).unwrap_or_default());
        let code = if done { exit_code(status.code()) } else { TIMED_OUT };
        Ok(Output { code, lines: lines(&bytes) })
    }

    /// start without waiting (disable, enable with -p)
    pub fn spawn(&self, args: &[&str]) -> io::Result<Child> {
        self.command(args).spawn()
    }
}

fn read_all(mut pipe: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    })
}

/// sccli exits with 255 where its docs say -1
pub fn exit_code(code: Option<i32>) -> i32 {
    match code {
        Some(255) | None => -1,
        Some(c) => c,
    }
}

pub fn lines(bytes: &[u8]) -> Vec<String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => win::ansi_to_string(bytes),
    };
    text.lines().map(|l| l.trim_end().to_owned()).collect()
}

/// documented sccli exit codes ("Sophos Connect command line interface error codes")
pub fn error_text(code: i32) -> String {
    let what = match code {
        // ours, not an sccli code
        TIMED_OUT => return format!("no answer from the Sophos Connect service within {} s", RUN_TIMEOUT.as_secs()),
        -1 => "invalid option or empty username/password",
        1 => "invalid input",
        2 => "empty password or certificate",
        5 => "file could not be read",
        14 => "unreadable reply from the Sophos Connect service",
        101 => "Sophos Connect service not reachable",
        120 => "no reply from the Sophos Connect service",
        1016 => "credentials required",
        1024 => "connection not found",
        1101 => "authentication failed",
        BUSY => "Sophos Connect is still busy with a disconnect",
        _ => return format!("code {code}"),
    };
    format!("{what} (code {code})")
}

pub fn service_down(code: i32) -> bool {
    matches!(code, TIMED_OUT | 14 | 101 | 120)
}

/// "Key: Value" lines of `sccli get`, in order, with their section
#[derive(Clone, Debug, Default)]
pub struct Fields {
    items: Vec<(String, String, String)>,
}

impl Fields {
    pub fn parse(lines: &[String]) -> Fields {
        let mut items = Vec::new();
        let mut section = String::new();
        for l in lines {
            if !l.starts_with(char::is_whitespace) {
                // "Configuration ----------"
                if let Some(head) = l.trim_end().strip_suffix("---") {
                    section = head.trim_end_matches('-').trim().to_owned();
                }
                continue;
            }
            if let Some((k, v)) = split_kv(l) {
                items.push((section.clone(), k.to_owned(), v.to_owned()));
            }
        }
        Fields { items }
    }

    /// first value with this key in any section
    pub fn get(&self, key: &str) -> Option<&str> {
        self.items.iter().find(|(_, k, _)| k == key).map(|(_, _, v)| v.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.items.iter().map(|(s, k, v)| (s.as_str(), k.as_str(), v.as_str()))
    }
}

/// split at the first colon: values may contain colons ("Connected: 1794836569 (Mon Nov 16 14:42:49 2026)")
fn split_kv(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    let k = k.trim();
    if k.is_empty() {
        return None;
    }
    Some((k, v.trim()))
}

/// one entry of `sccli list -d`
#[derive(Clone, Debug, Default)]
pub struct Connection {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

impl Connection {
    pub fn get(&self, key: &str) -> &str {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
    }

    /// "VPN state", lower case
    pub fn state(&self) -> String {
        self.get("VPN state").trim().to_lowercase()
    }
}

pub fn parse_list(lines: &[String]) -> Vec<Connection> {
    let mut list: Vec<Connection> = Vec::new();
    for l in lines {
        let indent = l.len() - l.trim_start().len();
        if indent == 2 {
            // the name line is not split at colons, names may contain them
            list.push(Connection { name: l.trim().to_owned(), fields: Vec::new() });
        } else if indent >= 4
            && let (Some(cur), Some((k, v))) = (list.last_mut(), split_kv(l))
        {
            cur.fields.push((k.to_owned(), v.to_owned()));
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ls(s: &str) -> Vec<String> {
        s.lines().map(str::to_owned).collect()
    }

    // real `sccli list -d` output with a second connection added
    const LIST: &str = "Connections:
  203.0.113.10
    Display Name: 203.0.113.10
    Gateway: 203.0.113.10 8443 udp
    Last connect time: Mon Nov 16 14:42:55 2026
    VPN state: connected
    Auth state: none
  Office: Berlin
    Display Name: Office Berlin
    Last connect time: Tue Nov  3 09:05:01 2026
    VPN state: disconnected";

    #[test]
    fn list_keeps_fields_with_their_connection() {
        let l = parse_list(&ls(LIST));
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].state(), "connected");
        assert_eq!(l[1].name, "Office: Berlin");
        assert_eq!(l[1].state(), "disconnected");
        assert_eq!(l[0].get("Last connect time"), "Mon Nov 16 14:42:55 2026");
    }

    // real `sccli get -n <name>` excerpt: keys repeat across sections, values contain colons
    const GET: &str = "Endpoints --------------
  Name: 203.0.113.10
  Connected: 1794836569 (Mon Nov 16 14:42:49 2026)
  Local ID:
Network ----------------
  Virtual IP: 10.0.0.133
  Bytes Sent: 561638
Dynamic ----------------
  Bytes Sent: 561700
  VPN State: 3 (connected)";

    #[test]
    fn get_values_keep_colons_and_first_section_wins() {
        let f = Fields::parse(&ls(GET));
        assert_eq!(f.get("Connected"), Some("1794836569 (Mon Nov 16 14:42:49 2026)"));
        assert_eq!(f.get("Bytes Sent"), Some("561638"));
        assert_eq!(f.get("Local ID"), Some(""));
        assert_eq!(f.iter().filter(|(s, _, _)| *s == "Dynamic").count(), 2);
    }
}
