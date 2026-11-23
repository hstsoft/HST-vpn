//! %LOCALAPPDATA%\HST-vpn\config.json

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// `sccli -p` puts password+OTP on the process command line, which EDR records. Off in this
/// build: a saved "arg" counts as console, and nothing offers it.
pub const ALLOW_PASSWORD_ARG: bool = false;

/// how the password reaches sccli
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasswordVia {
    /// typed into sccli's own password prompt on a pseudo console, never on a command line
    #[default]
    Console,
    /// `sccli -p`: part of the process command line while sccli runs. Opt-in only
    Arg,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Config {
    /// Sophos Connect connection name, detected and remembered
    pub connection: String,
    pub username: String,
    /// DPAPI blob as hex (same format as PowerShell's ConvertFrom-SecureString), empty = ask every time
    pub password: String,
    pub password_via: PasswordVia,
    /// ask once after the first successful login whether to save the password
    pub offer_save: bool,
    pub timeout_sec: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            connection: String::new(),
            username: String::new(),
            password: String::new(),
            password_via: PasswordVia::Console,
            offer_save: true,
            timeout_sec: 45,
        }
    }
}

impl Config {
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(if self.timeout_sec < 5 { 45 } else { self.timeout_sec.into() })
    }

    pub fn parse(text: &str) -> Result<Config, serde_json::Error> {
        // a file saved by Notepad may start with a BOM
        let mut c: Config = serde_json::from_str(text.trim_start_matches('\u{FEFF}'))?;
        if !ALLOW_PASSWORD_ARG {
            c.password_via = PasswordVia::Console;
        }
        Ok(c)
    }

    /// defaults plus a warning when the file is unreadable
    pub fn load() -> (Config, Option<String>) {
        let Some(path) = path() else { return (Config::default(), None) };
        match std::fs::read_to_string(&path) {
            Ok(text) => match Config::parse(&text) {
                Ok(c) => (c, None),
                Err(e) => {
                    (Config::default(), Some(format!("Config unreadable, using defaults ({}): {e}", path.display())))
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Config::default(), None),
            Err(e) => (Config::default(), Some(format!("Config unreadable, using defaults ({}): {e}", path.display()))),
        }
    }

    /// write to a temp file first, a crash never leaves half a config
    pub fn save(&self) -> io::Result<()> {
        let path = path().ok_or_else(|| io::Error::other("LOCALAPPDATA is not set"))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &path)
    }
}

pub fn dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("HST-vpn"))
}

pub fn path() -> Option<PathBuf> {
    dir().map(|d| d.join("config.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_arg_hand_over_obeys_the_build_switch() {
        // a config from a build with -p must not put the password on a command line
        let c = Config::parse(r#"{"Connection":"gw","PasswordVia":"arg"}"#).unwrap();
        let want = if ALLOW_PASSWORD_ARG { PasswordVia::Arg } else { PasswordVia::Console };
        assert_eq!((c.connection.as_str(), c.password_via), ("gw", want));
    }
}
