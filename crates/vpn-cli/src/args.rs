//! Command line: `vpn [command] [args]`. Flags may come anywhere after the command.

use std::path::PathBuf;

#[derive(Debug, PartialEq)]
pub enum Cmd {
    Status {
        quiet: bool,
    },
    /// otp as typed, checked when connecting
    Up {
        otp: String,
        force: bool,
    },
    Down,
    Toggle {
        otp: String,
    },
    Watch,
    Info,
    Log {
        lines: usize,
        raw: bool,
    },
    Login,
    Logout,
    Use,
    Config {
        key: Option<String>,
        value: Option<String>,
    },
    Import {
        file: String,
        overwrite: bool,
    },
    Gui,
    Install(Setup),
    Uninstall(Setup),
    Version,
    Help,
    Unknown(String),
}

#[derive(Debug, Default, PartialEq)]
pub struct Setup {
    pub dir: Option<PathBuf>,
    pub all_users: bool,
    pub no_path: bool,
    pub no_shortcut: bool,
    pub yes: bool,
}

pub fn parse(argv: &[String]) -> Cmd {
    let Some(first) = argv.first() else { return Cmd::Status { quiet: false } };
    let cmd = first.to_lowercase();
    let rest = &argv[1..];
    let has = |flags: &[&str]| rest.iter().any(|a| flags.contains(&a.to_lowercase().as_str()));
    let pos: Vec<&str> = rest.iter().map(String::as_str).filter(|a| !a.starts_with('-')).collect();
    // "123 456" as authenticator apps show it arrives as two arguments
    let otp = pos.concat();

    if cmd.starts_with(|c: char| c.is_ascii_digit()) {
        return Cmd::Up { otp: argv.concat(), force: false };
    }
    match cmd.as_str() {
        "s" | "st" | "status" => Cmd::Status { quiet: has(&["-q", "--quiet"]) },
        "-q" | "--quiet" => Cmd::Status { quiet: true },
        "up" | "u" | "on" | "c" | "connect" => Cmd::Up { otp, force: has(&["-f", "--force"]) },
        "re" | "r" | "reconnect" => Cmd::Up { otp, force: true },
        "down" | "d" | "off" | "disconnect" => Cmd::Down,
        "t" | "toggle" => Cmd::Toggle { otp },
        "w" | "watch" => Cmd::Watch,
        "i" | "info" => Cmd::Info,
        "l" | "log" | "logs" => Cmd::Log {
            lines: pos.iter().find_map(|p| p.parse().ok()).unwrap_or(30),
            raw: has(&["-r", "--raw", "-a", "--all"]) || pos.iter().any(|p| matches!(*p, "raw" | "all")),
        },
        "login" | "save" => Cmd::Login,
        "logout" | "forget" => Cmd::Logout,
        "use" | "select" => Cmd::Use,
        "config" | "cfg" => {
            Cmd::Config { key: pos.first().map(|s| s.to_lowercase()), value: pos.get(1).map(|s| s.to_string()) }
        }
        "import" | "add" => Cmd::Import {
            file: pos.first().map(|s| s.to_string()).unwrap_or_default(),
            overwrite: has(&["-o", "--overwrite"]),
        },
        "gui" | "g" | "window" => Cmd::Gui,
        "install" | "setup" => Cmd::Install(setup(rest)),
        "uninstall" | "remove" => Cmd::Uninstall(setup(rest)),
        "v" | "version" | "-v" | "--version" => Cmd::Version,
        "h" | "help" | "-h" | "--help" | "-?" | "/?" | "?" => Cmd::Help,
        _ => Cmd::Unknown(first.clone()),
    }
}

fn setup(rest: &[String]) -> Setup {
    let mut s = Setup::default();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.to_lowercase().as_str() {
            "--dir" | "-dir" | "-d" => s.dir = it.next().map(PathBuf::from),
            "--all-users" | "-allusers" | "--machine" => s.all_users = true,
            "--no-path" | "-nopath" => s.no_path = true,
            "--no-shortcut" | "-noshortcut" => s.no_shortcut = true,
            "-y" | "--yes" | "-yes" => s.yes = true,
            _ => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Cmd {
        parse(&s.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
    }

    #[test]
    fn otp_copied_with_the_space_the_app_shows() {
        assert_eq!(p("123 456"), Cmd::Up { otp: "123456".into(), force: false });
        assert_eq!(p("re 123 456"), Cmd::Up { otp: "123456".into(), force: true });
    }

    #[test]
    fn flags_anywhere_after_the_command() {
        assert_eq!(p("up 123456 -f"), p("up -f 123456"));
        assert_eq!(p("-q"), Cmd::Status { quiet: true });
        assert_eq!(p("status --quiet"), Cmd::Status { quiet: true });
    }

    #[test]
    fn install_dir_takes_the_next_argument() {
        // a lost --dir value would silently install into the default folder
        let c = parse(&["install".into(), "--dir".into(), "D:\\tools\\vpn".into(), "-y".into()]);
        assert_eq!(c, Cmd::Install(Setup { dir: Some("D:\\tools\\vpn".into()), yes: true, ..Setup::default() }));
    }
}
