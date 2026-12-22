//! vpn: Sophos Connect from the command line. Run "vpn help" for usage.

mod args;
mod cmds;
mod install;
mod term;

use args::Cmd;
use vpn_core::config::Config;
use vpn_core::sccli::Sccli;
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

fn main() {
    // sccli would inherit these handles and whoever captures our output ($x = vpn down) waits
    // until `sccli disable` exits, about 25 s
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        unsafe { SetHandleInformation(GetStdHandle(id), HANDLE_FLAG_INHERIT, 0) };
    }
    term::init();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // double click: the installer from a USB stick, the status from an installed copy
    let own = term::own_console();
    let cmd = if argv.is_empty() && own && !install::is_installed_here() {
        Cmd::Install(args::Setup::default())
    } else {
        args::parse(&argv)
    };
    let code = run(cmd);
    if own {
        term::pause();
    }
    term::finish();
    std::process::exit(code);
}

fn run(cmd: Cmd) -> i32 {
    match cmd {
        Cmd::Help => {
            cmds::help();
            return 0;
        }
        Cmd::Version => return cmds::version(Sccli::locate().as_ref()),
        Cmd::Install(s) => return install::install(&s),
        Cmd::Uninstall(s) => return install::uninstall(&s),
        Cmd::Gui => return cmds::gui(),
        Cmd::Unknown(c) => {
            term::fail(&format!("Unknown command '{c}'"));
            cmds::help();
            return 2;
        }
        _ => {}
    }
    let Some(sc) = Sccli::locate() else {
        let dirs: Vec<String> = Sccli::candidates().iter().map(|d| d.display().to_string()).collect();
        term::fail(&format!("sccli.exe not found in {}. Is Sophos Connect installed?", dirs.join(" or ")));
        return 1;
    };
    let (cfg, warning) = Config::load();
    if let Some(w) = warning {
        term::note(&w);
    }
    let mut ctx = cmds::Ctx { sc, cfg };
    match cmd {
        Cmd::Status { quiet } => cmds::status(&mut ctx, quiet),
        Cmd::Up { otp, force } => cmds::up(&mut ctx, &otp, force),
        Cmd::Down => cmds::down(&mut ctx),
        Cmd::Toggle { otp } => cmds::toggle(&mut ctx, &otp),
        Cmd::Watch => cmds::watch(&mut ctx),
        Cmd::Info => cmds::info(&mut ctx),
        Cmd::Log { lines, raw } => cmds::log(&ctx.sc, lines, raw),
        Cmd::Login => cmds::login(&mut ctx),
        Cmd::Logout => cmds::logout(&mut ctx),
        Cmd::Use => cmds::choose(&mut ctx),
        Cmd::Config { key, value } => cmds::config(&mut ctx, key.as_deref(), value.as_deref()),
        Cmd::Import { file, overwrite } => cmds::import(&mut ctx, &file, overwrite),
        _ => 0,
    }
}
