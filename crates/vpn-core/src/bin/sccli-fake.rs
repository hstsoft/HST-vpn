//! Stand-in for sccli.exe in tests, never shipped. Copy it as sccli.exe into a folder and point
//! debug builds there with VPN_SOPHOS_DIR. Like sccli 2.5 it reads the password with ReadConsoleW
//! and refuses piped STDIN, and it writes OpenVPN style lines to openvpn.log next to itself.
//!
//! Files in its folder: fake-state.txt (state), fake-password.txt (accepted password + OTP,
//! default "fakepw123456"), fake-mode.txt ("hang": never prompt, "slow": slow disconnect,
//! "stuck": get never answers, like a hung service, "stuck-disable": a disable never finishes),
//! fake-busy.txt (a disable is running).
//!
//! A disable finishes a moment after the state says disconnected. Until then get and list wait 2 s
//! (sccli: 10 s) and exit with 1044.

use std::io::Write;
use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, ReadConsoleW, STD_INPUT_HANDLE, SetConsoleMode,
};

const NAME: &str = "fakegw";

fn dir() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default()
}

fn read(file: &str) -> Option<String> {
    std::fs::read_to_string(dir().join(file)).ok().map(|s| s.trim().to_owned())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// "state epoch": connected since, login rejected at, disconnecting until
fn state() -> (String, u64) {
    for _ in 0..20 {
        if let Some(s) = read("fake-state.txt") {
            let mut it = s.split_whitespace();
            let st = it.next().unwrap_or("disconnected").to_owned();
            let t = it.next().and_then(|t| t.parse().ok()).unwrap_or(0);
            if st == "disconnecting" && t != 0 && now() >= t {
                return ("disconnected".into(), 0);
            }
            return (st, t);
        }
        if !dir().join("fake-state.txt").exists() {
            break;
        }
        sleep(Duration::from_millis(10));
    }
    ("disconnected".into(), 0)
}

fn set_state(st: &str, since: u64) {
    let tmp = dir().join(format!("fake-state.{}.tmp", std::process::id()));
    let _ = std::fs::write(&tmp, format!("{st} {since}"));
    let _ = std::fs::rename(&tmp, dir().join("fake-state.txt"));
}

fn log(msg: &str) {
    let line = format!("{} {msg}\r\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir().join("openvpn.log")) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// get and list while a disable runs: wait for it, exit like sccli when it takes too long
fn wait_for_disable() {
    let busy = dir().join("fake-busy.txt");
    for _ in 0..40 {
        if !busy.exists() {
            return;
        }
        sleep(Duration::from_millis(50));
    }
    std::process::exit(1044);
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

/// like sccli: a console is required, echo off while typing
fn read_password() -> Option<String> {
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(h, &mut mode) == 0 {
            return None;
        }
        // like sccli 2.5: on a console it asks for the username even when -u was given
        print!("Enter username: ");
        let _ = std::io::stdout().flush();
        let mut user = [0u16; 256];
        let mut n = 0u32;
        ReadConsoleW(h, user.as_mut_ptr().cast(), user.len() as u32, &mut n, std::ptr::null());
        if String::from_utf16_lossy(&user[..n as usize]).trim().is_empty() {
            println!("Username / password required.");
            std::process::exit(-1);
        }
        print!("Enter password: ");
        let _ = std::io::stdout().flush();
        SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT);
        let mut buf = [0u16; 512];
        let mut n = 0u32;
        let ok = ReadConsoleW(h, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n, std::ptr::null());
        SetConsoleMode(h, mode);
        println!();
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..n as usize]).trim_end_matches(['\r', '\n']).to_owned())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let named = || arg(&args, "-n").unwrap_or_default();
    if matches!(cmd, "get" | "enable" | "disable") && named() != NAME {
        println!("Get failed: connection not found");
        std::process::exit(1024);
    }
    if matches!(cmd, "get" | "list") {
        wait_for_disable();
    }
    let (st, since) = state();
    match cmd {
        "list" => {
            println!("Connections:\n  {NAME}");
            if args.iter().any(|a| a == "-d") {
                println!("    Display Name: {NAME}\n    Gateway: 192.0.2.1 8443 udp\n    VPN Type: ssl");
                println!("    Last connect time: Tue Nov  3 09:05:01 2026\n    Last connect result: 0");
                println!("    VPN state: {st}\n    Auth state: none");
            }
        }
        "get" => {
            if read("fake-mode.txt").as_deref() == Some("stuck") {
                sleep(Duration::from_secs(600));
            }
            let up = st == "connected";
            // counters refresh every 5 s like Sophos Connect's "bytecount 5"
            let secs = if up { (now().saturating_sub(since)) / 5 * 5 } else { 0 };
            let code = match st.as_str() {
                "connected" => 3,
                "disconnected" => 0,
                _ => 1,
            };
            let ip = if up { "10.0.0.99" } else { "" };
            let (sent, recv) = (40_000 + secs * 1500, 90_000 + secs * 4000);
            // like sccli: the full get has no Dynamic section, the state only comes with -t dynamic
            match arg(&args, "-t").as_deref() {
                Some("dynamic") => {
                    println!("Dynamic ----------------\n  Bytes Sent: {sent}\n  Bytes Received: {recv}");
                    println!("  Virtual IP: {ip}\n  VPN State: {code} ({st})\n  Auth State: 0 (none)");
                }
                Some("endpoints") => {
                    println!(
                        "Endpoints --------------\n  Name: {NAME}\n  Connected: {} (x)",
                        if up { since } else { 0 }
                    )
                }
                _ => {
                    println!("Configuration ----------\n  Name: {NAME}\n  Gateway: 192.0.2.1 8443 udp");
                    println!(
                        "Endpoints --------------\n  Name: {NAME}\n  Connected: {} (x)",
                        if up { since } else { 0 }
                    );
                    println!("Network ----------------\n  Virtual IP: {ip}");
                    println!("  DNS Servers: [192.0.2.53, 192.0.2.54]\n  DNS Suffixes: [corp.example]");
                    println!("  Bytes Sent: {sent}\n  Bytes Received: {recv}\nSecurity ---------------");
                }
            }
        }
        "enable" => {
            let user = arg(&args, "-u").unwrap_or_default();
            let pw = match arg(&args, "-p") {
                Some(p) => p,
                None if read("fake-mode.txt").as_deref() == Some("hang") => {
                    sleep(Duration::from_secs(60));
                    return;
                }
                None => match read_password() {
                    Some(p) => p,
                    None => {
                        println!("Username / password required.");
                        std::process::exit(-1);
                    }
                },
            };
            set_state("connecting", 0);
            log(&format!("MANAGEMENT: CMD 'username \"Auth\" {user}'"));
            log("MANAGEMENT: CMD 'password [...]'");
            log(&format!("MANAGEMENT: >STATE:{},WAIT,,,,,,", now()));
            log(&format!("MANAGEMENT: >STATE:{},AUTH,,,,,,", now()));
            sleep(Duration::from_millis(700));
            if pw != read("fake-password.txt").unwrap_or_else(|| "fakepw123456".into()) {
                // before the log line: the caller stops us as soon as it reads that
                set_state("disconnected", now());
                log("AUTH: Received control message: AUTH_FAILED");
                log(&format!("MANAGEMENT: >STATE:{},EXITING,auth-failure,,,,,", now()));
                println!("Username / password incorrect.");
                std::process::exit(1101);
            }
            log(&format!("MANAGEMENT: >STATE:{},GET_CONFIG,,,,,,", now()));
            log(
                "PUSH: Received control message: 'PUSH_REPLY,ping 25,ping-restart 100,route 192.0.2.0 255.255.255.0,inactive 900 7680'",
            );
            sleep(Duration::from_millis(500));
            log(&format!("MANAGEMENT: >STATE:{},ASSIGN_IP,,10.0.0.99,,,,", now()));
            sleep(Duration::from_millis(900));
            log(&format!("MANAGEMENT: >STATE:{},ADD_ROUTES,,,,,,", now()));
            log("Initialization Sequence Completed");
            log(&format!("MANAGEMENT: >STATE:{},CONNECTED,SUCCESS,10.0.0.99,192.0.2.1,8443,,", now()));
            set_state("connected", now());
            println!("Connection '{NAME}' enabled");
        }
        "disable" => {
            if st == "disconnected" && since != 0 {
                // after a rejected login Sophos Connect shows disconnecting once more, sccli doesn't wait
                log("SIGTERM received, sending exit notification to peer");
                set_state("disconnecting", now() + 2);
            } else if st != "disconnected" {
                let busy = dir().join("fake-busy.txt");
                let _ = std::fs::write(&busy, "");
                set_state("disconnecting", 0);
                log("SIGTERM received, sending exit notification to peer");
                sleep(Duration::from_millis(300));
                log("Closing TUN/TAP interface");
                sleep(Duration::from_secs(if read("fake-mode.txt").as_deref() == Some("slow") { 6 } else { 2 }));
                log("SIGTERM[soft,exit-with-notification] received, process exiting");
                log(&format!("MANAGEMENT: >STATE:{},EXITING,exit-with-notification,,,,,", now()));
                set_state("disconnected", 0);
                if read("fake-mode.txt").as_deref() != Some("stuck-disable") {
                    sleep(Duration::from_secs(1));
                    let _ = std::fs::remove_file(&busy);
                }
            }
        }
        "show" => println!("Getting version information\nSophos Connect engine version: 9.9.9 (fake)"),
        "add" => println!("{NAME}"),
        _ => {
            println!("Command line interface for controlling the Sophos Connect client.");
            std::process::exit(-1);
        }
    }
}
