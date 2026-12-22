//! Connect flow against sccli-fake, which reads the password from its console like sccli 2.5.

use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use vpn_core::config::PasswordVia;
use vpn_core::connect::{self, Job, Outcome};
use vpn_core::conpty;
use vpn_core::sccli::{self, Sccli};
use vpn_core::secret::Secret;
use vpn_core::status::{self, Problem};

fn fake(tag: &str, password: &str) -> Sccli {
    let dir = std::env::temp_dir().join(format!("vpn-fake-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_sccli-fake"), dir.join("sccli.exe")).unwrap();
    std::fs::write(dir.join("fake-password.txt"), password).unwrap();
    Sccli { dir }
}

/// a killed fake (or a state poll still running) holds the exe for a moment
fn cleanup(sc: &Sccli) {
    for _ in 0..50 {
        if std::fs::remove_dir_all(&sc.dir).is_ok() || !sc.dir.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait(child: &conpty::PtyChild) -> Option<i32> {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) {
        if let Some(c) = child.try_wait() {
            return Some(c);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

#[test]
fn password_reaches_read_console_through_the_pseudo_console() {
    // U+00E4 and U+20AC: the pseudo console must deliver them as the same UTF-16 sccli reads
    let pw = "p\u{e4}ss\u{20ac}123456";
    let sc = fake("pty", pw);
    let args = ["enable", "-n", "fakegw", "-u", "jdoe"];
    let child = conpty::spawn_answering(&sc.exe(), &args, "jdoe", Secret::new(pw.into())).unwrap();
    assert_eq!(wait(&child), Some(0), "screen: {}", child.text());
    assert!(child.answered());
    assert!(!child.text().contains(pw));
    drop(child);

    let child = conpty::spawn_answering(&sc.exe(), &args, "jdoe", Secret::new("wrong123456".into())).unwrap();
    assert_eq!(wait(&child), Some(1101));
    drop(child);
    cleanup(&sc);
}

fn job<'a>(sc: &'a Sccli, secret: &'a Secret, state: &'a str) -> Job<'a> {
    Job { sc, name: "fakegw", user: "jdoe", secret, via: PasswordVia::Console, timeout: Duration::from_secs(20), state }
}

#[test]
fn connect_reconnect_disconnect_and_wrong_otp() {
    let sc = fake("flow", "fakepw123456");
    let cancel = AtomicBool::new(false);
    let good = Secret::new("fakepw123456".into());
    let mut stages = Vec::new();
    let out = connect::connect(&job(&sc, &good, "disconnected"), &cancel, &mut |s, _| stages.push(format!("{s:?}")));
    assert!(matches!(&out, Outcome::Connected { ip: Some(ip), .. } if ip == "10.0.0.99"), "{out:?}");
    assert!(stages.iter().any(|s| s.contains("authenticating")));
    assert_eq!(status::dynamic(&sc, "fakegw").unwrap().1.state, "connected");

    // reconnect from "connected": the old session is closed first, then a fresh login
    let out = connect::connect(&job(&sc, &good, "connected"), &cancel, &mut |_, _| {});
    assert!(matches!(out, Outcome::Connected { .. }), "{out:?}");

    // the log shows the tunnel closed before Sophos Connect does, a reconnect right after waits for it
    std::fs::write(sc.dir.join("fake-mode.txt"), "slow").unwrap();
    let took = connect::disconnect(&sc, "fakegw", Duration::from_secs(15), &cancel, &mut |_| {}).unwrap();
    assert!(took < Duration::from_secs(2), "{took:?}");
    // what the window passes while it shows its own disconnect as done
    let out = connect::connect(&job(&sc, &good, "disconnecting"), &cancel, &mut |_, _| {});
    assert!(matches!(out, Outcome::Connected { .. }), "{out:?}");
    let log = std::fs::read_to_string(sc.dir.join("openvpn.log")).unwrap();
    assert_eq!(log.matches("SIGTERM received").count(), 2, "a second disable was sent");
    std::fs::remove_file(sc.dir.join("fake-mode.txt")).unwrap();

    connect::disconnect(&sc, "fakegw", Duration::from_secs(15), &cancel, &mut |_| {}).unwrap();
    let state = status::list_patient(&sc, Duration::from_secs(30), &mut |_| {}).unwrap()[0].state();
    let bad = Secret::new("fakepw000000".into());
    let out = connect::connect(&job(&sc, &bad, &state), &cancel, &mut |_, _| {});
    assert!(matches!(out, Outcome::AuthFailed), "{out:?}");
    cleanup(&sc);
}

#[test]
fn a_disconnect_still_in_progress_is_waited_for() {
    // `vpn up` right after `vpn down`: Sophos Connect drops the list
    let sc = fake("busy", "fakepw123456");
    let cancel = AtomicBool::new(false);
    let good = Secret::new("fakepw123456".into());
    let up = |sc: &Sccli| connect::connect(&job(sc, &good, "disconnected"), &cancel, &mut |_, _| {});
    assert!(matches!(up(&sc), Outcome::Connected { .. }));
    connect::disconnect(&sc, "fakegw", Duration::from_secs(15), &cancel, &mut |_| {}).unwrap();
    assert!(status::list(&sc).is_err_and(|p| p.busy()));
    let list = status::list_patient(&sc, Duration::from_secs(30), &mut |_| {}).unwrap();
    assert_eq!(list[0].state(), "disconnected");

    // a disable that never finishes: the service hangs
    std::fs::write(sc.dir.join("fake-mode.txt"), "stuck-disable").unwrap();
    assert!(matches!(up(&sc), Outcome::Connected { .. }));
    connect::disconnect(&sc, "fakegw", Duration::from_secs(15), &cancel, &mut |_| {}).unwrap();
    let r = status::list_patient(&sc, Duration::from_secs(3), &mut |_| {});
    assert!(matches!(r, Err(Problem::Stuck)), "{r:?}");
    cleanup(&sc);
}

#[test]
fn a_hung_service_does_not_hang_us() {
    // sccli waits as long as the Sophos Connect service doesn't answer
    let sc = fake("stuck", "fakepw123456");
    std::fs::write(sc.dir.join("fake-mode.txt"), "stuck").unwrap();
    let t = Instant::now();
    let out = sc.run_for(&["get", "-n", "fakegw", "-t", "dynamic"], Duration::from_secs(2)).unwrap();
    assert_eq!(out.code, sccli::TIMED_OUT);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    cleanup(&sc);
}

#[test]
fn no_password_prompt_is_reported_instead_of_waiting_for_the_timeout() {
    let sc = fake("hang", "fakepw123456");
    std::fs::write(sc.dir.join("fake-mode.txt"), "hang").unwrap();
    let secret = Secret::new("fakepw123456".into());
    let t = Instant::now();
    let out = connect::connect(&job(&sc, &secret, "disconnected"), &AtomicBool::new(false), &mut |_, _| {});
    assert!(matches!(out, Outcome::NoPrompt { .. }), "{out:?}");
    assert!(t.elapsed() < Duration::from_secs(15));
    cleanup(&sc);
}
