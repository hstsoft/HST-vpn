//! The window and `vpn` both keep the settings loaded and save them.

use vpn_core::config::Config;

#[test]
fn a_logout_in_the_terminal_survives_a_save_by_the_open_window() {
    let dir = std::env::temp_dir().join(format!("vpn-config-{}", std::process::id()));
    // the only test in this binary: nothing else reads the variable meanwhile
    unsafe { std::env::set_var("LOCALAPPDATA", &dir) };
    Config::default().update(|c| c.password = "01000000d08c9ddf".into()).1.unwrap();

    let window = Config::load().0;
    Config::load().0.update(|c| c.password.clear()).1.unwrap();
    let (window, saved) = window.update(|c| c.timeout_sec = 77);
    saved.unwrap();

    let file = Config::load().0;
    assert_eq!((file.password.as_str(), file.timeout_sec), ("", 77));
    assert_eq!(window.password, "");
    let _ = std::fs::remove_dir_all(&dir);
}
