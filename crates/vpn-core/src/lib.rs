//! Sophos Connect control through its documented CLI, sccli.exe.
//!
//! Every VPN action goes through sccli. Progress and auth failures come from the OpenVPN log of
//! Sophos Connect (read-only). Nothing here opens a network connection.

pub mod cmdline;
pub mod config;
pub mod connect;
pub mod conpty;
pub mod fmt;
pub mod icon;
pub mod ovpn;
pub mod sccli;
pub mod secret;
pub mod status;
mod win;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// the OTP the gateway expects after the password (TOTP, always 6 digits)
pub const OTP_DIGITS: usize = 6;

/// "123 456" and "123456" as the authenticator apps show and copy them
pub fn clean_otp(s: &str) -> Option<String> {
    let d: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (d.len() == OTP_DIGITS && d.bytes().all(|b| b.is_ascii_digit())).then_some(d)
}
