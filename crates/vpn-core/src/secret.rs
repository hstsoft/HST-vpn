//! Passwords in memory and on disk.
//!
//! `Secret` wipes its buffer on drop and never prints its value. On disk the password is a
//! DPAPI blob (current user scope) as hex, the format of PowerShell's ConvertFrom-SecureString.
//! Only the same Windows account on the same machine can decrypt it, and every process running
//! as that account can.

use std::fmt;
use std::io;

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Default)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: String) -> Secret {
        Secret(Zeroizing::new(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// password + OTP, the way the gateway expects them
    pub fn join(&self, otp: &str) -> Secret {
        let mut s = String::with_capacity(self.0.len() + otp.len());
        s.push_str(&self.0);
        s.push_str(otp);
        Secret::new(s)
    }

    /// every occurrence replaced, for showing tool output that may echo it
    pub fn redact(&self, text: &str) -> String {
        if self.0.is_empty() { text.to_owned() } else { text.replace(self.0.as_str(), "***") }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// DPAPI-encrypt (UTF-16LE plaintext, like PowerShell) and hex-encode
pub fn protect(secret: &Secret) -> io::Result<String> {
    let mut plain: Zeroizing<Vec<u8>> =
        Zeroizing::new(secret.expose().encode_utf16().flat_map(u16::to_le_bytes).collect());
    let input = CRYPT_INTEGER_BLOB { cbData: plain.len() as u32, pbData: plain.as_mut_ptr() };
    let mut out = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let blob = unsafe { take_blob(out, false) };
    Ok(blob.iter().map(|b| format!("{b:02x}")).collect())
}

/// decrypt a hex DPAPI blob, fails for another user or another machine
pub fn unprotect(hex: &str) -> io::Result<Secret> {
    let hex = hex.trim();
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a hex DPAPI blob"));
    }
    let mut data: Vec<u8> =
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0)).collect();
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_mut_ptr() };
    let mut out = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let plain = unsafe { take_blob(out, true) };
    let units: Zeroizing<Vec<u16>> =
        Zeroizing::new(plain.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect());
    String::from_utf16(&units)
        .map(Secret::new)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "decrypted password is not UTF-16"))
}

/// copy a blob DPAPI allocated, wipe it if asked, free it
unsafe fn take_blob(blob: CRYPT_INTEGER_BLOB, wipe: bool) -> Zeroizing<Vec<u8>> {
    let slice = unsafe { std::slice::from_raw_parts_mut(blob.pbData, blob.cbData as usize) };
    let copy = Zeroizing::new(slice.to_vec());
    if wipe {
        slice.zeroize();
    }
    unsafe { LocalFree(blob.pbData as HLOCAL) };
    copy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_keeps_non_ascii() {
        // U+00E4 a-umlaut, U+20AC euro sign: a byte-wise (non UTF-16) encoding would mangle these
        let pw = Secret::new("p\u{E4}ss w\u{20AC}rd!".into());
        let hex = protect(&pw).unwrap();
        assert!(hex.starts_with("01000000d08c9ddf"), "not a DPAPI blob: {}", &hex[..16]);
        assert_eq!(unprotect(&hex).unwrap().expose(), pw.expose());
        assert_eq!(unprotect(&hex.to_uppercase()).unwrap().expose(), pw.expose());
    }

    #[test]
    fn foreign_or_damaged_blob_is_an_error() {
        // a config copied from another PC must not crash or yield garbage
        let mut hex = protect(&Secret::new("x".into())).unwrap();
        let tail = hex.len() - 8;
        let flipped: String = hex[tail..].chars().map(|c| if c == '0' { '1' } else { '0' }).collect();
        hex.replace_range(tail.., &flipped);
        assert!(unprotect(&hex).is_err());
        assert!(unprotect("zz").is_err());
    }
}
