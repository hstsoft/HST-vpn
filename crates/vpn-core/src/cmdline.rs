//! Windows command lines for CreateProcessW (the C runtime / CommandLineToArgvW rules).

/// exe in quotes (paths can't contain quotes), then each argument quoted where needed
pub fn build(exe: &str, args: &[&str]) -> String {
    let mut s = format!("\"{exe}\"");
    for a in args {
        s.push(' ');
        push_arg(&mut s, a);
    }
    s
}

pub fn push_arg(out: &mut String, arg: &str) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    // backslashes before the closing quote would escape it
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    fn split(cmd: &str) -> Vec<String> {
        let w = crate::win::wide(cmd);
        let mut n = 0;
        unsafe {
            let argv = CommandLineToArgvW(w.as_ptr(), &mut n);
            let v = (0..n as usize)
                .map(|i| {
                    let p = *argv.add(i);
                    let len = (0..).take_while(|&j| *p.add(j) != 0).count();
                    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
                })
                .collect();
            LocalFree(argv as HLOCAL);
            v
        }
    }

    #[test]
    fn arguments_survive_the_windows_parser() {
        // connection names and usernames are ours to pass on unchanged
        let args =
            ["enable", "-n", "Office Berlin", "-u", "", "a\\b\\", "say \"hi\"", "C:\\dir with space\\", "x\\\"y"];
        let exe = r"C:\Program Files (x86)\Sophos\Connect\sccli.exe";
        let got = split(&build(exe, &args));
        assert_eq!(got[0], exe);
        assert_eq!(&got[1..], &args);
    }
}
