# vpn

A fast command line for **Sophos Connect**: status, connect, disconnect, and more, from any
terminal, without the tray app. Password and OTP are entered separately (the gateway
expects them concatenated), and the password can be stored DPAPI-encrypted, so you
only type the 6-digit OTP.

```
PS> vpn 123456
  ● Connected  9,3s   10.0.0.4
PS> vpn
  ● Connected   203.0.113.10
    IP        10.0.0.4
    DNS       10.0.0.53, 10.0.0.54  (corp.example)
    Since     15:49  up 12m 03s
    Traffic   ↑ 642,8 KB   ↓ 1,0 MB
    Login     vpn-jdoe  · password saved
```

Current implementation: one PowerShell script (Windows PowerShell 5.1, no modules, no admin
rights). Native `vpn-cli` / `vpn-gui` crates are planned, see [Roadmap](#roadmap).

## Install

Requirements: Windows 10/11, Sophos Connect installed (tested with 2.5.1025, SSL VPN,
username + password + OTP).

1. Copy this repository to the laptop (USB stick, network share, `git clone`).
2. Double-click `install.cmd`, or run it from a terminal.
3. Open a **new** terminal and run `vpn up`.

The installer works per user and needs no admin rights. It shows its plan and asks before
changing anything:

| Change | Where |
|---|---|
| `vpn-cli.ps1` + entry points `vpn.ps1` (PowerShell) and `vpn.cmd` (cmd.exe) | `%LOCALAPPDATA%\Programs\vpn-cli` (`-Dir` to change) |
| install folder appended to the **user** PATH | `HKCU\Environment\Path` (kept `REG_EXPAND_SZ`; `-NoPath` to skip) |
| execution policy `RemoteSigned` for the **current user**, only if scripts are blocked (Windows default `Restricted`) and you agree | `Set-ExecutionPolicy -Scope CurrentUser` |

If you decline the execution policy change, only `vpn.cmd` is installed. It starts
PowerShell with `-ExecutionPolicy Bypass` on every call, which is about 1 s slower and a
pattern endpoint protection may flag. If Group Policy enforces `AllSigned`/`Restricted`, the
installer stops: the script would need a code-signing certificate.

Run `install.cmd` again to update. `install.cmd -Uninstall` removes the files and the PATH entry,
and asks before deleting your settings and saved password. Options: `-Dir <folder>`,
`-NoPath`, `-Yes` (accept defaults, unattended).

## Usage

| Command | Aliases | |
|---|---|---|
| `vpn` | `s`, `status` | status (default) |
| `vpn <otp>` | | connect with this OTP |
| `vpn up [otp] [-f]` | `c`, `on`, `connect` | connect; asks for whatever is missing; `-f` even if connected |
| `vpn down` | `d`, `off`, `disconnect` | disconnect |
| `vpn re [otp]` | `r`, `reconnect` | reconnect (collects the OTP *before* dropping the tunnel) |
| `vpn toggle [otp]` | `t` | up if down, down if up |
| `vpn watch` | `w` | live line with traffic rates, rings the terminal bell when the tunnel drops |
| `vpn info` | `i` | everything sccli reports + the policy the gateway pushed |
| `vpn log [n] [-r]` | `l` | recent tunnel events, colour-coded (`-r`: raw OpenVPN log) |
| `vpn login` / `vpn logout` | | save / forget username and password |
| `vpn use` | | pick the Sophos Connect connection (if there is more than one) |
| `vpn config [key value]` | | show / change settings (`passvia`, `otpdigits`, `timeout`, ...) |
| `vpn status -q` | `-q` | no output; exit code 0 = connected (for scripts and prompts) |

## How it works

- All VPN actions use Sophos' documented CLI `C:\Program Files (x86)\Sophos\Connect\sccli.exe`
  (`list -d`, `get`, `enable`, `disable`, `show`). sccli talks to the Sophos Connect service;
  the service's local HTTP API (`127.0.0.1:60110`) answers other clients with HTTP 405, so
  sccli is the only supported interface.
- Connection progress (`WAIT`, `AUTH`, `ASSIGN_IP`, ...) and `AUTH_FAILED` are read from the live
  OpenVPN log in the Sophos Connect folder. It is read-only, and Sophos masks the password there. A wrong
  password/OTP is reported within about a second, and the connection is disabled so Sophos Connect stops retrying.
- A session stuck in `reconnecting` (e.g. after sleep) is reset before a new login.
- The tool opens no network connections itself.

## Security notes

**Stored password.** Optional, created only on request (`vpn login` or the prompt after the first
successful login). Encrypted with Windows DPAPI in the current-user scope
(`ConvertFrom-SecureString`), stored in `%LOCALAPPDATA%\vpn-cli\config.json`. Only the same
Windows account on the same machine can decrypt it. Every process running as that user can
decrypt it too; that's the same boundary as browser-saved passwords. The OTP is never stored.

**Password hand-over to sccli. This is the open audit finding.** sccli takes the password either as an
argument (`-p`) or by prompting. The tool first pipes it to sccli's STDIN, so it never
appears in a process command line. **sccli 2.5 does not read STDIN** (it fails with `-1`). The
tool then explains the trade-off and, only with consent, switches to `-p` (`passvia arg`). In that
mode, `password+OTP` is part of the sccli command line for a few seconds. Endpoint protection
that records process command lines (e.g. Sophos Intercept X/EDR) can store it. The OTP part is single-use; the
password part is not. Planned fix: feed the password through a console, see Roadmap.

**Logging.** The script never writes the password anywhere. Script text contains no
secrets; this matters because PowerShell script block logging (enabled by policy in many
companies) records all script text. Never type `sccli ... -p <password>` manually in
PowerShell: it ends up in that log and in the PSReadLine history.

**Files and settings touched:** install folder, `%LOCALAPPDATA%\vpn-cli\config.json`, user
PATH, optionally the CurrentUser execution policy. The Sophos Connect logs are only read.

## Repository layout

```
install.cmd              entry point for the installer (double-click)
powershell/
  vpn-cli.ps1            the tool (installed as the 'vpn' command)
  install.ps1            installer / uninstaller
```

Reserved for the native version: `Cargo.toml` (workspace) and `crates/` at the root.

## Roadmap

- **Password via console instead of `-p`:** run sccli on a pseudo console (ConPTY) and
  answer its password prompt there. In PowerShell this would mean `WriteConsoleInput`
  through `Add-Type`. Needs one live test with a real OTP.
- **Rust workspace:** `vpn-core` (sccli wrapper, output parsing, OpenVPN log events, DPAPI or
  Credential Manager storage, ConPTY hand-over), `vpn-cli` (same commands as today),
  `vpn-gui` (tray/window). A single portable `.exe` needs no execution-policy change.
- Code signing, so it also runs where Group Policy enforces `AllSigned`.

## Development notes

- `.ps1` files must stay **pure ASCII**: Windows PowerShell 5.1 reads BOM-less files as ANSI.
  Symbols are built from code points (`[char]0x25CF`).
- Line endings are CRLF for `.ps1`/`.cmd` (see `.gitattributes`).
- Behaviour that only shows up with real sccli output: state names come from
  `sccli list -d` (`VPN state: connected`) and `sccli get -t dynamic` (`VPN State: 3 (connected)`).
  Documented sccli exit codes: 1101 auth failed, 1016 credentials required, 1024 connection
  not found, 101/120 service unreachable.
