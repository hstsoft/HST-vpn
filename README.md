<p align="center">
  <img src="assets/icon.png" width="256" alt="HST-vpn icon: white padlock on a blue rounded square">
</p>

# HST-vpn

A fast command line (`vpn`) and a small window for **Sophos Connect**: status, connect, disconnect
and more, without the tray app. Password and OTP are entered separately (the gateway expects them
concatenated), and the password can be stored DPAPI-encrypted, so you only type the 6-digit OTP.

```sh
PS> vpn 123456
  ● Connected  6.1s   10.0.0.4
PS> vpn
  ● Connected   203.0.113.10
    IP        10.0.0.4
    DNS       10.0.0.53, 10.0.0.54  (corp.example)
    Since     15:49  up 12m 03s
    Traffic   ↑ 642.8 KB   ↓ 1.0 MB
    Login     vpn-jdoe  |  password saved
```

Two portable exes, no runtime, no admin rights, no execution policy:

| File | |
|---|---|
| `vpn.exe` | command line, about 1 MB |
| `vpn-gui.exe` | window: follows the Windows light/dark theme and accent color, the taskbar icon shows the state |

## Install

Requirements: Windows 10 1809 or later, Sophos Connect installed with the company profile (tested
with 2.5.1025, SSL VPN, username + password + OTP).

1. Copy `vpn.exe` and `vpn-gui.exe` into one folder (share, USB stick) or download both from
   [Releases](https://github.com/hstsoft/HST-vpn/releases).
2. Double-click `vpn.exe`, or run `vpn.exe install`.
3. Open a **new** terminal and run `vpn up`, or start **HST-vpn** from the Start menu (Win, type `vpn`).

The installer shows its plan and asks before changing anything:

| Change | Per user (default) | `--all-users` (elevated) |
|---|---|---|
| exes | `%LOCALAPPDATA%\Programs\HST-vpn` | `%ProgramFiles%\HST-vpn` |
| PATH | user PATH (kept `REG_EXPAND_SZ`) | system PATH |
| Start menu | `HST-vpn` for the user | `HST-vpn` for all users |
| Settings > Apps | entry with uninstall | same, machine wide |

Options: `--dir <folder>`, `--no-path`, `--no-shortcut`, `-y` (unattended). `vpn uninstall` (or
Settings > Apps) removes everything and asks before deleting the settings and saved password.

Settings are in `%LOCALAPPDATA%\HST-vpn\config.json`, created on first save. Each Windows user
has their own and saves their own password (`vpn up` offers it after the first login).

## Rollout and updates

`dist.cmd` builds both exes into `dist\` with `SHA256.txt`. Put that folder on a share all laptops can read.

| Who | How |
|---|---|
| a user | double-click `vpn.exe` on the share: installs for them, no admin rights |
| a technician, onboarding | elevated: `\\share\HST-vpn\vpn.exe install --all-users -y` (every user of the laptop) |
| software deployment (PDQ or similar) | same command, it runs unattended |

**Update:** put the new exes on the share and run the same install command again. It replaces the
files, also while the window is open (the window gets the new version on its next start). Settings
and saved passwords stay. `vpn version` and Settings > Apps show the installed version. All-users
installs are updated by a technician or the deployment tool, users can't write to Program Files.

The exes are not code signed. Copied from a share or a stick they start without a SmartScreen
prompt. Downloaded from Releases, Windows marks them as coming from the internet and SmartScreen
asks once before the installer runs (More info > Run anyway). The installed copies don't carry that
mark. A signature would be needed where Group Policy only allows signed programs.

## Usage

| Command | Aliases | |
|---|---|---|
| `vpn` | `s`, `status` | status (default) |
| `vpn <otp>` | | connect with this OTP, `vpn 123 456` works too |
| `vpn up [otp] [-f]` | `c`, `on`, `connect` | connect, asks for whatever is missing, `-f` also when connected |
| `vpn down` | `d`, `off`, `disconnect` | disconnect |
| `vpn re [otp]` | `r`, `reconnect` | reconnect (asks for the OTP *before* dropping the tunnel) |
| `vpn toggle [otp]` | `t` | up if down, down if up |
| `vpn watch` | `w` | live line with traffic rates, rings the bell when the tunnel drops |
| `vpn info` | `i` | everything sccli reports + the policy the gateway pushed |
| `vpn log [n] [-r]` | `l` | recent tunnel events, colored (`-r`: raw OpenVPN log) |
| `vpn login` / `vpn logout` | | save / forget username and password |
| `vpn use` | | pick the Sophos Connect connection (if there is more than one) |
| `vpn config [key value]` | | show / change settings (`timeout`, `username`, ...) |
| `vpn import <file> [-o]` | | add a provisioning file (`.pro`, `.scx`) to Sophos Connect |
| `vpn gui` | | open the window |
| `vpn status -q` | `-q` | no output, exit code 0 = connected (scripts, prompts) |

In the window, typing the sixth OTP digit connects. Esc cancels a running connect.

## How it works

- All VPN actions use Sophos' documented CLI `sccli.exe` (`list -d`, `get`, `enable`, `disable`,
  `add`, `show`). The service's local HTTP API answers other clients with HTTP 405.
- Progress (`WAIT`, `AUTH`, `ASSIGN_IP`, ...), `AUTH_FAILED` and the connected line are read from the
  live OpenVPN log of Sophos Connect (read-only, Sophos masks the password there). A wrong password
  or OTP shows within about a second, and the connection is disabled so Sophos Connect stops
  retrying with a used OTP.
- A session stuck in `reconnecting` (e.g. after sleep) is reset before a new login.
- Disconnecting takes about 1 s: the tunnel counts as down once the OpenVPN log shows it closed.
  Sophos Connect only reports it about 14 s later (OpenVPN waits for the exit notification to be
  acknowledged) and shows `disconnecting` until then. A `vpn up` in that time waits for it first.
- Until a disconnect is fully done (up to about 25 s) Sophos Connect answers no other request.
  `vpn` and the window wait for it with a spinner. If it is still busy after a minute, its service
  hangs: restart Windows.
- Traffic rates: Sophos Connect refreshes its counters every 5 s, rates are measured over those
  refreshes, not between polls.
- The window polls sccli every 2 s while focused, 5 s in the background and 30 s minimized. A state
  change in the OpenVPN log triggers a poll at once. A drop shows as soon as Sophos Connect reports
  it, up to a minute later, and flashes the taskbar button.
- Every sccli call is stopped after 60 s, so a hung Sophos Connect service shows as an error.
- The tools open no network connections themselves.

## Security notes

**Password hand-over to sccli.** sccli reads the password with `ReadConsoleW`, piped STDIN is
refused. `vpn` runs `sccli enable` on a pseudo console (ConPTY) and types into sccli's own prompts:
the username at `Enter username:`, the password at `Enter password:`. The password never appears on
a command line, in the environment or in a file. Only a prompt ending in `password:` gets it, any
other question is answered with nothing and reported. The `sccli -p` hand-over (password+OTP on
the sccli command line, which EDR records) is switched off in this build: `ALLOW_PASSWORD_ARG` in
`crates/vpn-core/src/config.rs`. A saved `"PasswordVia": "arg"` then counts as console.

**Stored password.** Optional, saved only on request.
Encrypted with Windows DPAPI for the current user in `%LOCALAPPDATA%\HST-vpn\config.json`. Only the
same Windows account on the same machine can decrypt it, every process running as that account can
too (same as browser-saved passwords). OTPs are never stored. All tools wipe their own
password buffers after use, but the window's text fields and the console keep copies of what was
typed in memory until the program ends.

**sccli location.** Fixed: `%ProgramFiles(x86)%\Sophos\Connect` or `%ProgramFiles%\Sophos\Connect`,
started with its full path. Debug builds also accept `VPN_SOPHOS_DIR` (for the test fake),
release builds don't.

**Files and settings touched:** install folder, `%LOCALAPPDATA%\HST-vpn\config.json`, PATH, Start
menu shortcut, the uninstall entry. The Sophos Connect logs are only read.

## Build on a new Windows 11 machine

One time, in a terminal (no admin needed except for the Build Tools installer):

```
winget install Git.Git
winget install Microsoft.VisualStudio.2022.BuildTools --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
winget install Rustlang.Rustup
```

The Build Tools bring the MSVC linker and the Windows SDK (`rc.exe` embeds the icon and version
info). Open a new terminal, then copy or clone the repository and build:

```
git clone <repository> HST-vpn
cd HST-vpn
cargo test                 # unit tests + connect flow against sccli-fake
dist.cmd                   # release build into dist\ (vpn.exe, vpn-gui.exe, SHA256.txt)
dist\vpn.exe install       # install it on this machine
```

Upgrade the project and the installed copy:

```
git pull
rustup update              # newest stable Rust, now and then
dist.cmd
dist\vpn.exe install -y    # replaces the installed exes, settings stay
```

Then copy `dist\` to the share for the other laptops (see [Rollout and updates](#rollout-and-updates)).
The C runtime is linked statically (`.cargo/config.toml`), the exes need no VC++ redistributable.
The window renders with DX12 (also over RDP, through WARP).

## Repository layout

```
crates/
  vpn-core/      sccli, OpenVPN log, connect flow, ConPTY hand-over, config, DPAPI, formatting
    src/bin/sccli-fake.rs   stand-in for sccli.exe in tests, not shipped
  vpn-cli/       vpn.exe: commands, console output, installer
  vpn-gui/       vpn-gui.exe: egui window
assets/icon.png  the app icon (drawn in vpn-core/src/icon.rs) rendered at 512 px for this page
dist.cmd         release build for the share
powershell/      old PowerShell version, superseded
.github/         CI (build, lints, tests) and the release build for tags
```

## Development notes

- Sources stay ASCII: symbols are `\u{...}` escapes with a comment naming them.
- sccli output that matters: state comes from `sccli list -d` (`VPN state: connected`) and
  `sccli get -t dynamic` (`VPN State: 3 (connected)`), the full `get` has no state. On a console
  `sccli enable` asks for the username even with `-u`. Exit codes: 1101 auth failed, 1016
  credentials required, 1024 connection not found, 1044 dropped while a disable is still running
  (undocumented by SOPHOS), 101/120 service unreachable, 255 for -1.
- `sccli-fake` reads username and password from the console like sccli, writes OpenVPN style log
  lines and keeps its state next to itself. Manual runs: copy it as `sccli.exe` into a folder, set
  `VPN_SOPHOS_DIR` to it and `LOCALAPPDATA` to a scratch folder, run a debug build.
- Release: bump `version` in `Cargo.toml`, commit, push a tag like `vx.y.z`. The release workflow
  builds with `dist.cmd` and attaches the exes and `SHA256.txt` to a draft release.

## License

MIT, see [LICENSE](LICENSE). Icons from [Lucide](https://lucide.dev) (ISC).
