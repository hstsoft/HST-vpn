<#
  vpn-cli.ps1 - fast command-line front end for Sophos Connect (wraps sccli.exe)

  Installed as the 'vpn' command by install.ps1 (see README.md).
  Run "vpn help" for usage.

  How it works
  - Every VPN action goes through Sophos' documented CLI:
    C:\Program Files (x86)\Sophos\Connect\sccli.exe
  - The gateway expects password and OTP concatenated (password + 6-digit code);
    the tool asks for the parts separately and glues them together.
  - The password is first offered to sccli on STDIN, so it never appears in a
    process command line (endpoint protection records those). sccli 2.5 does not
    read STDIN; the tool then asks once whether to fall back to "-p <password>"
    and remembers the answer (config: PasswordVia). See README "Security notes".
  - A saved password is encrypted with Windows DPAPI (ConvertFrom-SecureString):
    only your Windows account on this machine can decrypt it.
  - Progress and auth failures are read from the live OpenVPN log of Sophos
    Connect (read-only). The tool opens no network connections itself.
  - Config: %LOCALAPPDATA%\vpn-cli\config.json

  Rules for changes
  - Keep this file pure ASCII (Windows PowerShell 5.1 reads BOM-less scripts as
    ANSI); symbols are built from code points.
  - Never put secrets into script text or command arguments typed at a prompt:
    PowerShell script block logging (enabled by policy in many companies)
    records all script text.
#>

$script:Version = '1.0.0'
$script:ScDir   = Join-Path ${env:ProgramFiles(x86)} 'Sophos\Connect'
$script:Sccli   = Join-Path $script:ScDir 'sccli.exe'
$script:OvpnLog = Join-Path $script:ScDir 'openvpn.log'
$script:CfgDir  = Join-Path $env:LOCALAPPDATA 'vpn-cli'
$script:CfgFile = Join-Path $script:CfgDir 'config.json'

$script:Color = -not $env:NO_COLOR
$script:Interactive = $true
try { $script:Interactive = -not [Console]::IsOutputRedirected } catch { }

$script:G = @{
    On    = [string][char]0x25CF   # filled circle
    Off   = [string][char]0x25CB   # hollow circle
    Busy  = [string][char]0x25D0   # half-filled circle
    Ok    = [string][char]0x2714   # check mark
    Bad   = [string][char]0x2716   # heavy x
    Up    = [string][char]0x2191   # arrow up
    Down  = [string][char]0x2193   # arrow down
    Arrow = [string][char]0x2192   # arrow right
    Dot   = [string][char]0x00B7   # middle dot
}
$script:Spin  = @(0x280B, 0x2819, 0x2839, 0x2838, 0x283C, 0x2834, 0x2826, 0x2827, 0x2807, 0x280F | ForEach-Object { [string][char]$_ })
$script:SpinI = 0

# OpenVPN management states -> what we show while connecting
$script:StageText = @{
    RESOLVE      = 'resolving gateway'
    TCP_CONNECT  = 'connecting'
    WAIT         = 'waiting for gateway'
    AUTH         = 'authenticating'
    GET_CONFIG   = 'getting config'
    ASSIGN_IP    = 'assigning IP'
    ADD_ROUTES   = 'adding routes'
    CONNECTED    = 'connected'
    RECONNECTING = 'reconnecting'
    EXITING      = 'exiting'
}

# sccli exit codes (docs.sophos.com: "Sophos Connect command line interface error codes")
$script:ScErrors = @{
    -1   = 'invalid option or empty username/password'
    1    = 'invalid input'
    2    = 'empty password or certificate'
    5    = 'file could not be read'
    14   = 'unreadable reply from the Sophos Connect service'
    101  = 'Sophos Connect service not reachable'
    120  = 'no reply from the Sophos Connect service'
    1016 = 'credentials required'
    1024 = 'connection not found'
    1101 = 'authentication failed'
    9009 = 'command not found'
}

# ------------------------------------------------------------------ output --

function Write-Line {
    # Write-Line 'text','Color','text','Color',...   ('' = default color)
    param([object[]]$Parts = @(), [switch]$NoNewline)
    for ($i = 0; $i -lt $Parts.Count; $i += 2) {
        $text  = [string]$Parts[$i]
        $color = if ($i + 1 -lt $Parts.Count) { [string]$Parts[$i + 1] } else { '' }
        if ($color -and $script:Color) { Write-Host $text -NoNewline -ForegroundColor $color }
        else { Write-Host $text -NoNewline }
    }
    if (-not $NoNewline) { Write-Host '' }
}

function Write-Ok   ([string]$Msg) { Write-Line "  $($G.Ok) ", 'Green', $Msg, '' }
function Write-Fail ([string]$Msg) { Write-Line "  $($G.Bad) ", 'Red', $Msg, '' }
function Write-Note ([string]$Msg) { Write-Line '  ! ', 'Yellow', $Msg, '' }
function Write-Dim  ([string]$Msg) { Write-Line "    $Msg", 'DarkGray' }

function Write-Row([string]$Label, [object[]]$Value) {
    Write-Line (@(('    {0,-9} ' -f $Label), 'DarkGray') + $Value)
}

function Write-Inline([object[]]$Parts) {
    # redraw the current line in place (spinner / watch)
    if (-not $script:Interactive) { return }
    $len = 0
    for ($i = 0; $i -lt $Parts.Count; $i += 2) { $len += ([string]$Parts[$i]).Length }
    Write-Line (@("`r", '') + $Parts + @((' ' * [math]::Max(0, 78 - $len)), '')) -NoNewline
}

function Write-Spin([string]$Text) {
    $f = $script:Spin[$script:SpinI % $script:Spin.Count]
    $script:SpinI++
    Write-Inline '  ', '', $f, 'Cyan', " $Text", ''
}

function Clear-Inline { if ($script:Interactive) { Write-Host ("`r" + (' ' * 80) + "`r") -NoNewline } }

function Set-Cursor([bool]$Visible) { if ($script:Interactive) { try { [Console]::CursorVisible = $Visible } catch { } } }

function Format-Bytes($Bytes) {
    # [string] of a double is invariant ("1956.12"), a German TryParse would read the "." as thousands separator
    $b = 0.0; [void][double]::TryParse([string]$Bytes, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$b)
    if ($b -ge 1GB) { return '{0:N2} GB' -f ($b / 1GB) }
    if ($b -ge 1MB) { return '{0:N1} MB' -f ($b / 1MB) }
    if ($b -ge 1KB) { return '{0:N1} KB' -f ($b / 1KB) }
    return '{0:0} B' -f $b
}

function Format-Span([TimeSpan]$T) {
    if ($T.TotalDays -ge 1)    { return '{0}d {1}h {2:00}m' -f [math]::Floor($T.TotalDays), $T.Hours, $T.Minutes }
    if ($T.TotalHours -ge 1)   { return '{0}h {1:00}m' -f $T.Hours, $T.Minutes }
    if ($T.TotalMinutes -ge 1) { return '{0}m {1:00}s' -f $T.Minutes, $T.Seconds }
    return '{0}s' -f [math]::Max(0, $T.Seconds)
}

function Get-ErrText([int]$Code) {
    if ($script:ScErrors.ContainsKey($Code)) { return '{0} (code {1})' -f $script:ScErrors[$Code], $Code }
    return "code $Code"
}

# ------------------------------------------------------------------ config --

function Get-Config {
    $cfg = [ordered]@{
        Connection  = ''        # Sophos Connect connection name (auto-detected)
        Username    = ''
        Password    = ''        # DPAPI blob (ConvertFrom-SecureString), empty = ask every time
        PasswordVia = 'stdin'   # 'stdin' (default) or 'arg' (sccli -p, visible in process list)
        OtpDigits   = 6
        OfferSave   = $true     # ask once after the first successful login
        TimeoutSec  = 45
    }
    if (Test-Path -LiteralPath $script:CfgFile) {
        try {
            $json = Get-Content -LiteralPath $script:CfgFile -Raw | ConvertFrom-Json
            foreach ($p in $json.PSObject.Properties) { if ($cfg.Contains($p.Name)) { $cfg[$p.Name] = $p.Value } }
        } catch { Write-Note "Config unreadable, using defaults ($($script:CfgFile)): $($_.Exception.Message)" }
    }
    return $cfg
}

function Save-Config($Cfg) {
    if (-not (Test-Path -LiteralPath $script:CfgDir)) { [void](New-Item -ItemType Directory -Path $script:CfgDir -Force) }
    ($Cfg | ConvertTo-Json) | Set-Content -LiteralPath $script:CfgFile -Encoding UTF8
}

function Get-SavedPassword($Cfg) {
    if (-not $Cfg.Password) { return $null }
    try { return ConvertTo-SecureString -String ([string]$Cfg.Password) -ErrorAction Stop }
    catch { Write-Note "Saved password can't be decrypted (other user/PC?) - ignoring it."; return $null }
}

function ConvertTo-Plain([Security.SecureString]$Secure) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

# ------------------------------------------------------------------- sccli --

function Invoke-Sccli([string[]]$ArgList) {
    $ErrorActionPreference = 'Continue'   # stderr of native exes must not become terminating errors
    $out  = & $script:Sccli @ArgList 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 255) { $code = -1 }
    return [pscustomobject]@{ Code = $code; Lines = @($out | ForEach-Object { [string]$_ }) }
}

function ConvertTo-CmdArg([string]$S) {
    # quote one argument for CreateProcess / CommandLineToArgvW
    if ($S -eq '') { return '""' }
    if ($S -notmatch '[\s"]') { return $S }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $S.ToCharArray()) {
        if ($ch -eq [char]'\') { $bs++; continue }
        if ($ch -eq [char]'"') { [void]$sb.Append([char]'\', 2 * $bs + 1); [void]$sb.Append('"') }
        else { [void]$sb.Append([char]'\', $bs); [void]$sb.Append($ch) }
        $bs = 0
    }
    [void]$sb.Append([char]'\', 2 * $bs)
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Start-SccliAsync([string[]]$ArgList, [string]$StdinText) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName  = $script:Sccli
    $psi.Arguments = (@($ArgList | ForEach-Object { ConvertTo-CmdArg $_ }) -join ' ')
    $psi.UseShellExecute        = $false
    $psi.CreateNoWindow         = $true    # no console: sccli can only read the piped STDIN
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    # .NET Framework writes a BOM into the child's STDIN when the console input encoding is
    # UTF-8-with-BOM; that would end up in front of the password. Swap in a BOM-less UTF-8.
    $restore = $null
    try {
        if ([Console]::InputEncoding.GetPreamble().Length -gt 0) {
            $restore = [Console]::InputEncoding
            [Console]::InputEncoding = New-Object Text.UTF8Encoding($false)
        }
    } catch { }
    try { $p = [Diagnostics.Process]::Start($psi) }
    finally { if ($restore) { try { [Console]::InputEncoding = $restore } catch { } } }
    $job = [pscustomobject]@{ Process = $p; Out = $p.StandardOutput.ReadToEndAsync(); Err = $p.StandardError.ReadToEndAsync() }
    try {
        if ($null -ne $StdinText) { $p.StandardInput.Write($StdinText + "`n") }
        $p.StandardInput.Close()
    } catch { }   # sccli may already have exited
    return $job
}

function ConvertFrom-KeyValue([string[]]$Lines) {
    # "  Key: Value" lines -> ordered dict; first occurrence wins, "Section.Key" always set
    $h = [ordered]@{}
    $section = ''
    foreach ($l in $Lines) {
        if ($l -match '^(\w[\w ]*?) -{3,}\s*$') { $section = $Matches[1]; continue }
        if ($l -match '^\s+([^:]+?):\s?(.*)$') {
            $k = $Matches[1].Trim(); $v = $Matches[2].Trim()
            if (-not $h.Contains($k)) { $h[$k] = $v }
            if ($section) { $h["$section.$k"] = $v }
        }
    }
    return $h
}

function Get-Connections {
    # sccli list -d  ->  list of ordered dicts (Name, Gateway, VPN state, Auth state, ...)
    $r = Invoke-Sccli @('list', '-d')
    if ($r.Code -ne 0) {
        Write-Fail "sccli list failed: $(Get-ErrText $r.Code)"
        if ($r.Code -in 101, 120, 14) { Write-Dim 'Is the Sophos Connect service running? (services.msc)' }
        exit 1
    }
    $list = New-Object Collections.Generic.List[object]
    $cur = $null
    foreach ($l in $r.Lines) {
        if ($l -match '^  (\S.*)$') { $cur = [ordered]@{ Name = $Matches[1].Trim() }; $list.Add($cur); continue }
        if ($cur -and $l -match '^\s{4,}([^:]+?):\s?(.*)$') { $cur[$Matches[1].Trim()] = $Matches[2].Trim() }
    }
    return $list   # unrolled; callers wrap in @()
}

function Get-Conn($Cfg, [switch]$Choose) {
    # the connection we control (auto-detected and remembered)
    $conns = @(Get-Connections)
    if ($conns.Count -eq 0) {
        Write-Fail 'Sophos Connect has no connections - import your provisioning file in the app first.'
        exit 1
    }
    $c = $null
    if ($Cfg.Connection -and -not $Choose) { $c = $conns | Where-Object { $_.Name -eq $Cfg.Connection } | Select-Object -First 1 }
    if (-not $c) {
        if ($conns.Count -eq 1 -and -not $Choose) { $c = $conns[0] }
        else {
            Write-Line '  Sophos Connect connections:', 'Cyan'
            for ($i = 0; $i -lt $conns.Count; $i++) {
                Write-Line ('   {0}) ' -f ($i + 1)), 'DarkGray', $conns[$i].Name, '', ('   ' + $conns[$i]['VPN state']), 'DarkGray'
            }
            Write-Line '  Use which one? ', '' -NoNewline
            $sel = 0
            if (-not [int]::TryParse([string](Read-Host), [ref]$sel) -or $sel -lt 1 -or $sel -gt $conns.Count) { Write-Fail 'No valid choice.'; exit 2 }
            $c = $conns[$sel - 1]
        }
        if ($Cfg.Connection -ne $c.Name) { $Cfg.Connection = $c.Name; Save-Config $Cfg }
    }
    return $c
}

function Get-StateKind([string]$State) {
    $s = $State.Trim().ToLower()
    if ($s -eq 'connected') { return 'up' }
    if ($s -in '', 'disconnected', 'disabled', 'not connected', 'none', 'off', 'idle') { return 'down' }
    return 'busy'
}

function Get-StateOf([string]$Name) {
    $c = @(Get-Connections) | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if ($c) { return ([string]$c['VPN state']).Trim().ToLower() }
    return 'unknown'
}

function Get-Dynamic([string]$Name) {
    # one sccli call: state + traffic counters
    $kv  = ConvertFrom-KeyValue (Invoke-Sccli @('get', '-n', $Name, '-t', 'dynamic')).Lines
    $raw = [string]$kv['VPN State']
    if ($raw -match '\(([^)]*)\)') { $state = $Matches[1] } elseif ($raw) { $state = $raw } else { $state = Get-StateOf $Name }
    $state = $state.Trim().ToLower()
    return [pscustomobject]@{
        State = $state; Kind = (Get-StateKind $state)
        Ip = [string]$kv['Virtual IP']; Sent = [double]('0' + $kv['Bytes Sent']); Recv = [double]('0' + $kv['Bytes Received'])
    }
}

function ConvertFrom-Epoch([string]$V) {
    if ($V -match '^(\d{9,})') {
        $e = [long]$Matches[1]
        if ($e -gt 0) { return [DateTimeOffset]::FromUnixTimeSeconds($e).LocalDateTime }
    }
    return $null
}

function ConvertFrom-CTime([string]$S) {
    # "Mon Nov 16 14:42:55 2026"
    $S = ($S -replace '\s+', ' ').Trim()
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($S, 'ddd MMM d HH:mm:ss yyyy', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d)) { return $d }
    return $null
}

function Get-ConnectedSince([string]$Name) {
    $kv = ConvertFrom-KeyValue (Invoke-Sccli @('get', '-n', $Name, '-t', 'endpoints')).Lines
    return ConvertFrom-Epoch ([string]$kv['Connected'])
}

function Wait-State([string]$Name, [string]$Want, [int]$Sec, [string]$Label) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Set-Cursor $false
    try {
        while ($sw.Elapsed.TotalSeconds -lt $Sec) {
            if ((Get-StateKind (Get-StateOf $Name)) -eq $Want) { return $true }
            Write-Spin ('{0}  {1:N1}s' -f $Label, $sw.Elapsed.TotalSeconds)
            Start-Sleep -Milliseconds 150
        }
        return $false
    } finally { Clear-Inline; Set-Cursor $true }
}

# ------------------------------------------------------------- openvpn log --

function Read-SharedText([string]$Path) {
    # read a log file that the VPN service still holds open for writing
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}

function Get-OvpnEvents([int]$Offset, [datetime]$Since) {
    # what happened in the OpenVPN log since we started connecting
    $res = [pscustomobject]@{ Stage = $null; Ip = $null; Started = $false; Exited = $false; AuthFailed = $false; Errors = @() }
    $text = Read-SharedText $script:OvpnLog
    if ($text.Length -ge $Offset) { $text = $text.Substring($Offset) }   # else: log was rotated -> whole file
    foreach ($l in ($text -split "`r?`n")) {
        if ($l -notmatch '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (.*)$') { continue }
        $msg = $Matches[2]
        $ts  = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        if ($ts -lt $Since) { continue }
        if ($msg -match 'MANAGEMENT: >STATE:\d+,([A-Z_]+),([^,]*),([^,]*)') {
            $st = $Matches[1]; $ip = $Matches[3]
            if ($st -in 'RESOLVE', 'TCP_CONNECT', 'WAIT', 'AUTH', 'GET_CONFIG', 'ASSIGN_IP', 'ADD_ROUTES', 'CONNECTED') { $res.Started = $true }
            if ($st -eq 'EXITING' -and $res.Started) { $res.Exited = $true }
            $res.Stage = $st
            if ($ip) { $res.Ip = $ip }
        }
        elseif ($msg -match 'AUTH_FAILED') { $res.AuthFailed = $true }
        elseif ($msg -match 'TLS Error|TLS key negotiation failed|Exiting due to|ERROR:|Fatal') { $res.Errors += $msg }
    }
    return $res
}

function Get-LastUsername {
    # the VPN username Sophos Connect used last time (SC logs it; the password is masked there)
    foreach ($f in $script:OvpnLog, "$($script:OvpnLog).old") {
        $m = [regex]::Matches((Read-SharedText $f), "CMD 'username `"Auth`" ([^']+)'")
        if ($m.Count) { return $m[$m.Count - 1].Groups[1].Value.Trim().Trim('"') }
    }
    return ''
}

# ----------------------------------------------------------------- prompts --

function Read-Text([string]$Label, [string]$Default) {
    $hint = if ($Default) { " [$Default]" } else { '' }
    Write-Line "  $Label", '', $hint, 'DarkGray', ': ', '' -NoNewline
    $v = ([string](Read-Host)).Trim()
    if (-not $v) { $v = $Default }
    return $v
}

function Read-Secret([string]$Label) {
    Write-Line "  $Label", '', ': ', '' -NoNewline
    return Read-Host -AsSecureString
}

function Read-YesNo([string]$Question, [string]$Detail) {
    Write-Line '  ? ', 'Cyan', $Question, '', $(if ($Detail) { " $Detail" } else { '' }), 'DarkGray', ' [y/N] ', '' -NoNewline
    return ([string](Read-Host)) -match '^\s*[yj]'
}

function Read-Otp($Cfg, [string]$Given) {
    $n = [int]$Cfg.OtpDigits
    $otp = ($Given -replace '\s', '')
    for ($try = 0; $try -lt 3; $try++) {
        if ($otp -match "^\d{$n}$") { return $otp }
        if ($otp) { Write-Note "The OTP must be exactly $n digits." }
        Write-Line '  OTP code', '', ' (blank = cancel)', 'DarkGray', ': ', '' -NoNewline
        $otp = ([string](Read-Host)) -replace '\s', ''
        if (-not $otp) { return $null }
    }
    return $null
}

# ---------------------------------------------------------------- commands --

function Show-Status($Cfg, [switch]$Quiet) {
    $c = Get-Conn $Cfg
    $name  = $c.Name
    $state = ([string]$c['VPN state']).Trim().ToLower()
    $kind  = Get-StateKind $state
    if ($Quiet) { if ($kind -eq 'up') { return 0 } else { return 1 } }

    switch ($kind) {
        'up'    { Write-Line "  $($G.On) ", 'Green', 'Connected', 'Green', "   $name", 'DarkGray' }
        'down'  { Write-Line "  $($G.Off) ", 'Red', 'Disconnected', 'Red', "   $name", 'DarkGray' }
        default { Write-Line "  $($G.Busy) ", 'Yellow', $state, 'Yellow', "   $name", 'DarkGray' }
    }

    if ($kind -eq 'up') {
        $kv    = ConvertFrom-KeyValue (Invoke-Sccli @('get', '-n', $name)).Lines
        $since = ConvertFrom-Epoch ([string]$kv['Connected'])
        $dns   = ([string]$kv['DNS Servers']) -replace '[\[\]]', ''
        $suf   = ([string]$kv['DNS Suffixes']) -replace '[\[\]]', ''
        Write-Row 'IP' ([string]$kv['Virtual IP']), 'White'
        if ($dns) { Write-Row 'DNS' $dns, '', $(if ($suf) { "  ($suf)" } else { '' }), 'DarkGray' }
        if ($since) { Write-Row 'Since' $since.ToString('HH:mm'), '', ('  up ' + (Format-Span ((Get-Date) - $since))), 'DarkGray' }
        Write-Row 'Traffic' "$($G.Up) ", 'DarkGray', (Format-Bytes $kv['Bytes Sent']), '', "   $($G.Down) ", 'DarkGray', (Format-Bytes $kv['Bytes Received']), ''
    } else {
        $last = ConvertFrom-CTime ([string]$c['Last connect time'])
        if ($last) {
            $res = [string]$c['Last connect result']
            $resText = if ($res -eq '0' -or -not $res) { '' } else { "  result $res" }
            Write-Row 'Last' $last.ToString('g'), '', ('  ' + (Format-Span ((Get-Date) - $last)) + ' ago' + $resText), 'DarkGray'
        }
        if ($kind -eq 'busy') { Write-Dim 'Tunnel is not up. A dropped session needs a fresh login (new OTP).' }
    }

    $login = if ($Cfg.Username) { [string]$Cfg.Username } else { '(not set)' }
    $pw    = if ($Cfg.Password) { 'password saved' } else { 'password not saved' }
    Write-Row 'Login' $login, '', "  $($G.Dot) $pw", 'DarkGray'
    if ($kind -ne 'up') { Write-Line "    $($G.Arrow) ", 'DarkGray', 'vpn up', 'Cyan', ' [otp]', 'DarkGray' }
    return 0
}

function Invoke-Enable($Cfg, [string]$Name, [string]$User, [string]$Secret) {
    # start "sccli enable" and follow the connection until it is up, fails or times out
    $timeout = [int]$Cfg.TimeoutSec; if ($timeout -lt 5) { $timeout = 45 }
    $via = [string]$Cfg.PasswordVia
    $logOffset = (Read-SharedText $script:OvpnLog).Length
    $t0 = Get-Date; $t0 = $t0.AddTicks(-($t0.Ticks % [TimeSpan]::TicksPerSecond))
    $sw = [Diagnostics.Stopwatch]::StartNew()

    if ($via -eq 'arg') { $job = Start-SccliAsync @('enable', '-n', $Name, '-u', $User, '-p', $Secret) $null }
    else                { $job = Start-SccliAsync @('enable', '-n', $Name, '-u', $User) $Secret }

    $exit = $null; $out = ''; $ev = $null; $nextPoll = 0; $outcome = 'timeout'; $lastState = ''; $reason = ''
    Set-Cursor $false
    try {
        while ($true) {
            if ($null -eq $exit -and $job.Process.HasExited) {
                $job.Process.WaitForExit()
                $exit = $job.Process.ExitCode
                if ($exit -eq 255) { $exit = -1 }
                $out = ($job.Out.Result + "`n" + $job.Err.Result).Trim()
            }
            $ev = Get-OvpnEvents $logOffset $t0
            if ($ev.AuthFailed) { $outcome = 'auth'; break }
            if ($null -ne $exit -and $exit -ne 0) {
                if ($exit -eq 1101) { $outcome = 'auth' }
                elseif (-not $ev.Started -and $via -ne 'arg' -and $exit -in -1, 2, 1016) { $outcome = 'nostdin' }
                else { $outcome = 'error' }
                break
            }
            if ($sw.ElapsedMilliseconds -ge $nextPoll) {
                $lastState = Get-StateOf $Name
                if ($lastState -eq 'connected') { $outcome = 'ok'; break }
                $nextPoll = $sw.ElapsedMilliseconds + 400
            }
            if ($ev.Exited) { $outcome = 'error'; break }
            # sccli still running after 12 s while Sophos Connect hasn't even started the tunnel:
            # it is most likely stuck waiting for console input instead of reading STDIN
            if ($via -ne 'arg' -and $null -eq $exit -and -not $ev.Started -and $lastState -eq 'disconnected' -and $sw.Elapsed.TotalSeconds -ge 12) {
                try { $job.Process.Kill() } catch { }
                $exit = -1; $outcome = 'nostdin'; $reason = 'it waited for console input instead'; break
            }
            if ($sw.Elapsed.TotalSeconds -ge $timeout) { break }
            $label = if ($ev.Stage -and $script:StageText.ContainsKey($ev.Stage)) { $script:StageText[$ev.Stage] } else { 'starting' }
            Write-Spin ('Connecting  {0} {1}  {2:N1}s' -f $G.Dot, $label, $sw.Elapsed.TotalSeconds)
            Start-Sleep -Milliseconds 100
        }
    } finally { Clear-Inline; Set-Cursor $true }

    $secs = $sw.Elapsed.TotalSeconds
    # give sccli a moment to finish on its own, then make sure it is gone
    if (-not $job.Process.HasExited) { [void]$job.Process.WaitForExit(3000) }
    if (-not $job.Process.HasExited) { try { $job.Process.Kill() } catch { } }
    elseif ($null -eq $exit) { $exit = $job.Process.ExitCode; $out = ($job.Out.Result + "`n" + $job.Err.Result).Trim() }

    switch ($outcome) {
        'ok' {
            $ip = $ev.Ip
            if (-not $ip) { $ip = (Get-Dynamic $Name).Ip }
            Write-Line "  $($G.On) ", 'Green', 'Connected', 'Green', ('  {0:N1}s' -f $secs), 'DarkGray', $(if ($ip) { "   $ip" } else { '' }), 'White'
        }
        'auth' {
            [void](Invoke-Sccli @('disable', '-n', $Name))   # stop Sophos Connect from retrying
            Write-Fail 'Authentication failed - wrong password or OTP.'
            Write-Dim 'Each OTP works only once: wait for the next code before retrying.'
            if ($Cfg.Password) { Write-Dim "Using the saved password - if it changed, run 'vpn login'." }
        }
        'error' {
            [void](Invoke-Sccli @('disable', '-n', $Name))
            $what = if ($null -ne $exit -and $exit -ne 0) { Get-ErrText $exit } else { 'tunnel closed during setup' }
            Write-Fail "Connection failed: $what"
            foreach ($l in @($ev.Errors | Select-Object -Last 5)) { Write-Dim $l }
            foreach ($l in @(($out -split "`r?`n") | Where-Object { $_ -and $_ -notmatch 'password' } | Select-Object -Last 5)) { Write-Dim $l }
            Write-Dim "Details: vpn log"
        }
        'timeout' {
            Write-Fail ('Not connected after {0}s (state: {1}, step: {2}).' -f $timeout, (Get-StateOf $Name), $(if ($ev.Stage) { $ev.Stage } else { 'none' }))
            Write-Dim "Sophos Connect may still be trying. Abort with 'vpn down', details: vpn log"
        }
    }
    if ($outcome -eq 'nostdin' -and -not $reason) { $reason = Get-ErrText $exit }
    return [pscustomobject]@{ Outcome = $outcome; Exit = $exit; Reason = $reason }
}

function Invoke-Up($Cfg, [string]$OtpArg, [switch]$Force) {
    $c     = Get-Conn $Cfg
    $name  = $c.Name
    $state = ([string]$c['VPN state']).Trim().ToLower()
    $kind  = Get-StateKind $state
    if ($kind -eq 'up' -and -not $Force) {
        Write-Line "  $($G.On) ", 'Green', 'Already connected', 'Green', "   $name", 'DarkGray'
        Write-Dim "Reconnect with: vpn re"
        return 0
    }

    # --- collect everything first, so a reconnect is offline only as briefly as possible
    $user = [string]$Cfg.Username
    if (-not $user) {
        $user = Read-Text 'VPN username' (Get-LastUsername)
        if (-not $user) { Write-Fail 'Cancelled.'; return 1 }
    }
    $pw = Get-SavedPassword $Cfg
    $typed = $false
    if (-not $pw) {
        $pw = Read-Secret "Password for $user"
        if (-not $pw -or $pw.Length -eq 0) { Write-Fail 'Cancelled.'; return 1 }
        $typed = $true
    }
    $otp = Read-Otp $Cfg $OtpArg
    if (-not $otp) { Write-Fail 'Cancelled.'; return 1 }

    # --- connected (forced reconnect) or stuck half-open (e.g. "reconnecting" after sleep): reset first
    if ($kind -ne 'down') {
        $label = if ($kind -eq 'up') { 'Disconnecting' } else { "Resetting '$state' session" }
        [void](Invoke-Sccli @('disable', '-n', $name))
        [void](Wait-State $name 'down' 15 $label)
    }

    $secret = (ConvertTo-Plain $pw) + $otp
    $r = Invoke-Enable $Cfg $name $user $secret

    if ($r.Outcome -eq 'nostdin') {
        Write-Note "sccli didn't take the password from STDIN - $($r.Reason)."
        Write-Dim 'Fallback: pass it as "-p" argument. That works, but password+OTP are then part of'
        Write-Dim 'the sccli command line for a few seconds, which endpoint protection (EDR) may log.'
        if (Read-YesNo 'Use the -p fallback from now on?') {
            $Cfg.PasswordVia = 'arg'; Save-Config $Cfg
            $r = Invoke-Enable $Cfg $name $user $secret
        } else {
            Write-Dim "Not connected. Switch later with: vpn config passvia arg"
        }
    }
    $secret = $null

    if ($r.Outcome -ne 'ok') { return 1 }

    if ($Cfg.Username -ne $user) { $Cfg.Username = $user }
    if ($typed -and $Cfg.OfferSave) {
        if (Read-YesNo 'Save the password for next time?' '(DPAPI-encrypted, only your Windows user can read it)') {
            $Cfg.Password = ConvertFrom-SecureString $pw
            Write-Ok 'Saved. Next time just type: vpn <otp>'
        } else {
            $Cfg.OfferSave = $false
            Write-Dim "OK, won't ask again. 'vpn login' saves it later."
        }
    }
    Save-Config $Cfg
    return 0
}

function Invoke-Down($Cfg) {
    $c    = Get-Conn $Cfg
    $name = $c.Name
    if ((Get-StateKind ([string]$c['VPN state'])) -eq 'down') {
        Write-Line "  $($G.Off) ", 'DarkGray', 'Already disconnected', '', "   $name", 'DarkGray'
        return 0
    }
    $since = Get-ConnectedSince $name
    $r = Invoke-Sccli @('disable', '-n', $name)
    if ($r.Code -ne 0) {
        Write-Fail "sccli disable failed: $(Get-ErrText $r.Code)"
        foreach ($l in $r.Lines) { Write-Dim $l }
        return 1
    }
    if (-not (Wait-State $name 'down' 15 'Disconnecting')) {
        Write-Note "Still '$(Get-StateOf $name)' after 15s - check with: vpn"
        return 1
    }
    $was = if ($since) { '   was up ' + (Format-Span ((Get-Date) - $since)) } else { '' }
    Write-Line "  $($G.Off) ", 'Yellow', 'Disconnected', 'Yellow', "   $name$was", 'DarkGray'
    return 0
}

function Test-QuitKey {
    try {
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'Q' -or $k.Key -eq 'Escape' -or ($k.Key -eq 'C' -and ($k.Modifiers -band [ConsoleModifiers]::Control))) { return $true }
        }
    } catch { }
    return $false
}

function Watch-Vpn($Cfg) {
    $name = (Get-Conn $Cfg).Name
    Write-Dim "watching $name - q to quit"
    $prevKind = $null; $prev = $null; $since = $null
    $oldCtrlC = $null
    try { $oldCtrlC = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $true } catch { }
    Set-Cursor $false
    try {
        while ($true) {
            $d   = Get-Dynamic $name
            $now = Get-Date
            if ($d.Kind -eq 'up' -and -not $since) { $since = Get-ConnectedSince $name }
            if ($d.Kind -ne 'up') { $since = $null }

            if ($null -ne $prevKind -and $d.Kind -ne $prevKind) {
                Clear-Inline
                $ts = $now.ToString('HH:mm:ss')
                if ($d.Kind -eq 'up') { Write-Line "  $ts  ", 'DarkGray', "$($G.On) connected", 'Green' }
                elseif ($prevKind -eq 'up') { Write-Line "  $ts  ", 'DarkGray', "$($G.Bad) connection lost ($($d.State))", 'Red'; Write-Host "`a" -NoNewline }
                else { Write-Line "  $ts  ", 'DarkGray', $d.State, 'Yellow' }
            }

            if ($d.Kind -eq 'up') {
                $rs = '-'; $rr = '-'
                if ($prev -and $prev.Kind -eq 'up') {
                    $dt = ($now - $prev.Time).TotalSeconds
                    if ($dt -gt 0) {
                        $rs = (Format-Bytes ([math]::Max(0, $d.Sent - $prev.Sent) / $dt)) + '/s'
                        $rr = (Format-Bytes ([math]::Max(0, $d.Recv - $prev.Recv) / $dt)) + '/s'
                    }
                }
                $up = if ($since) { 'up ' + (Format-Span ($now - $since)) } else { '' }
                Write-Inline '  ', '', $G.On, 'Green', ' connected  ', 'Green', $d.Ip, 'White', "  $up", 'DarkGray', "   $($G.Up) ", 'DarkGray', $rs, '', "  $($G.Down) ", 'DarkGray', $rr, ''
            } elseif ($d.Kind -eq 'down') {
                Write-Inline '  ', '', $G.Off, 'Red', ' disconnected', 'Red', '   vpn up [otp]', 'DarkGray'
            } else {
                Write-Inline '  ', '', $G.Busy, 'Yellow', " $($d.State)", 'Yellow'
            }

            $prevKind = $d.Kind
            $prev = [pscustomobject]@{ Kind = $d.Kind; Sent = $d.Sent; Recv = $d.Recv; Time = $now }
            for ($i = 0; $i -lt 20; $i++) {
                if (Test-QuitKey) { return 0 }
                Start-Sleep -Milliseconds 100
            }
        }
    } finally {
        Clear-Inline; Set-Cursor $true
        if ($null -ne $oldCtrlC) { try { [Console]::TreatControlCAsInput = $oldCtrlC } catch { } }
    }
}

function Write-SccliBlock([string[]]$Lines) {
    foreach ($l in $Lines) {
        if ($l -match '^(\w[\w ]*?) -{3,}') { Write-Line "  $($Matches[1])", 'Cyan'; continue }
        if ($l -match '^\s*([^:]+?):\s*(.*)$') { Write-Line ('    {0,-28} ' -f $Matches[1].Trim()), 'DarkGray', $Matches[2].Trim(), ''; continue }
        if ($l.Trim() -and $l -notmatch '^Getting ') { Write-Line "  $($l.Trim())", 'DarkGray' }
    }
}

function Show-Info($Cfg) {
    $c = Get-Conn $Cfg
    $name = $c.Name
    Write-Line '  Connection', 'Cyan'
    foreach ($k in $c.Keys) { Write-Line ('    {0,-28} ' -f $k), 'DarkGray', ([string]$c[$k]), '' }
    Write-SccliBlock (Invoke-Sccli @('get', '-n', $name)).Lines
    Write-SccliBlock (Invoke-Sccli @('get', '-n', $name, '-t', 'dynamic')).Lines

    # gateway policy pushed at connect time, e.g. "inactive 900 7680" = idle disconnect
    $push = [regex]::Matches((Read-SharedText $script:OvpnLog) + (Read-SharedText "$($script:OvpnLog).old"), "PUSH_REPLY,[^']*")
    if ($push.Count) {
        $p = $push[$push.Count - 1].Value
        Write-Line '  Gateway policy (last connect)', 'Cyan'
        if ($p -match 'inactive (\d+) (\d+)') {
            Write-Line ('    {0,-28} ' -f 'Idle disconnect'), 'DarkGray', ('after {0} min with less than {1} traffic' -f ([int]$Matches[1] / 60), (Format-Bytes $Matches[2])), ''
        }
        if ($p -match 'ping-restart (\d+)') { Write-Line ('    {0,-28} ' -f 'Dead-peer timeout'), 'DarkGray', "$($Matches[1]) s", '' }
        $routes = [regex]::Matches($p, 'route (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)') | ForEach-Object { '{0}/{1}' -f $_.Groups[1].Value, (Get-PrefixLength $_.Groups[2].Value) }
        if ($routes) { Write-Line ('    {0,-28} ' -f 'Routed via VPN'), 'DarkGray', ($routes -join ', '), '' }
    }
    Write-SccliBlock (Invoke-Sccli @('show', '-v')).Lines
    Write-Line '  vpn-cli', 'Cyan'
    Write-Line ('    {0,-28} ' -f 'Version'), 'DarkGray', $script:Version, ''
    Write-Line ('    {0,-28} ' -f 'Config'), 'DarkGray', $script:CfgFile, ''
    return 0
}

function Get-PrefixLength([string]$Mask) {
    $bits = 0
    foreach ($o in $Mask.Split('.')) { $bits += ([Convert]::ToString([int]$o, 2).ToCharArray() | Where-Object { $_ -eq '1' }).Count }
    return $bits
}

function Show-Log([string[]]$Opt) {
    $n = 30; $raw = $false
    foreach ($o in $Opt) {
        if ($o -match '^\d+$') { $n = [int]$o }
        elseif ($o -in '-r', '--raw', 'raw', '-a', '--all', 'all') { $raw = $true }
    }
    $lines = New-Object Collections.Generic.List[string]
    foreach ($f in "$($script:OvpnLog).old", $script:OvpnLog) {
        foreach ($l in ((Read-SharedText $f) -split "`r?`n")) { if ($l) { $lines.Add($l) } }
    }
    $pattern = '>STATE:|AUTH_FAILED|Inactivity timeout|Initialization Sequence Completed|TLS Error|TLS key negotiation failed|Connection reset|Exiting due to|ERROR:|Fatal|SIGTERM\[|process exiting'
    $sel = if ($raw) { @($lines) } else { @($lines | Where-Object { $_ -match $pattern }) }
    $sel = @($sel | Select-Object -Last $n)
    if (-not $sel.Count) { Write-Dim 'No log entries found.'; return 0 }
    foreach ($l in $sel) {
        $ts = ''; $msg = $l
        if ($l -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (.*)$') { $ts = $Matches[1]; $msg = $Matches[2] }
        if (-not $raw -and $msg -match '>STATE:\d+,([A-Z_]+),([^,]*),([^,]*)') {
            $st = $Matches[1]
            $detail = (@($Matches[2], $Matches[3]) | Where-Object { $_ }) -join ' '
            $color = switch ($st) { 'CONNECTED' { 'Green' } 'EXITING' { 'Yellow' } 'RECONNECTING' { 'Yellow' } default { 'Gray' } }
            Write-Line "  $ts  ", 'DarkGray', $st.PadRight(13), $color, $detail, 'DarkGray'
            continue
        }
        $color = if ($msg -match 'AUTH_FAILED|ERROR|Fatal|TLS Error|negotiation failed') { 'Red' }
                 elseif ($msg -match 'Inactivity|restart|SIGTERM|exiting') { 'Yellow' }
                 elseif ($msg -match 'Initialization Sequence Completed') { 'Green' }
                 else { '' }
        Write-Line "  $ts  ", 'DarkGray', $msg, $color
    }
    if (-not $raw) { Write-Dim "filtered - 'vpn log -r' for the raw log, 'vpn log 100' for more" }
    return 0
}

function Invoke-Login($Cfg) {
    $default = if ($Cfg.Username) { [string]$Cfg.Username } else { Get-LastUsername }
    $user = Read-Text 'VPN username' $default
    if (-not $user) { Write-Fail 'Cancelled.'; return 1 }
    $p1 = Read-Secret 'Password (without OTP)'
    if (-not $p1 -or $p1.Length -eq 0) { Write-Fail 'Cancelled.'; return 1 }
    $p2 = Read-Secret 'Repeat password'
    if ((ConvertTo-Plain $p1) -cne (ConvertTo-Plain $p2)) { Write-Fail "Passwords don't match - nothing saved."; return 1 }
    $Cfg.Username = $user
    $Cfg.Password = ConvertFrom-SecureString $p1
    Save-Config $Cfg
    Write-Ok "Saved for $user (DPAPI-encrypted for $env:USERDOMAIN\$env:USERNAME)."
    Write-Dim 'Connect with: vpn <otp>'
    return 0
}

function Invoke-Logout($Cfg) {
    if (-not $Cfg.Password) { Write-Dim 'No password saved.'; return 0 }
    $Cfg.Password = ''
    Save-Config $Cfg
    Write-Ok 'Saved password removed.'
    return 0
}

function Invoke-Config($Cfg, [string[]]$Opt) {
    $keys = [ordered]@{ connection = 'Connection'; username = 'Username'; passvia = 'PasswordVia'; otpdigits = 'OtpDigits'; timeout = 'TimeoutSec'; offersave = 'OfferSave' }
    if ($Opt.Count -ge 2) {
        $key = $Opt[0].ToLower(); $val = $Opt[1]
        if (-not $keys.Contains($key)) { Write-Fail "Unknown setting '$key'. Settings: $($keys.Keys -join ', ')"; return 2 }
        switch ($key) {
            'passvia'   { if ($val -notin 'stdin', 'arg') { Write-Fail "passvia is 'stdin' or 'arg'"; return 2 } }
            'offersave' { $val = $val -match '^(1|true|yes|y|on)$' }
            { $_ -in 'otpdigits', 'timeout' } { $num = 0; if (-not [int]::TryParse($val, [ref]$num) -or $num -lt 1) { Write-Fail "$key needs a positive number"; return 2 }; $val = $num }
        }
        $Cfg[$keys[$key]] = $val
        Save-Config $Cfg
        Write-Ok "$key = $val"
        return 0
    }
    Write-Line '  Settings', 'Cyan', "   $($script:CfgFile)", 'DarkGray'
    foreach ($k in $keys.Keys) {
        $v = $Cfg[$keys[$k]]
        Write-Line ('    {0,-12}' -f $k), 'DarkGray', $(if ("$v" -ne '') { "$v" } else { '(auto)' }), ''
    }
    Write-Line ('    {0,-12}' -f 'password'), 'DarkGray', $(if ($Cfg.Password) { 'saved (DPAPI)' } else { 'not saved' }), ''
    Write-Dim 'change: vpn config <setting> <value>'
    return 0
}

function Show-Help {
    $c = 'Cyan'; $d = 'DarkGray'
    Write-Line '  vpn', 'White', " $($script:Version)  ", $d, 'Sophos Connect from the command line', ''
    Write-Line ''
    $rows = @(
        @('vpn',                 'status (default)', 's'),
        @('vpn up [otp] [-f]',   'connect, asks for whatever is missing; -f = even if connected', 'c, on'),
        @('vpn <otp>',           'shortcut for: vpn up <otp>', ''),
        @('vpn down',            'disconnect', 'd, off'),
        @('vpn re [otp]',        'reconnect', 'r'),
        @('vpn toggle [otp]',    'up if down, down if up', 't'),
        @('vpn watch',           'live status line, rings the bell when the tunnel drops', 'w'),
        @('vpn info',            'everything sccli knows + gateway policy', 'i'),
        @('vpn log [n] [-r]',    'recent tunnel events (-r = raw OpenVPN log)', 'l'),
        @('vpn login',           'save username + password (DPAPI-encrypted)', ''),
        @('vpn logout',          'forget the saved password', ''),
        @('vpn use',             'choose which Sophos Connect connection to control', ''),
        @('vpn config [k v]',    'show / change settings', ''),
        @('vpn status -q',       'silent, exit code 0 = connected (for scripts)', '')
    )
    foreach ($r in $rows) {
        $alias = if ($r[2]) { "  ($($r[2]))" } else { '' }
        Write-Line ('  {0,-20}' -f $r[0]), $c, $r[1], '', $alias, $d
    }
    Write-Line ''
    Write-Dim "Password and OTP are sent as <password><otp>. Config: $($script:CfgFile)"
}

# -------------------------------------------------------------------- main --

function Invoke-Main([string[]]$Argv) {
    if (-not (Test-Path -LiteralPath $script:Sccli)) {
        Write-Fail "sccli.exe not found in $($script:ScDir) - is Sophos Connect installed?"
        return 1
    }
    $cmd   = if ($Argv.Count) { $Argv[0].ToLower() } else { 'status' }
    $rest  = @(if ($Argv.Count -gt 1) { $Argv[1..($Argv.Count - 1)] })
    $force = [bool](@($rest | Where-Object { $_ -in '-f', '--force' }).Count)
    $quiet = [bool](@($rest | Where-Object { $_ -in '-q', '--quiet' }).Count) -or $cmd -eq '-q'
    $pos   = @($rest | Where-Object { $_ -notmatch '^-' })
    $otp   = if ($pos.Count) { $pos[0] } else { '' }

    if ($cmd -match '^(h|help|-h|--help|-\?|/\?|\?)$') { Show-Help; return 0 }
    $cfg = Get-Config
    if ($cmd -match '^\d{4,10}$') { return Invoke-Up $cfg $cmd }

    switch -regex ($cmd) {
        '^(s|st|status|-q)$'           { return Show-Status $cfg -Quiet:$quiet }
        '^(up|u|on|c|connect)$'        { return Invoke-Up $cfg $otp -Force:$force }
        '^(down|d|off|disconnect)$'    { return Invoke-Down $cfg }
        '^(re|r|reconnect)$'           { return Invoke-Up $cfg $otp -Force }
        '^(t|toggle)$' {
            $c = Get-Conn $cfg
            if ((Get-StateKind ([string]$c['VPN state'])) -eq 'up') { return Invoke-Down $cfg }
            return Invoke-Up $cfg $otp
        }
        '^(w|watch)$'                  { return Watch-Vpn $cfg }
        '^(i|info)$'                   { return Show-Info $cfg }
        '^(l|log|logs)$'               { return Show-Log $rest }
        '^(login|save)$'               { return Invoke-Login $cfg }
        '^(logout|forget)$'            { return Invoke-Logout $cfg }
        '^(use|select)$'               { $c = Get-Conn $cfg -Choose; Write-Ok "Controlling: $($c.Name)"; return 0 }
        '^(config|cfg)$'               { return Invoke-Config $cfg $rest }
        '^(v|version|-v|--version)$'   {
            Write-Line '  vpn-cli ', 'Cyan', $script:Version, ''
            Write-SccliBlock (Invoke-Sccli @('show', '-v')).Lines
            return 0
        }
        default {
            Write-Fail "Unknown command '$cmd'"
            Show-Help
            return 2
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $argv = @($args | ForEach-Object { [string]$_ })
    $rc = @(Invoke-Main $argv)
    $code = [int]($rc | Select-Object -Last 1)
    exit $code
}
