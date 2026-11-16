<#
  install.ps1 - installs the 'vpn' command (vpn-cli.ps1) for the current Windows user.
  No admin rights needed. Normally started via install.cmd in the repository root.

  Install - shows the plan and asks before changing anything:
    1. copies vpn-cli.ps1 to %LOCALAPPDATA%\Programs\vpn-cli (or -Dir)
    2. creates the 'vpn' entry points next to it: vpn.ps1 (PowerShell), vpn.cmd (cmd.exe)
    3. adds that folder to the user PATH (skip with -NoPath)
    4. if PowerShell blocks scripts for this user (Windows default "Restricted"), offers
       to set the CurrentUser execution policy to RemoteSigned. If declined, only vpn.cmd
       is installed; it starts PowerShell with "-ExecutionPolicy Bypass" on every call.
  Running it again updates an existing installation.

  Uninstall (install.cmd -Uninstall):
    removes the three files and the PATH entry, asks before deleting settings and the
    saved password, leaves the execution policy alone.

  Usage:  install.cmd [-Dir <folder>] [-NoPath] [-Yes] [-Uninstall]
          -Yes   answer every question with its default (unattended)

  Pure ASCII on purpose (Windows PowerShell 5.1 reads BOM-less scripts as ANSI).
#>
[CmdletBinding()]
param(
    [string]$Dir = (Join-Path $env:LOCALAPPDATA 'Programs\vpn-cli'),
    [switch]$Uninstall,
    [switch]$NoPath,
    [switch]$Yes
)

$script:Src     = Join-Path $PSScriptRoot 'vpn-cli.ps1'
$script:CfgDir  = Join-Path $env:LOCALAPPDATA 'vpn-cli'        # created by vpn-cli.ps1 on first use
$script:Sccli   = Join-Path ${env:ProgramFiles(x86)} 'Sophos\Connect\sccli.exe'
$script:EnvKey  = 'Environment'                                 # HKCU subkey holding the user PATH
$script:Files   = 'vpn-cli.ps1', 'vpn.ps1', 'vpn.cmd'
$script:Allowed = 'RemoteSigned', 'Unrestricted', 'Bypass'      # policies that run local unsigned scripts
$Dir = [IO.Path]::GetFullPath($Dir).TrimEnd('\')

# ------------------------------------------------------------------ output --

function Say ([string]$Text) { Write-Host $Text }
function Step([string]$Text) { Write-Host ('  ' + [char]0x2714 + ' ') -ForegroundColor Green -NoNewline; Write-Host $Text }
function Warn([string]$Text) { Write-Host '  ! ' -ForegroundColor Yellow -NoNewline; Write-Host $Text }
function Fail([string]$Text) { Write-Host ('  ' + [char]0x2716 + ' ') -ForegroundColor Red -NoNewline; Write-Host $Text }
function Dim ([string]$Text) { Write-Host "    $Text" -ForegroundColor DarkGray }
function Row ([string]$Label, [string]$Value, [string]$Color = '') {
    Write-Host ('    {0,-9} ' -f $Label) -ForegroundColor DarkGray -NoNewline
    if ($Color) { Write-Host $Value -ForegroundColor $Color } else { Write-Host $Value }
}

function Ask([string]$Question, [bool]$Default) {
    if ($Yes) { return $Default }
    $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
    Write-Host '  ? ' -ForegroundColor Cyan -NoNewline
    Write-Host "$Question $hint " -NoNewline
    $a = ([string](Read-Host)).Trim()
    if (-not $a) { return $Default }
    return $a -match '^[yj]'
}

# ------------------------------------------------------------- user PATH --

function Get-UserPath {
    # raw value: %VARIABLES% stay unexpanded
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:EnvKey)
    if (-not $k) { return '' }
    try { return [string]$k.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $k.Close() }
}

function Set-UserPath([string]$Value) {
    # Written as REG_EXPAND_SZ so entries like %USERPROFILE%\bin keep working.
    # ([Environment]::SetEnvironmentVariable('Path', ..., 'User') would store REG_SZ and
    # read-modify-write through it would freeze every %VARIABLE% to its current value.)
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($script:EnvKey)
    try { $k.SetValue('Path', $Value, [Microsoft.Win32.RegistryValueKind]::ExpandString) }
    finally { $k.Close() }
    # Tell Explorer (and terminals started from it) that the environment changed: .NET
    # broadcasts WM_SETTINGCHANGE whenever it sets a user variable, so set and remove a
    # throw-away one instead of P/Invoking SendMessageTimeout.
    [Environment]::SetEnvironmentVariable('VPNCLI_ENV_REFRESH', '1', 'User')
    [Environment]::SetEnvironmentVariable('VPNCLI_ENV_REFRESH', $null, 'User')
}

function Get-PathEntries([string]$Raw) { return @($Raw -split ';' | Where-Object { $_.Trim() }) }

function Test-SameDir([string]$A, [string]$B) {
    $x = [Environment]::ExpandEnvironmentVariables($A).Trim().TrimEnd('\')
    return [string]::Equals($x, $B.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)
}

function Test-OnUserPath { return @(Get-PathEntries (Get-UserPath) | Where-Object { Test-SameDir $_ $Dir }).Count -gt 0 }

# -------------------------------------------------------- execution policy --

function Get-ScriptPolicy {
    # What a NEW PowerShell window will use. Get-ExecutionPolicy without -Scope would report
    # this installer's own "-ExecutionPolicy Bypass", so evaluate the persistent scopes in
    # PowerShell's precedence order and skip 'Process'.
    foreach ($scope in 'MachinePolicy', 'UserPolicy', 'CurrentUser', 'LocalMachine') {
        $p = [string](Get-ExecutionPolicy -Scope $scope)
        if ($p -ne 'Undefined') { return [pscustomobject]@{ Policy = $p; Scope = $scope } }
    }
    return [pscustomobject]@{ Policy = 'Restricted'; Scope = 'Windows default' }
}

# ------------------------------------------------------------------- misc --

function Test-StartedFromExplorer {
    # double-clicked install.cmd: explorer.exe -> cmd.exe -> this powershell.exe
    try {
        $me     = Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction Stop
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($me.ParentProcessId)" -ErrorAction Stop
        return (Get-Process -Id $parent.ParentProcessId -ErrorAction Stop).ProcessName -eq 'explorer'
    } catch { return $false }
}

# ---------------------------------------------------------------- install --

function Install-VpnCli {
    Say ''
    Write-Host '  vpn-cli installer' -ForegroundColor White
    Say ''
    if (-not (Test-Path -LiteralPath $script:Src)) { Fail "vpn-cli.ps1 not found next to the installer: $($script:Src)"; return 1 }

    $pol      = Get-ScriptPolicy
    $blocked  = $pol.Policy -notin $script:Allowed
    $byGpo    = $pol.Scope -in 'MachinePolicy', 'UserPolicy'
    $onPath   = $NoPath -or (Test-OnUserPath)
    $existing = Test-Path -LiteralPath (Join-Path $Dir 'vpn-cli.ps1')

    Row 'Source'  $script:Src
    Row 'SHA256'  (Get-FileHash -LiteralPath $script:Src -Algorithm SHA256).Hash
    Row 'Target'  ($Dir + $(if ($existing) { '   (existing install - will be updated)' } else { '' }))
    if (Test-Path -LiteralPath $script:Sccli) { Row 'Sophos' "sccli.exe found" }
    else { Row 'Sophos' 'sccli.exe NOT found - install Sophos Connect, vpn needs it' 'Yellow' }
    Row 'Scripts' ("PowerShell policy {0} ({1})" -f $pol.Policy, $pol.Scope) $(if ($blocked) { 'Yellow' } else { '' })

    if ($blocked -and $byGpo) {
        Say ''
        Fail "Group Policy blocks unsigned PowerShell scripts ($($pol.Policy)); vpn can't run on this PC."
        Dim 'Ask IT for an exception, or sign vpn-cli.ps1 with a code-signing certificate.'
        return 1
    }

    Say ''
    Say '  Planned changes:'
    Dim "copy vpn-cli.ps1 and create the 'vpn' command (vpn.ps1, vpn.cmd) in $Dir"
    if (-not $onPath) { Dim "add $Dir to your user PATH" }
    if ($blocked)     { Dim 'allow local PowerShell scripts for your user (asked separately)' }
    if (-not (Ask 'Proceed?' $true)) { Say '  Nothing changed.'; return 1 }

    $usePs1 = -not $blocked
    if ($blocked) {
        Say ''
        Dim "PowerShell runs no scripts for your user (policy $($pol.Policy)). vpn works best with:"
        Dim '    Set-ExecutionPolicy -Scope CurrentUser RemoteSigned'
        Dim 'Only your user is affected; scripts downloaded from the internet still need a signature.'
        Dim "Without it, 'vpn' starts a separate PowerShell with -ExecutionPolicy Bypass on every call:"
        Dim 'about 1 s slower, and that pattern may be flagged by endpoint protection.'
        if (Ask 'Allow local scripts for your user?' $true) {
            # Also reports that this process' Bypass still wins - expected, so the result is checked instead.
            try { Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop } catch { }
            if ([string](Get-ExecutionPolicy -Scope CurrentUser) -eq 'RemoteSigned') { Step 'Execution policy (your user): RemoteSigned'; $usePs1 = $true }
            else { Warn "Couldn't change the execution policy - using the cmd.exe entry point only." }
        }
    }

    try {
        if (-not (Test-Path -LiteralPath $Dir)) { [void](New-Item -ItemType Directory -Path $Dir -Force -ErrorAction Stop) }
        Copy-Item -LiteralPath $script:Src -Destination (Join-Path $Dir 'vpn-cli.ps1') -Force -ErrorAction Stop

        $bypass = if ($usePs1) { '' } else { ' -ExecutionPolicy Bypass' }
        Set-Content -LiteralPath (Join-Path $Dir 'vpn.cmd') -Encoding ASCII -ErrorAction Stop -Value @(
            '@echo off'
            'rem vpn for cmd.exe: runs vpn-cli.ps1 next to this file (created by install.ps1)'
            "powershell.exe -NoProfile -NoLogo$bypass -File `"%~dp0vpn-cli.ps1`" %*"
        )
        $shim = Join-Path $Dir 'vpn.ps1'
        if ($usePs1) {
            Set-Content -LiteralPath $shim -Encoding ASCII -ErrorAction Stop -Value @(
                '# vpn for PowerShell: runs vpn-cli.ps1 next to this file (created by install.ps1)'
                "& (Join-Path `$PSScriptRoot 'vpn-cli.ps1') @args"
                'exit $LASTEXITCODE'
            )
        } elseif (Test-Path -LiteralPath $shim) {
            Remove-Item -LiteralPath $shim -Force -ErrorAction Stop   # PowerShell would pick it over vpn.cmd and fail
        }
        # Files copied from a downloaded zip carry a "from the internet" mark that RemoteSigned refuses.
        foreach ($f in $script:Files) { $p = Join-Path $Dir $f; if (Test-Path -LiteralPath $p) { Unblock-File -LiteralPath $p -ErrorAction Stop } }
    } catch {
        Fail "Copying files failed: $($_.Exception.Message)"
        return 1
    }
    Step ("{0} in {1}" -f $(if ($existing) { 'Updated' } else { 'Installed' }), $Dir)

    if (-not $onPath) {
        $raw = Get-UserPath
        Set-UserPath $(if ($raw.Trim()) { $raw.TrimEnd(';') + ';' + $Dir } else { $Dir })
        Step 'Added to your user PATH'
    }

    # another 'vpn' earlier on PATH would win over this one
    foreach ($c in @(Get-Command vpn.ps1, vpn.cmd, vpn.bat, vpn.exe -All -ErrorAction SilentlyContinue)) {
        if ($c.Source -and -not (Test-SameDir (Split-Path $c.Source -Parent) $Dir)) {
            Warn "Another 'vpn' is on your PATH: $($c.Source) - remove it if it's an old copy."
        }
    }

    Say ''
    & { $ErrorActionPreference = 'Continue'; & (Join-Path $Dir 'vpn-cli.ps1') version } | Out-Host
    Say ''
    Step 'Done. Open a NEW terminal window or tab, then:'
    Dim 'vpn up      connect (asks for username, password and OTP)'
    Dim 'vpn help    all commands'
    return 0
}

# -------------------------------------------------------------- uninstall --

function Uninstall-VpnCli {
    Say ''
    Write-Host '  vpn-cli uninstaller' -ForegroundColor White
    Say ''
    $present = @($script:Files | ForEach-Object { Join-Path $Dir $_ } | Where-Object { Test-Path -LiteralPath $_ })
    $onPath  = -not $NoPath -and (Test-OnUserPath)
    if (-not $present.Count -and -not $onPath) { Say "  Nothing installed in $Dir."; return 0 }

    Say '  Planned changes:'
    foreach ($p in $present) { Dim "delete $p" }
    if ($onPath) { Dim "remove $Dir from your user PATH" }
    if (-not (Ask 'Uninstall?' $true)) { Say '  Nothing changed.'; return 1 }

    try {
        foreach ($p in $present) { Remove-Item -LiteralPath $p -Force -ErrorAction Stop }
        if ((Test-Path -LiteralPath $Dir) -and -not @(Get-ChildItem -LiteralPath $Dir -Force).Count) { Remove-Item -LiteralPath $Dir -Force -ErrorAction Stop }
    } catch { Fail "Deleting files failed: $($_.Exception.Message)"; return 1 }
    Step 'Files removed'
    if ($onPath) {
        Set-UserPath ((Get-PathEntries (Get-UserPath) | Where-Object { -not (Test-SameDir $_ $Dir) }) -join ';')
        Step 'Removed from your user PATH'
    }
    if (Test-Path -LiteralPath $script:CfgDir) {
        if (Ask "Also delete your vpn settings and saved password ($($script:CfgDir))?" $false) {
            Remove-Item -LiteralPath $script:CfgDir -Recurse -Force
            Step 'Settings deleted'
        } else { Dim "Kept $($script:CfgDir)" }
    }
    Dim 'PowerShell execution policy left as is (undo: Set-ExecutionPolicy -Scope CurrentUser Undefined)'
    return 0
}

# ------------------------------------------------------------------- main --

if ($MyInvocation.InvocationName -ne '.') {
    $rc = @(if ($Uninstall) { Uninstall-VpnCli } else { Install-VpnCli })
    $code = [int]($rc | Select-Object -Last 1)
    if (Test-StartedFromExplorer) { Say ''; Write-Host '  Press Enter to close ' -NoNewline; [void](Read-Host) }
    exit $code
}
