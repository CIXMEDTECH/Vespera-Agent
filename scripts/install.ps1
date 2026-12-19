# Vespera agent installer / upgrader / uninstaller for Windows (10 / Server 2016 or newer).
# Run in an elevated PowerShell:
#
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/CIXMEDTECH/Vespera-Agent/main/scripts/install.ps1))) `
#     -Endpoint https://status.example.com -Token <token>
#
# Options:
#   -Version <tag>      install a specific release, e.g. v0.1.0 (default: the latest release)
#   -Mirror <prefix>    GitHub download proxy prefix, e.g. https://ghfast.top/
#   -AgentArgs '<args>' extra agent flags, e.g. '--disable-auto-update --interval 2'
#   -Uninstall          stop and remove the agent (service, binary, config, state, logs)
#
# The agent runs as the "vespera-agent" service (LocalSystem). Settings go to
# %ProgramData%\vespera-agent\agent.env, readable only by SYSTEM and Administrators;
# logs to agent.log in the same folder.
param(
    [string]$Endpoint = "",
    [string]$Token = "",
    [string]$Version = "",
    [string]$Mirror = "",
    [string]$AgentArgs = "",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
# Invoke-WebRequest is very slow with its progress bar on Windows PowerShell 5.1.
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = "CIXMEDTECH/Vespera-Agent"
$Name = "vespera-agent"
$InstallDir = Join-Path $env:ProgramFiles "Vespera Agent"
$StateDir = Join-Path $env:ProgramData $Name
$EnvFile = Join-Path $StateDir "agent.env"
$LogFile = Join-Path $StateDir "agent.log"
$Exe = Join-Path $InstallDir "$Name.exe"
$ServiceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"

function Info([string]$m) { Write-Host "==> $m" -ForegroundColor Green }
function Warn([string]$m) { Write-Host "warning: $m" -ForegroundColor Yellow }
function Die([string]$m) { Write-Host "error: $m" -ForegroundColor Red; exit 1 }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Die "please run in an elevated PowerShell (Run as administrator)"
}

function Stop-Agent {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped") {
        Stop-Service -Name $Name -Force
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
}

if ($Uninstall) {
    Info "Uninstalling $Name"
    Stop-Agent
    if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
        & sc.exe delete $Name | Out-Null
    }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $InstallDir, $StateDir
    Info "Done."
    exit 0
}

# Keep endpoint, token and agent flags from a previous install when upgrading without them.
$KeepArgs = -not $PSBoundParameters.ContainsKey("AgentArgs")
if (Test-Path $EnvFile) {
    foreach ($line in Get-Content $EnvFile) {
        if ($line -match '^\s*([A-Z_]+)\s*=\s*"?(.*?)"?\s*$') {
            switch ($Matches[1]) {
                "VESPERA_ENDPOINT" { if (-not $Endpoint) { $Endpoint = $Matches[2] } }
                "VESPERA_TOKEN" { if (-not $Token) { $Token = $Matches[2] } }
                "VESPERA_ARGS" { if ($KeepArgs) { $AgentArgs = $Matches[2] } }
            }
        }
    }
}
if (-not $Endpoint) { Die "missing -Endpoint <panel URL>" }
if (-not $Token) { Die "missing -Token <token>" }
if ($AgentArgs -match '"') { Die "-AgentArgs must not contain double quotes" }

switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { $Arch = "amd64" }
    # Windows 11 on ARM runs x64 binaries under emulation.
    "ARM64" { $Arch = "amd64"; Warn "no native ARM64 build yet, installing the x64 one (runs under emulation)" }
    default { Die "unsupported architecture: $env:PROCESSOR_ARCHITECTURE" }
}

if ($Mirror -and -not $Mirror.EndsWith("/")) { $Mirror = "$Mirror/" }

if (-not $Version) {
    Info "Looking up the latest release"
    try {
        $Version = (Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$Repo/releases/latest").tag_name
    } catch {
        Die "could not query GitHub releases; pass -Version <tag>"
    }
}
if (-not $Version.StartsWith("v")) { $Version = "v$Version" }

$Base = "${Mirror}https://github.com/$Repo/releases/download/$Version"
$Asset = "$Name-windows-$Arch.exe"
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("vespera-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null

try {
    Info "Downloading $Asset $Version"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Asset" -OutFile (Join-Path $Tmp $Asset)
    } catch {
        Die "download failed: $Base/$Asset ($($_.Exception.Message)). Releases before Windows support have no $Asset."
    }
    $Sums = Join-Path $Tmp "SHA256SUMS"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$Base/SHA256SUMS" -OutFile $Sums
    } catch {
        $Sums = $null
        Warn "SHA256SUMS not available, skipping checksum verification"
    }
    if ($Sums) {
        $line = Get-Content $Sums | Where-Object { $_ -match "\s\*?$([regex]::Escape($Asset))$" } | Select-Object -First 1
        if (-not $line) { Die "SHA256SUMS has no entry for $Asset" }
        $expected = ($line -split '\s+')[0]
        $actual = (Get-FileHash -Algorithm SHA256 (Join-Path $Tmp $Asset)).Hash
        if ($actual -ne $expected) { Die "checksum mismatch for $Asset" }
        Info "Checksum verified"
    }

    Stop-Agent
    New-Item -ItemType Directory -Force -Path $InstallDir, $StateDir | Out-Null
    Copy-Item -Force (Join-Path $Tmp $Asset) $Exe
    Remove-Item -Force -ErrorAction SilentlyContinue "$Exe.old"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Tmp
}

# Only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) may read the
# state folder: it holds the token. SIDs, so this works in any language.
& icacls.exe $StateDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { Die "cannot restrict access to $StateDir" }

# UTF-8 without a byte order mark.
[IO.File]::WriteAllLines($EnvFile, [string[]]@(
    "VESPERA_ENDPOINT=`"$Endpoint`"",
    "VESPERA_TOKEN=`"$Token`"",
    "VESPERA_STATE_DIR=`"$StateDir`"",
    "VESPERA_ARGS=`"$AgentArgs`""
))

$BinPath = "`"$Exe`" --service"
if ($AgentArgs) { $BinPath = "$BinPath $AgentArgs" }
if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
    Set-ItemProperty -Path $ServiceKey -Name ImagePath -Value $BinPath
} else {
    New-Service -Name $Name -BinaryPathName $BinPath -DisplayName "Vespera Agent" `
        -Description "Vespera monitoring agent" -StartupType Automatic | Out-Null
}
# Start once the network is up; restart after a crash or a self-update exit.
& sc.exe config $Name start= delayed-auto | Out-Null
& sc.exe failure $Name reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null
& sc.exe failureflag $Name 1 | Out-Null

Start-Service -Name $Name
Start-Sleep -Seconds 3
if ((Get-Service -Name $Name).Status -ne "Running") {
    if (Test-Path $LogFile) { Get-Content $LogFile -Tail 20 }
    Die "service failed to start"
}
Info "Installed $Name $Version. Logs: $LogFile"
