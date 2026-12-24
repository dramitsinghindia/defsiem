<#
.SYNOPSIS
  Installs (or removes) the DefSIEM agent as a Windows service. Works fully offline.
.DESCRIPTION
  - verifies the package against SHA256SUMS
  - installs to C:\Program Files\DefSIEM (embedded Python; nothing else required)
  - configuration and state in C:\ProgramData\DefSIEM with a restrictive ACL
  - service "DefSIEMAgent" runs as the virtual account NT SERVICE\DefSIEMAgent (not LocalSystem),
    which is added to the built-in "Event Log Readers" group (SID S-1-5-32-573) so it can read
    the Security log, plus automatic restart on failure
  - the enrollment token is consumed on first start and then deleted
.EXAMPLE
  .\install.ps1 -Server siem.corp.local -CaCert .\ca.pem -TokenFile .\token.txt
.EXAMPLE
  .\install.ps1 -Uninstall [-Purge]
#>
[CmdletBinding(DefaultParameterSetName = "Install")]
param(
    [Parameter(ParameterSetName = "Install", Mandatory = $true)][string]$Server,
    [Parameter(ParameterSetName = "Install", Mandatory = $true)][string]$CaCert,
    [Parameter(ParameterSetName = "Install")][string]$TokenFile,
    [Parameter(ParameterSetName = "Install")][ValidateSet("VirtualAccount", "LocalSystem")][string]$ServiceAccount = "VirtualAccount",
    [string]$InstallDir = "$env:ProgramFiles\DefSIEM",
    [Parameter(ParameterSetName = "Uninstall", Mandatory = $true)][switch]$Uninstall,
    [Parameter(ParameterSetName = "Uninstall")][switch]$Purge
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "DefSIEMAgent"
$VirtualAccount = "NT SERVICE\$ServiceName"
$DataDir = Join-Path $env:ProgramData "DefSIEM"
$Here = $PSScriptRoot

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as Administrator." }

function Stop-AgentService {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne "Stopped") { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus("Stopped", "00:00:30") }
        return $true
    }
    return $false
}

if ($Uninstall) {
    if (Stop-AgentService) { & sc.exe delete $ServiceName | Out-Null }
    if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
    if ($Purge -and (Test-Path $DataDir)) { Remove-Item -Recurse -Force $DataDir }
    Write-Host "DefSIEM agent removed$(if (-not $Purge) { ' (configuration and state kept in ' + $DataDir + ')' })."
    return
}

# --- 1. integrity ---------------------------------------------------------------
Write-Host "==> Verifying package integrity"
foreach ($line in Get-Content (Join-Path $Here "SHA256SUMS")) {
    $hash, $rel = $line -split "  ", 2
    $path = Join-Path $Here ($rel -replace "/", "\")
    if (-not (Test-Path -LiteralPath $path)) { throw "missing file: $rel" }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower() -ne $hash) { throw "checksum mismatch: $rel" }
}
if (-not (Test-Path $CaCert)) { throw "CA certificate not found: $CaCert" }

# --- 2. binaries ------------------------------------------------------------------
Write-Host "==> Installing to $InstallDir"
$existing = Stop-AgentService
if (Test-Path "$InstallDir\python") { Remove-Item -Recurse -Force "$InstallDir\python" }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Recurse -Force "$Here\python" "$InstallDir\python"
Copy-Item -Force "$Here\LICENSE.txt", "$Here\install.ps1" $InstallDir
$python = "$InstallDir\python\python.exe"
& $python -m defsiem --version
if ($LASTEXITCODE -ne 0) { throw "installed runtime failed to start" }

# --- 3. configuration, state and ACLs --------------------------------------------------
New-Item -ItemType Directory -Force -Path "$DataDir\agent" | Out-Null
$config = Join-Path $DataDir "agent.yml"
if (-not (Test-Path $config)) {
    (Get-Content "$Here\agent.yml" -Raw).Replace("__SERVER__", $Server) | Set-Content -Encoding utf8 -Path $config
    Write-Host "==> Wrote $config"
} else {
    Write-Host "==> Keeping existing $config"
}
Copy-Item -Force $CaCert (Join-Path $DataDir "ca.pem")
if ($TokenFile) { Copy-Item -Force $TokenFile (Join-Path $DataDir "enrollment.token") }

$account = if ($ServiceAccount -eq "LocalSystem") { "NT AUTHORITY\SYSTEM" } else { $VirtualAccount }

# Create the service first so the virtual account exists before it is used in ACLs / groups.
$bin = "`"$python`" -m defsiem agent service-run -c `"$config`""
if ($existing) {
    & sc.exe config $ServiceName binPath= $bin start= delayed-auto | Out-Null
} else {
    & sc.exe create $ServiceName binPath= $bin start= delayed-auto DisplayName= "DefSIEM Agent" | Out-Null
}
if ($LASTEXITCODE -ne 0) { throw "sc.exe create/config failed ($LASTEXITCODE)" }
if ($ServiceAccount -eq "VirtualAccount") {
    & sc.exe config $ServiceName obj= $VirtualAccount | Out-Null
    & sc.exe sidtype $ServiceName unrestricted | Out-Null
} else {
    & sc.exe config $ServiceName obj= LocalSystem | Out-Null
}
& sc.exe description $ServiceName "DefSIEM endpoint agent: Windows Event Log, file integrity and inventory collection" | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/60000 | Out-Null
& sc.exe failureflag $ServiceName 1 | Out-Null

# ProgramData\DefSIEM: SYSTEM + Administrators full; service account read; its state dir modify.
& icacls $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${account}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $DataDir ($LASTEXITCODE)" }
# Additive grants (/grant, not /grant:r, so the inherited read ACE above is kept):
& icacls "$DataDir\agent" /grant "${account}:(OI)(CI)M" | Out-Null       # spool, identity, logs
& icacls $DataDir /grant "${account}:(DC)" | Out-Null                       # delete the one-time token
if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE)" }

if ($ServiceAccount -eq "VirtualAccount") {
    # Event Log Readers (S-1-5-32-573) grants read access to the Security log.
    $group = (New-Object Security.Principal.SecurityIdentifier("S-1-5-32-573")).Translate([Security.Principal.NTAccount]).Value.Split("\")[-1]
    & net.exe localgroup "$group" "$VirtualAccount" /add 2>&1 | Out-Null
    $members = & net.exe localgroup "$group"
    if (-not ($members -match [regex]::Escape($ServiceName))) { throw "could not add $VirtualAccount to '$group'" }
}

# --- 4. start --------------------------------------------------------------------------
Start-Service -Name $ServiceName
(Get-Service -Name $ServiceName).WaitForStatus("Running", "00:00:30")
Write-Host "==> DefSIEM agent is running as $account. Logs: $DataDir\agent\agent.log"
