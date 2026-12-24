<#
.SYNOPSIS
  Windows end-to-end test (CI): packaged agent as a service -> DefSIEM server -> detections.
.DESCRIPTION
  1. starts a DefSIEM server (runner Python) on 127.0.0.1
  2. installs the packaged agent zip with install.ps1 (virtual service account, Event Log Readers)
  3. waits for the agent to enroll and connect over mTLS
  4. generates real Security events (failed network logons) and a System 7045 service install
  5. asserts DS-WIN-1001 / DS-WIN-1002 / DS-WIN-4001 / DS-WIN-4003, then stops the service and
     asserts DS-SYS-8001 (agent stopped)
  Failures print the agent and server logs as workflow annotations.
#>
param([Parameter(Mandatory = $true)][string]$Package)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$work = Join-Path $env:RUNNER_TEMP "defsiem-e2e"
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$cfg = Join-Path $work "server.yml"
$data = (Join-Path $work "server").Replace("\", "/")
@"
site: dc
data_dir: '$data'
listen: {agents: '127.0.0.1:1514', enrollment: '127.0.0.1:1515', api: '127.0.0.1:8443', syslog_udp: '', syslog_tcp: ''}
tls: {server_sans: [localhost, 127.0.0.1]}
outputs: {file: {enabled: true, alerts_path: '$data/alerts.json', write_events: false}}
"@ | Set-Content -Encoding utf8 -Path $cfg

function Show-Diagnostics {
    try {
        $n4625 = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625 } -MaxEvents 50 -ErrorAction SilentlyContinue).Count
        $n7045 = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 7045 } -MaxEvents 50 -ErrorAction SilentlyContinue).Count
        $agents = (& python -m defsiem server agents -c $cfg --json 2>$null) -join " "
        $alerts = (& python -m defsiem server alerts -c $cfg --limit 30 2>$null) -join "%0A"
        Write-Host "::error title=state::4625 in Security log: $n4625, 7045 in System log: $n7045%0Aagents: $agents%0Aalerts:%0A$alerts"
    } catch { Write-Host "::error title=state::diagnostics failed: $_" }
    foreach ($f in @("$work\server.err", "$env:ProgramData\DefSIEM\agent\agent.log")) {
        if (Test-Path $f) {
            $tail = (Get-Content $f -Tail 40) -join "%0A"
            Write-Host "::error title=$(Split-Path $f -Leaf)::$tail"
        }
    }
    Get-Service DefSIEMAgent -ErrorAction SilentlyContinue | Format-List * | Out-String | Write-Host
}

function Invoke-Defsiem([string[]]$CliArgs) {
    $out = & python -m defsiem @CliArgs 2>$null
    if ($LASTEXITCODE -ne 0) { throw "defsiem $($CliArgs -join ' ') failed" }
    return ($out -join "`n")
}

function Wait-Until([scriptblock]$Condition, [string]$What, [int]$Seconds = 120) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $Condition) { Write-Host "ok: $What"; return }
        Start-Sleep -Seconds 2
    }
    Show-Diagnostics
    throw "timed out waiting for: $What"
}

function Get-AlertCount([string]$Rule) {
    $json = Invoke-Defsiem @("server", "alerts", "-c", $cfg, "--rule", $Rule, "--json") | ConvertFrom-Json
    return [int]$json.total
}

$server = $null
try {
    # 1. server --------------------------------------------------------------------
    $env:DEFSIEM_ADMIN_PASSWORD = "Ci-Windows-Passw0rd!"
    $server = Start-Process -FilePath python -ArgumentList @("-m", "defsiem", "server", "run", "-c", $cfg) `
        -RedirectStandardError "$work\server.err" -RedirectStandardOutput "$work\server.out" -PassThru -NoNewWindow
    Wait-Until { (Test-NetConnection 127.0.0.1 -Port 1514 -WarningAction SilentlyContinue).TcpTestSucceeded } "server listening on 1514"
    $token = (Invoke-Defsiem @("server", "token", "-c", $cfg, "--uses", "3")).Trim()
    $token | Set-Content -Encoding ascii -NoNewline -Path "$work\token.txt"

    # 2. agent package -------------------------------------------------------------------
    Expand-Archive -Path $Package -DestinationPath "$work\pkg" -Force
    $pkgDir = (Get-ChildItem "$work\pkg" -Directory | Select-Object -First 1).FullName
    & "$pkgDir\install.ps1" -Server 127.0.0.1 -CaCert "$data\pki\ca.pem" -TokenFile "$work\token.txt"

    # 3. enrollment + mTLS session ------------------------------------------------------------
    Wait-Until {
        $agents = Invoke-Defsiem @("server", "agents", "-c", $cfg, "--json") | ConvertFrom-Json
        @($agents | Where-Object { $_.connected -eq 1 -and $_.status -eq "active" }).Count -ge 1
    } "agent enrolled and connected"
    if (Test-Path "$env:ProgramData\DefSIEM\enrollment.token") { throw "one-time enrollment token was not removed" }
    $svc = Get-CimInstance Win32_Service -Filter "Name='DefSIEMAgent'"
    if ($svc.StartName -ne "NT SERVICE\DefSIEMAgent") { throw "service runs as $($svc.StartName), expected the virtual account" }
    Start-Sleep -Seconds 5   # let the Event Log bookmarks settle at the current end of each channel

    # 4. real security activity --------------------------------------------------------------
    & auditpol.exe /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
    foreach ($i in 1..12) {
        & net.exe use "\\127.0.0.1\IPC$" "/user:defsiemqa$i" "Wrong-Passw0rd-$i" 2>&1 | Out-Null
    }
    & sc.exe create defsiemqa binPath= "cmd.exe /c echo defsiem-e2e" start= demand | Out-Null
    & sc.exe delete defsiemqa | Out-Null

    Wait-Until { (Get-AlertCount "DS-WIN-1001") -ge 1 } "DS-WIN-1001 Windows logon failure"
    Wait-Until { (Get-AlertCount "DS-WIN-1002") -ge 1 } "DS-WIN-1002 Windows brute force"
    Wait-Until { (Get-AlertCount "DS-WIN-4001") -ge 1 } "DS-WIN-4001 service installed"
    Wait-Until { (Get-AlertCount "DS-WIN-4003") -ge 1 } "DS-WIN-4003 suspicious service"

    # 5. graceful stop is reported -------------------------------------------------------------
    Stop-Service DefSIEMAgent
    (Get-Service DefSIEMAgent).WaitForStatus("Stopped", "00:00:30")
    Wait-Until { (Get-AlertCount "DS-SYS-8001") -ge 1 } "DS-SYS-8001 agent stopped"

    $summary = (Invoke-Defsiem @("server", "alerts", "-c", $cfg, "--limit", "40")) -replace "`r?`n", "%0A"
    Write-Host "::notice title=Windows E2E passed - alerts raised by DefSIEM::$summary"
}
catch {
    Write-Host "::error title=E2E failure::$($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
    Show-Diagnostics
    throw
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
}
