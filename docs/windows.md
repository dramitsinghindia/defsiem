# DefSIEM on Windows

The DefSIEM agent runs natively on Windows Server 2016+ and Windows 10/11 (x64). It reads the Windows
Event Log, monitors file integrity and reports host inventory, all over the same mutual-TLS channel as
Linux agents.

## What is collected

| Channel | Default filter | Used for |
|---|---|---|
| `Security` | all events | logons (4624/4625/4634/4647/4648/4672), process creation (4688), account and group changes (4720–4726, 4728/4732/4756, 4740), services and tasks (4697/4698), audit policy (4719), Kerberos/NTLM (4768/4769/4771/4776), log cleared (1102) |
| `System` | all events | service installs (7045), log cleared (104) |
| `Microsoft-Windows-PowerShell/Operational` | 4104 | script block logging |
| `Microsoft-Windows-Sysmon/Operational` | all events | process (1), network (3), file create (11), DNS (22). Skipped automatically if Sysmon is not installed |
| `Microsoft-Windows-Windows Defender/Operational` | 1116, 1117, 5001 | malware detections, real-time protection disabled |

Channels and event-ID filters are configured in `C:\ProgramData\DefSIEM\agent.yml`. Any channel visible
in Event Viewer can be added.

The agent ships the event XML exactly as Windows renders it. The **server** normalises it to ECS-style
fields (`user.name`, `source.ip`, `process.command_line`, `winlog.logon.type`,
`winlog.logon.failure.reason`, …), so decoders and rules are updated centrally without redeploying
agents.

**Delivery guarantees.** Each channel keeps its own `EventRecordID` bookmark. Events are written to the
on-disk spool *before* the bookmark advances, so a crash or reboot can repeat an event but never lose
one. If a channel is recreated (record IDs restart), the bookmark resets automatically. On first start
the agent begins at the end of each log; set `start: beginning` to back-fill existing events.

## Detection content

23 Windows rules ship in the default rule pack (`DS-WIN-*`):

| Area | Rules |
|---|---|
| Authentication | logon failure; brute force; password spraying (distinct accounts); success after brute force; account lockout; RDP from outside the closed network; Kerberoasting (RC4 service tickets for many SPNs) |
| Accounts | added to a privileged group (Administrators, Domain/Enterprise/Schema Admins, Backup/Account/Server Operators, Remote Desktop Users, DnsAdmins…); account created; deleted; password reset by another account |
| Defense evasion | Security/System log cleared; audit policy changed; Defender real-time protection disabled |
| Persistence | service installed; service with a shell command or a user-writable path (PsExec-style); scheduled task created |
| Execution | suspicious PowerShell (encoded commands, download cradles, AMSI bypass, offensive frameworks); credential dumping (LSASS/comsvcs, SAM/NTDS extraction, Mimikatz); Office spawning shells; LOLBin download/execute; shadow copy and backup destruction (ransomware precursor) |
| Malware | Defender detection |

The cross-platform rules also apply to Windows data. Sysmon DNS queries and network connections
feed the threat-intel rules (`DS-TI-*`), and the agent-stopped rule (`DS-SYS-8001`) covers Windows
service stops.

### Recommended audit policy

Windows logs only what its audit policy enables. Apply at least the following, through GPO or
`auditpol` (GUIDs work on every language edition):

```powershell
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable  # Logon
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable                  # Process Creation
auditpol /set /subcategory:"{0CCE9235-69AE-11D9-BED3-505054503030}" /success:enable                  # User Account Management
auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable                  # Security Group Management
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable                  # Other Object Access (scheduled tasks)
auditpol /set /subcategory:"{0CCE922F-69AE-11D9-BED3-505054503030}" /success:enable                  # Audit Policy Change
# Command lines in 4688:
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
# PowerShell script block logging (4104):
reg add HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

On domain controllers, also enable Kerberos Authentication Service, Kerberos Service Ticket
Operations and Credential Validation. Installing Sysmon adds DNS and network visibility.

## Installing (offline)

The agent ships as one self-contained zip, `defsiem-agent-<version>-windows-amd64.zip`. It includes
an embedded CPython runtime, so **nothing needs to be installed on the endpoint first**.

```powershell
# On the endpoint, in an elevated PowerShell:
Expand-Archive defsiem-agent-1.2.0-windows-amd64.zip -DestinationPath C:\Temp
cd C:\Temp\defsiem-agent-1.2.0-windows-amd64
.\install.ps1 -Server siem.corp.local -CaCert \\fileserver\defsiem\ca.pem -TokenFile .\token.txt
```

`install.ps1` does the following:

1. Verifies every file against the package `SHA256SUMS`.
2. Installs to `C:\Program Files\DefSIEM` and writes `C:\ProgramData\DefSIEM\agent.yml` (an existing
   file is never overwritten).
3. Restricts `C:\ProgramData\DefSIEM` to SYSTEM, Administrators and the service account.
4. Registers the `DefSIEMAgent` service (delayed auto-start, restart on failure). It runs as the
   **virtual account `NT SERVICE\DefSIEMAgent`**, not LocalSystem, and is added to the built-in
   *Event Log Readers* group (SID S-1-5-32-573) so it can read the Security log. Use
   `-ServiceAccount LocalSystem` only if a policy forbids virtual accounts.
5. Starts the service. On first start the agent creates its key pair locally, enrolls with the one-time
   token, and then **deletes the token file**.

`-Server` must match a name or address in the server certificate's SANs (`tls.server_sans` in
`server.yml`).

Upgrade by running a newer package's `install.ps1`; configuration and state are kept. Remove with
`install.ps1 -Uninstall`, and add `-Purge` to also delete configuration and state.

### Mass deployment

Use your software-distribution tool (SCCM/MECM, Intune for disconnected environments, a GPO startup
script) to run `install.ps1` with a multi-use, time-limited token:

```bash
defsiem server token -c /etc/defsiem/server.yml --uses 500 --ttl-hours 72 --description "wave-1 workstations"
```

## Operating

| Task | How |
|---|---|
| Service status | `Get-Service DefSIEMAgent` |
| Agent log | `C:\ProgramData\DefSIEM\agent\agent.log` (JSON lines, rotated at 10 MB × 5) |
| Spool, bookmarks, identity | `C:\ProgramData\DefSIEM\agent\` |
| Foreground debugging | stop the service, then `& "C:\Program Files\DefSIEM\python\python.exe" -m defsiem --log-level debug agent run -c C:\ProgramData\DefSIEM\agent.yml` |
| Re-enroll | revoke the old ID on the server, stop the service, delete `identity.json`, `agent.pem` and `agent-key.pem` from the state directory, put a new `enrollment.token` in `C:\ProgramData\DefSIEM`, start the service |

## Build and verification

`packaging/windows/build.ps1` builds the zip on a Windows build host. It adds the official embeddable
CPython, installs DefSIEM from binary wheels only, and smoke-tests the packaged runtime and the Event Log
binding before archiving.

Every CI run and every release verifies the package on Windows Server 2022 (`tests/windows/e2e.ps1`):

1. Starts a DefSIEM server.
2. Installs the packaged agent as a service.
3. Checks that it enrolled under the virtual account and that the token was consumed.
4. Generates real failed network logons (4625) and a malicious-looking service install (7045).
5. Asserts that DS-WIN-1001, DS-WIN-1002, DS-WIN-4001 and DS-WIN-4003 fire.
6. Stops the service and asserts DS-SYS-8001.
