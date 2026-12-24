"""Windows Event Log decoder: rendered event XML -> normalised DefSIEM event.

The agent ships the XML exactly as rendered by the Windows Event Log API
(``EvtRender(EvtRenderEventXml)``). All interpretation happens server-side so
detection content can evolve without redeploying agents.

Covered (ECS-style mapping, everything else keeps ``winlog.*`` fields):
  Security   4624 4625 4634 4647 4648 4672 4688 4697 4698 4719 4720 4722 4723 4724
             4725 4726 4728 4732 4740 4756 4768 4769 4771 4776 1102
  System     7045 (service installed), 104 (log cleared)
  Sysmon     1 (process), 3 (network), 11 (file create), 22 (DNS)
  PowerShell 4104 (script block)
  Defender   1116 1117 (malware), 5001 (real-time protection disabled)
"""
from __future__ import annotations

import datetime as _dt
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, Optional

from ..schema import Event, get_field, iso_ts, set_field

MAX_XML = 1024 * 1024

LOGON_TYPES = {
    "2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
    "8": "network_cleartext", "9": "new_credentials", "10": "remote_interactive", "11": "cached_interactive",
}
# NTSTATUS codes seen in 4625/4771/4776
FAILURE_REASONS = {
    "0xc0000064": "unknown_user", "0xc000006a": "bad_password", "0xc000006d": "bad_credentials",
    "0xc000006f": "outside_logon_hours", "0xc0000070": "workstation_restriction",
    "0xc0000071": "password_expired", "0xc0000072": "account_disabled", "0xc0000193": "account_expired",
    "0xc0000224": "password_must_change", "0xc0000234": "account_locked", "0xc0000133": "clock_skew",
    "0x18": "bad_password", "0x6": "unknown_user", "0x12": "account_disabled",
}
_EMPTY = {"", "-", "%%1793", "S-1-0-0", "NULL SID"}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _clean(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    value = value.strip()
    return None if value in _EMPTY else value


def _ts(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    # SystemTime has 7 fractional digits ("2026-12-24T07:00:01.1234567Z"); Python accepts 6.
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", text)
    if not m:
        return None
    try:
        ts = _dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc)
        if m.group(2):
            ts = ts.replace(microsecond=int(m.group(2)[:6].ljust(6, "0")))
    except (ValueError, OverflowError):
        return None
    return iso_ts(ts)


def _basename(path: Optional[str]) -> Optional[str]:
    return path.replace("/", "\\").rsplit("\\", 1)[-1] if path else None


def _cn(dn: Optional[str]) -> Optional[str]:
    """'CN=bob smith,OU=Users,DC=corp' -> 'bob smith'."""
    if not dn:
        return None
    m = re.match(r"^CN=((?:\\,|[^,])+)", dn, re.I)
    return m.group(1).replace("\\,", ",") if m else dn


def _hashes(value: Optional[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in (value or "").split(","):
        k, sep, v = part.partition("=")
        if sep and k.strip().lower() in ("md5", "sha1", "sha256"):
            out[k.strip().lower()] = v.strip().lower()
    return out


def parse_xml(xml: str) -> Dict[str, Any]:
    """Return {system: {...}, data: {...}, data_list: [...]} from one <Event>."""
    if len(xml) > MAX_XML:
        raise ValueError("event XML too large")
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("DTDs are not allowed in event XML")
    root = ET.fromstring(xml)
    if _local(root.tag) != "Event":
        raise ValueError("not a Windows <Event> document")
    system: Dict[str, Any] = {}
    data: Dict[str, str] = {}
    data_list = []
    for section in root:
        name = _local(section.tag)
        if name == "System":
            for el in section:
                tag = _local(el.tag)
                if tag == "Provider":
                    system["provider"] = el.get("Name")
                elif tag == "TimeCreated":
                    system["time"] = el.get("SystemTime")
                elif tag == "Execution":
                    system["pid"] = el.get("ProcessID")
                    system["tid"] = el.get("ThreadID")
                elif tag == "Security":
                    system["user_sid"] = el.get("UserID")
                elif tag == "EventID":
                    system["event_id"] = (el.text or "").strip()
                else:
                    system[tag.lower()] = (el.text or "").strip()
        elif name == "EventData":
            for el in section:
                if _local(el.tag) != "Data":
                    continue
                key, val = el.get("Name"), (el.text or "")
                if key:
                    data[key] = val
                elif val.strip():
                    data_list.append(val.strip())
        elif name == "UserData":
            for wrapper in section:          # e.g. <LogFileCleared>
                for el in wrapper:
                    data[_local(el.tag)] = el.text or ""
    return {"system": system, "data": data, "data_list": data_list}


def _apply(ev: Event, fields: Dict[str, Any]) -> None:
    for key, val in fields.items():
        if val is not None and val != "":
            set_field(ev, key, val)


def decode(xml: str, ev: Event) -> bool:
    """Populate ``ev`` from rendered event XML. Returns False if ``xml`` is not an event."""
    try:
        parsed = parse_xml(xml)
    except (ET.ParseError, ValueError):
        return False
    s, d = parsed["system"], parsed["data"]
    eid = s.get("event_id", "")
    channel = s.get("channel", "")
    provider = s.get("provider", "") or ""
    ts = _ts(s.get("time"))
    if ts:
        ev["@timestamp"] = ts
    ev["event"].update({"module": "windows", "code": eid,
                        "dataset": "windows." + re.sub(r"[^a-z0-9]+", "_", channel.lower()).strip("_")})
    winlog: Dict[str, Any] = {"channel": channel, "provider_name": provider, "event_id": eid,
                              "record_id": s.get("eventrecordid"), "computer_name": s.get("computer"),
                              "level": s.get("level"), "task": s.get("task"), "keywords": s.get("keywords"),
                              "process": {"pid": s.get("pid"), "thread": {"id": s.get("tid")}},
                              "user": {"identifier": s.get("user_sid")}}
    if d:
        winlog["event_data"] = d
    if parsed["data_list"]:
        winlog["event_data_list"] = parsed["data_list"]
        ev["message"] = " ".join(parsed["data_list"])[:4096]
    ev["winlog"] = winlog
    _apply(ev, {"host.hostname": s.get("computer")})

    def g(name: str) -> Optional[str]:
        return _clean(d.get(name))

    fields: Dict[str, Any] = {}
    sysmon = provider == "Microsoft-Windows-Sysmon"
    defender = provider == "Microsoft-Windows-Windows Defender"
    powershell = provider == "Microsoft-Windows-PowerShell"

    if sysmon:
        ev["event"]["module"] = "sysmon"
        if eid == "1":
            h = _hashes(d.get("Hashes"))
            fields = {"event.category": "process", "event.action": "process_created",
                      "process.executable": g("Image"), "process.name": _basename(g("Image")),
                      "process.command_line": g("CommandLine"), "process.pid": g("ProcessId"),
                      "process.parent.executable": g("ParentImage"), "process.parent.name": _basename(g("ParentImage")),
                      "process.parent.command_line": g("ParentCommandLine"), "user.name": g("User"),
                      "file.hash.sha256": h.get("sha256"), "file.hash.sha1": h.get("sha1"),
                      "file.hash.md5": h.get("md5"), "file.path": g("Image")}
        elif eid == "3":
            fields = {"event.category": "network", "event.action": "connection",
                      "process.executable": g("Image"), "process.name": _basename(g("Image")),
                      "source.ip": g("SourceIp"), "source.port": g("SourcePort"),
                      "destination.ip": g("DestinationIp"), "destination.port": g("DestinationPort"),
                      "destination.domain": g("DestinationHostname"), "network.transport": g("Protocol"),
                      "user.name": g("User")}
        elif eid == "11":
            fields = {"event.category": "file", "event.action": "file_created", "file.path": g("TargetFilename"),
                      "process.executable": g("Image"), "process.name": _basename(g("Image"))}
        elif eid == "22":
            fields = {"event.category": "network", "event.action": "dns_query", "dns.question.name": g("QueryName"),
                      "process.executable": g("Image"), "process.name": _basename(g("Image"))}
    elif powershell and eid == "4104":
        ev["event"]["module"] = "powershell"
        fields = {"event.category": "process", "event.action": "script_block",
                  "powershell.script_block_text": (d.get("ScriptBlockText") or "")[:65536],
                  "powershell.script_block_id": g("ScriptBlockId"), "file.path": g("Path")}
    elif defender:
        ev["event"]["module"] = "defender"
        if eid in ("1116", "1117"):
            fields = {"event.category": "malware", "event.action": "malware_detected" if eid == "1116" else "malware_action",
                      "threat.name": g("Threat Name"), "file.path": g("Path"), "user.name": g("Detection User"),
                      "event.outcome": "success" if eid == "1117" else None}
        elif eid == "5001":
            fields = {"event.category": "configuration", "event.action": "realtime_protection_disabled"}
    elif channel == "System" and eid == "7045":
        fields = {"event.category": "configuration", "event.action": "service_installed",
                  "service.name": g("ServiceName"), "service.file": g("ImagePath"),
                  "service.start_type": g("StartType"), "user.name": g("AccountName")}
    elif channel == "System" and eid == "104" and provider == "Microsoft-Windows-Eventlog":
        fields = {"event.category": "configuration", "event.action": "log_cleared",
                  "user.name": g("SubjectUserName"), "winlog.cleared_channel": g("Channel")}
    elif channel == "Security":
        fields = _security(eid, g, d)

    if fields:
        _apply(ev, fields)
        for key in ("source.port", "destination.port", "process.pid"):
            val = get_field(ev, key)
            if isinstance(val, str) and val.isdigit():
                set_field(ev, key, int(val))
    return True


def _security(eid: str, g, d: Dict[str, str]) -> Dict[str, Any]:
    subject = {"user.name": g("SubjectUserName"), "user.domain": g("SubjectDomainName")}
    if eid in ("4624", "4625"):
        logon_type = g("LogonType")
        status = (g("SubStatus") if g("SubStatus") not in (None, "0x0") else g("Status")) or ""
        out = {
            "event.category": "authentication",
            "event.action": "logged_in" if eid == "4624" else "logon_failed",
            "event.outcome": "success" if eid == "4624" else "failure",
            "user.name": g("TargetUserName"), "user.domain": g("TargetDomainName"),
            "source.ip": g("IpAddress"),
            "source.port": g("IpPort") if g("IpPort") != "0" else None,
            "source.domain": g("WorkstationName"),
            "winlog.logon.type": LOGON_TYPES.get(logon_type or "", logon_type),
            "winlog.logon.id": g("TargetLogonId"), "auth.method": g("AuthenticationPackageName"),
            "process.executable": g("ProcessName"),
        }
        if eid == "4625":
            out["winlog.logon.failure.status"] = status.lower() or None
            out["winlog.logon.failure.reason"] = FAILURE_REASONS.get(status.lower())
            out["user.invalid"] = True if status.lower() == "0xc0000064" else None
        return out
    if eid in ("4634", "4647"):
        return {"event.category": "authentication", "event.action": "logged_out",
                "user.name": g("TargetUserName"), "user.domain": g("TargetDomainName"),
                "winlog.logon.type": LOGON_TYPES.get(g("LogonType") or "", g("LogonType"))}
    if eid == "4648":
        return {**subject, "event.category": "authentication", "event.action": "explicit_credentials",
                "user.target.name": g("TargetUserName"), "destination.domain": g("TargetServerName"),
                "process.executable": g("ProcessName"), "source.ip": g("IpAddress")}
    if eid == "4672":
        return {**subject, "event.category": "authentication", "event.action": "privileged_logon",
                "winlog.privileges": g("PrivilegeList")}
    if eid == "4688":
        return {**subject, "event.category": "process", "event.action": "process_created",
                "process.executable": g("NewProcessName"), "process.name": _basename(g("NewProcessName")),
                "process.command_line": g("CommandLine"), "process.pid": g("NewProcessId"),
                "process.parent.executable": g("ParentProcessName"),
                "process.parent.name": _basename(g("ParentProcessName"))}
    if eid == "4697":
        return {**subject, "event.category": "configuration", "event.action": "service_installed",
                "service.name": g("ServiceName"), "service.file": g("ServiceFileName")}
    if eid == "4698":
        return {**subject, "event.category": "configuration", "event.action": "scheduled_task_created",
                "winlog.task_name": g("TaskName"), "winlog.task_content": (d.get("TaskContent") or "")[:16384]}
    if eid == "4719":
        return {**subject, "event.category": "configuration", "event.action": "audit_policy_changed",
                "winlog.audit.category": g("CategoryId"), "winlog.audit.subcategory": g("SubcategoryGuid"),
                "winlog.audit.changes": g("AuditPolicyChanges")}
    iam = {"4720": "user_created", "4722": "user_enabled", "4723": "password_changed", "4724": "password_reset",
           "4725": "user_disabled", "4726": "user_deleted", "4740": "account_locked"}
    if eid in iam:
        return {**subject, "event.category": "iam", "event.action": iam[eid],
                "user.target.name": g("TargetUserName"), "user.target.domain": g("TargetDomainName"),
                "source.domain": g("CallerComputerName") if eid == "4740" else None}
    if eid in ("4728", "4732", "4756"):
        member = g("MemberName")
        return {**subject, "event.category": "iam", "event.action": "group_member_added",
                "group.name": g("TargetUserName"), "group.domain": g("TargetDomainName"),
                "user.target.name": _cn(member) if member else g("MemberSid"),
                "winlog.group.scope": {"4728": "global", "4732": "local", "4756": "universal"}[eid]}
    if eid in ("4768", "4769", "4771", "4776"):
        status = (g("Status") or g("FailureCode") or "0x0").lower()
        failed = status not in ("0x0", "0")
        action = {"4768": "kerberos_tgt_requested", "4769": "kerberos_service_ticket_requested",
                  "4771": "kerberos_preauth_failed", "4776": "credential_validation"}[eid]
        ip = g("IpAddress")
        if ip and ip.startswith("::ffff:"):
            ip = ip[7:]
        return {"event.category": "authentication", "event.action": action,
                "event.outcome": "failure" if failed or eid == "4771" else "success",
                "user.name": g("TargetUserName"), "user.domain": g("TargetDomainName"),
                "source.ip": ip, "source.domain": g("Workstation"),
                "service.name": g("ServiceName"), "winlog.kerberos.ticket_encryption_type": (g("TicketEncryptionType") or "").lower() or None,
                "winlog.logon.failure.status": status if failed else None,
                "winlog.logon.failure.reason": FAILURE_REASONS.get(status) if failed else None}
    if eid == "1102":
        return {**subject, "event.category": "configuration", "event.action": "log_cleared",
                "winlog.cleared_channel": "Security"}
    return {}
