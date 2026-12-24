"""Linux security decoders: sshd, sudo, su, PAM, account management, netfilter."""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Pattern, Tuple

Fields = Dict[str, Any]
Rule = Tuple[Pattern, Callable[[re.Match], Fields]]

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"


def _r(pattern: str) -> Pattern:
    return re.compile(pattern)


SSHD: List[Rule] = [
    (_r(r"^Failed (?P<method>\S+) for invalid user (?P<user>\S*) from " + _IP + r" port (?P<port>\d+)"),
     lambda m: {"event.action": "password_failed", "event.outcome": "failure", "user.name": m["user"],
                "user.invalid": True, "source.ip": m["ip"], "source.port": int(m["port"]),
                "auth.method": m["method"]}),
    (_r(r"^Failed (?P<method>\S+) for (?P<user>\S+) from " + _IP + r" port (?P<port>\d+)"),
     lambda m: {"event.action": "password_failed", "event.outcome": "failure", "user.name": m["user"],
                "source.ip": m["ip"], "source.port": int(m["port"]), "auth.method": m["method"]}),
    (_r(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP + r" port (?P<port>\d+)"),
     lambda m: {"event.action": "logged_in", "event.outcome": "success", "user.name": m["user"],
                "source.ip": m["ip"], "source.port": int(m["port"]), "auth.method": m["method"]}),
    (_r(r"^Invalid user (?P<user>\S*) from " + _IP + r"(?: port (?P<port>\d+))?"),
     lambda m: {"event.action": "invalid_user", "event.outcome": "failure", "user.name": m["user"],
                "user.invalid": True, "source.ip": m["ip"],
                "source.port": int(m["port"]) if m["port"] else None}),
    (_r(r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from " + _IP),
     lambda m: {"event.action": "max_auth_attempts", "event.outcome": "failure",
                "user.name": m["user"], "source.ip": m["ip"]}),
    (_r(r"^Did not receive identification string from " + _IP),
     lambda m: {"event.action": "no_identification", "event.outcome": "failure", "source.ip": m["ip"]}),
]

PAM: List[Rule] = [
    (_r(r"pam_unix\((?P<svc>[^:]+):auth\): authentication failure;.*?(?:rhost=(?P<ip>\S*))?\s*(?:user=(?P<user>\S+))?$"),
     lambda m: {"event.action": "auth_failure", "event.outcome": "failure", "pam.service": m["svc"],
                "source.ip": m["ip"] or None, "user.name": m["user"]}),
    (_r(r"pam_unix\((?P<svc>[^:]+):session\): session opened for user (?P<user>[^\s(]+)"),
     lambda m: {"event.action": "session_opened", "event.outcome": "success", "pam.service": m["svc"],
                "user.name": m["user"]}),
]

SUDO: List[Rule] = [
    (_r(r"^\s*(?P<user>\S+) : (?P<n>\d+) incorrect password attempts? ;.*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"),
     lambda m: {"event.action": "password_failed", "event.outcome": "failure", "user.name": m["user"],
                "user.target.name": m["target"], "process.command_line": m["cmd"],
                "sudo.attempts": int(m["n"])}),
    (_r(r"^\s*(?P<user>\S+) : user NOT in sudoers ;.*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"),
     lambda m: {"event.action": "not_in_sudoers", "event.outcome": "failure", "user.name": m["user"],
                "user.target.name": m["target"], "process.command_line": m["cmd"]}),
    (_r(r"^\s*(?P<user>\S+) : (?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>\S+) ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"),
     lambda m: {"event.action": "command", "event.outcome": "success", "user.name": m["user"],
                "user.target.name": m["target"], "process.command_line": m["cmd"],
                "process.working_directory": m["pwd"]}),
]

SU: List[Rule] = [
    (_r(r"^FAILED (?:SU|su) (?:\(to (?P<t1>\S+)\)|for (?P<t2>\S+)) (?:by )?(?P<user>\S+)"),
     lambda m: {"event.action": "su_failed", "event.outcome": "failure", "user.name": m["user"],
                "user.target.name": m["t1"] or m["t2"]}),
    (_r(r"^\(to (?P<target>\S+)\) (?P<user>\S+) on"),
     lambda m: {"event.action": "su", "event.outcome": "success", "user.name": m["user"],
                "user.target.name": m["target"]}),
]

ACCOUNTS: List[Rule] = [
    (_r(r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)"),
     lambda m: {"event.action": "user_created", "event.category": "iam", "user.target.name": m["user"],
                "user.target.id": m["uid"]}),
    (_r(r"^new group: name=(?P<group>[^,]+), GID=(?P<gid>\d+)"),
     lambda m: {"event.action": "group_created", "event.category": "iam", "group.name": m["group"],
                "group.id": m["gid"]}),
    (_r(r"^delete user '(?P<user>[^']+)'"),
     lambda m: {"event.action": "user_deleted", "event.category": "iam", "user.target.name": m["user"]}),
    (_r(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"),
     lambda m: {"event.action": "group_member_added", "event.category": "iam",
                "user.target.name": m["user"], "group.name": m["group"]}),
    (_r(r"^password (?:for '(?P<u1>[^']+)' )?changed(?: for (?P<u2>\S+))?"),
     lambda m: {"event.action": "password_changed", "event.category": "iam",
                "user.target.name": m["u1"] or m["u2"]}),
]

_NETFILTER = re.compile(r"(?:^|\s)IN=(?P<in>\S*) OUT=(?P<out>\S*).*?SRC=(?P<src>\S+) DST=(?P<dst>\S+)"
                        r".*?PROTO=(?P<proto>\S+)(?:.*?SPT=(?P<spt>\d+))?(?:.*?DPT=(?P<dpt>\d+))?")


def netfilter(message: str) -> Optional[Fields]:
    m = _NETFILTER.search(message)
    if not m:
        return None
    prefix = message[:m.start()].strip().strip(":").strip()
    action = "blocked" if re.search(r"drop|reject|deny|block", prefix, re.I) else "logged"
    return {"event.module": "netfilter", "event.category": "network", "event.action": action,
            "rule.name": prefix or None, "observer.ingress.interface": m["in"] or None,
            "observer.egress.interface": m["out"] or None, "source.ip": m["src"],
            "destination.ip": m["dst"], "network.transport": m["proto"].lower(),
            "source.port": int(m["spt"]) if m["spt"] else None,
            "destination.port": int(m["dpt"]) if m["dpt"] else None}


PROGRAMS: Dict[str, Tuple[str, List[Rule]]] = {
    "sshd": ("sshd", SSHD + PAM),
    "sudo": ("sudo", SUDO + PAM),
    "su": ("su", SU + PAM),
    "useradd": ("accounts", ACCOUNTS),
    "groupadd": ("accounts", ACCOUNTS),
    "userdel": ("accounts", ACCOUNTS),
    "usermod": ("accounts", ACCOUNTS),
    "gpasswd": ("accounts", ACCOUNTS),
    "passwd": ("accounts", ACCOUNTS + PAM),
    "chpasswd": ("accounts", ACCOUNTS + PAM),
    "login": ("login", PAM),
}


def decode(program: Optional[str], message: str) -> Optional[Fields]:
    if program:
        prog = program.split("/")[-1].lower()
        if prog in PROGRAMS:
            module, rules = PROGRAMS[prog]
            for rx, build in rules:
                m = rx.search(message)
                if m:
                    fields = build(m)
                    fields.setdefault("event.module", module)
                    fields.setdefault("event.category", "authentication")
                    return fields
            return {"event.module": module}
        if prog == "kernel":
            return netfilter(message)
    return netfilter(message)
