from defsiem.decoders import decode
from defsiem.schema import get_field


def test_sshd_failed_invalid_user():
    ev = decode("Dec 24 05:00:01 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.50 port 51122 ssh2")
    assert get_field(ev, "event.module") == "sshd"
    assert get_field(ev, "event.action") == "password_failed"
    assert get_field(ev, "event.outcome") == "failure"
    assert get_field(ev, "user.name") == "admin"
    assert get_field(ev, "user.invalid") is True
    assert get_field(ev, "source.ip") == "203.0.113.50"
    assert get_field(ev, "source.port") == 51122
    assert get_field(ev, "host.hostname") == "web01"
    assert ev["@timestamp"].endswith("+0000")


def test_sshd_accepted():
    ev = decode("Dec 24 05:00:01 web01 sshd[9]: Accepted publickey for alice from 10.0.0.7 port 5000 ssh2")
    assert get_field(ev, "event.action") == "logged_in"
    assert get_field(ev, "auth.method") == "publickey"


def test_sudo_command_and_failures():
    ev = decode("Dec 24 05:00:02 h sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash")
    assert get_field(ev, "event.action") == "command"
    assert get_field(ev, "user.target.name") == "root"
    assert get_field(ev, "process.command_line") == "/bin/bash"
    ev = decode("Dec 24 05:00:02 h sudo:      bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id")
    assert get_field(ev, "event.action") == "not_in_sudoers"


def test_account_management():
    ev = decode("Dec 24 05:00:03 h usermod[5]: add 'mallory' to group 'wheel'")
    assert get_field(ev, "event.action") == "group_member_added"
    assert get_field(ev, "group.name") == "wheel"
    ev = decode("Dec 24 05:00:03 h useradd[99]: new user: name=bob, UID=1001, GID=1001, home=/home/bob, shell=/bin/bash")
    assert get_field(ev, "user.target.name") == "bob"


def test_rfc5424_kv_appliance():
    ev = decode("<134>1 2026-12-24T05:00:00.000Z fw01 fwd - - - action=deny srcip=198.51.100.7 dstip=10.0.0.5 dstport=22 proto=tcp")
    assert get_field(ev, "event.module") == "appliance"
    assert get_field(ev, "source.ip") == "198.51.100.7"
    assert get_field(ev, "destination.port") == 22
    assert get_field(ev, "log.syslog.facility.name") == "local0"


def test_netfilter():
    ev = decode("Dec 24 05:00:04 h1 kernel: DROP-IN IN=eth0 OUT= MAC=00 SRC=198.51.100.9 DST=10.0.0.1 LEN=60 PROTO=TCP SPT=4444 DPT=23 SYN")
    assert get_field(ev, "event.action") == "blocked"
    assert get_field(ev, "destination.port") == 23
    assert get_field(ev, "network.transport") == "tcp"


def test_web_access_decoding_and_url_decode():
    ev = decode('10.1.1.1 - - [24/Dec/2026:05:00:00 +0000] "GET /p?id=1%27%20OR%201=1 HTTP/1.1" 404 5 "-" "sqlmap/1.7"')
    assert get_field(ev, "event.module") == "web"
    assert get_field(ev, "http.response.status_code") == 404
    assert get_field(ev, "event.outcome") == "failure"
    assert "' OR 1=1" in get_field(ev, "url.decoded")


def test_json_lines():
    ev = decode('{"event": {"module": "custom", "action": "x"}, "source": {"ip": "10.0.0.1"}, "msg": "hi"}')
    assert get_field(ev, "event.module") == "custom"
    assert get_field(ev, "source.ip") == "10.0.0.1"
    assert get_field(ev, "event.original").startswith("{")


def test_unknown_line_is_kept():
    ev = decode("something completely unstructured")
    assert get_field(ev, "event.original") == "something completely unstructured"
    assert get_field(ev, "event.module") == "generic"
