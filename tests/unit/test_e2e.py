"""In-process end-to-end: real TLS listeners, real enrollment, real agent.

server (mTLS 1514, enrollment 1515, syslog) <- agent tailing a log file
-> decoder -> engine -> SQLite + alerts.json
"""
import asyncio
import json
import socket
import time

from defsiem.agent.runtime import Agent, enroll
from defsiem.config import load_agent_config
from defsiem.server.core import DefSIEMServer


async def _wait(pred, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        await asyncio.sleep(0.1)
    return False


def test_agent_to_alert_over_mtls(server_cfg, tmp_path):
    async def scenario():
        srv = DefSIEMServer(server_cfg())
        await srv.start()
        agent_port, enroll_port, syslog_port = srv.bound_port(0), srv.bound_port(1), srv.bound_port(2)
        token = srv.store.create_enrollment_token("test", uses=1)

        log_file = tmp_path / "secure"
        log_file.write_text("")
        acfg = load_agent_config(None, {
            "name": "web01", "server": f"127.0.0.1:{agent_port}", "enrollment": f"127.0.0.1:{enroll_port}",
            "server_name": "localhost", "state_dir": str(tmp_path / "agent"), "ca_cert": srv.cfg["tls"]["ca_cert"],
            "collect": {"files": [{"path": str(log_file)}], "inventory": {"enabled": True, "interval_seconds": 3600},
                        "fim": {"enabled": False}},
            "batch": {"max_events": 100, "flush_seconds": 0.2}})

        # bad token is refused, good token enrolls, token is single-use
        try:
            await enroll(acfg, "wrong-token")
            raise AssertionError("bad token accepted")
        except RuntimeError as exc:
            assert "invalid or expired" in str(exc)
        agent_id = await enroll(acfg, token)
        assert agent_id.startswith("agt-")

        agent = Agent(acfg)
        task = asyncio.create_task(agent.run(install_signals=False))
        assert await _wait(lambda: agent.connected), "agent never connected"
        await asyncio.sleep(1.5)  # let the tail establish its start offset

        with open(log_file, "a") as fh:
            for i in range(10):
                fh.write(f"Dec 24 05:00:{i:02d} web01 sshd[77]: Failed password for invalid user "
                         f"svc{i} from 203.0.113.50 port {40000 + i} ssh2\n")

        def have(rule_id):
            return srv.store.list_alerts(rule_id=rule_id)[0] > 0
        assert await _wait(lambda: have("DS-AUTH-1003") and have("DS-AUTH-1004")), srv.status()

        # alert carries the server-asserted agent identity
        _, items = srv.store.list_alerts(rule_id="DS-AUTH-1003")
        alert = srv.store.get_alert(items[0]["id"])
        assert alert["agent"]["id"] == agent_id and alert["agent"]["name"] == "web01"
        assert alert["source"]["ip"] == "203.0.113.50"

        # alerts.json is NDJSON consumable by Fluent Bit
        lines = (tmp_path / "out" / "alerts.json").read_text().splitlines()
        docs = [json.loads(x) for x in lines]
        assert any(d["rule"]["id"] == "DS-AUTH-1003" for d in docs)
        assert all(isinstance(d["rule"]["level"], int) and d["timestamp"].endswith("+0000") for d in docs)

        # inventory updated the agent record
        assert await _wait(lambda: srv.store.get_agent(agent_id)["os"])

        # syslog from a network device
        with socket.create_connection(("127.0.0.1", syslog_port)) as s:
            for p in range(20):
                s.sendall(f"<134>1 2026-12-24T05:00:{p:02d}.000Z fw01 fwd - - - action=deny srcip=10.66.0.9 "
                          f"dstip=10.0.0.5 dstport={1000 + p} proto=tcp\n".encode())
        assert await _wait(lambda: have("DS-NET-5001"))

        # revocation disconnects the agent and blocks reconnection
        srv.revoke_agent(agent_id, "test")
        await asyncio.sleep(1.0)
        assert srv.store.get_agent(agent_id)["status"] == "revoked"
        assert agent_id not in srv._connections
        assert await _wait(lambda: srv.metrics["agent_auth_rejected"] >= 1, timeout=15), "revoked agent got back in"
        assert not agent.connected

        agent.stop()
        await asyncio.wait_for(task, timeout=15)
        await srv.stop()

    asyncio.run(scenario())


def test_spool_survives_server_outage(server_cfg, tmp_path):
    """Events produced while the server is down are delivered once it is back."""
    async def scenario():
        srv = DefSIEMServer(server_cfg())
        await srv.start()
        token = srv.store.create_enrollment_token("test")
        acfg = load_agent_config(None, {
            "name": "db01", "server": f"127.0.0.1:{srv.bound_port(0)}",
            "enrollment": f"127.0.0.1:{srv.bound_port(1)}", "server_name": "localhost",
            "state_dir": str(tmp_path / "agent"), "ca_cert": srv.cfg["tls"]["ca_cert"],
            "collect": {"files": [{"path": str(tmp_path / "app.log")}], "inventory": {"enabled": False}},
            "batch": {"max_events": 50, "flush_seconds": 0.2}})
        await enroll(acfg, token)
        port = srv.bound_port(0)
        await srv.stop()  # outage

        (tmp_path / "app.log").write_text("")
        agent = Agent(acfg)
        task = asyncio.create_task(agent.run(install_signals=False))
        await asyncio.sleep(1.5)
        with open(tmp_path / "app.log", "a") as fh:
            fh.write("Dec 24 05:00:01 db01 sudo:     eve : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; "
                     "COMMAND=/usr/bin/cat /etc/shadow\n")
        assert await _wait(lambda: agent.spool.depth() >= 1)

        srv2 = DefSIEMServer(srv.cfg)
        srv2.cfg["listen"]["agents"] = f"127.0.0.1:{port}"
        await srv2.start()
        assert await _wait(lambda: srv2.store.list_alerts(rule_id="DS-PRIV-2002")[0] == 1, timeout=90)
        agent.stop()
        await asyncio.wait_for(task, timeout=15)
        await srv2.stop()

    asyncio.run(scenario())


def test_admin_cli_does_not_reset_live_connection_state(server_cfg, tmp_path):
    """Regression: constructing a server object for CLI admin work must not mark live agents offline."""
    async def scenario():
        srv = DefSIEMServer(server_cfg())
        await srv.start()
        token = srv.store.create_enrollment_token("test")
        acfg = load_agent_config(None, {
            "name": "ws01", "server": f"127.0.0.1:{srv.bound_port(0)}", "enrollment": f"127.0.0.1:{srv.bound_port(1)}",
            "server_name": "localhost", "state_dir": str(tmp_path / "agent"), "ca_cert": srv.cfg["tls"]["ca_cert"],
            "collect": {"inventory": {"enabled": False}}, "batch": {"max_events": 50, "flush_seconds": 0.2}})
        agent_id = await enroll(acfg, token)
        agent = Agent(acfg)
        task = asyncio.create_task(agent.run(install_signals=False))
        assert await _wait(lambda: srv.store.get_agent(agent_id)["connected"] == 1)

        DefSIEMServer(srv.cfg)                           # what `defsiem server agents` does
        assert srv.store.get_agent(agent_id)["connected"] == 1

        # out-of-band revocation (CLI) is enforced on the live session at the next batch
        srv.store.set_agent_status(agent_id, "revoked")
        agent.spool.push([{"raw": "Dec 24 05:00:00 h app: ping"}])
        agent._wake.set()
        assert await _wait(lambda: not agent.connected, timeout=10), "revoked agent kept its session"
        agent.stop()
        await asyncio.wait_for(task, timeout=15)
        await srv.stop()

    asyncio.run(scenario())
