import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from defsiem.config import load_server_config  # noqa: E402


@pytest.fixture
def server_cfg(tmp_path):
    def make(**over):
        base = {
            "data_dir": str(tmp_path / "data"),
            "listen": {"agents": "127.0.0.1:0", "enrollment": "127.0.0.1:0", "api": "127.0.0.1:0",
                       "syslog_tcp": "127.0.0.1:0", "syslog_udp": "127.0.0.1:0"},
            "outputs": {"file": {"enabled": True, "alerts_path": str(tmp_path / "out" / "alerts.json"),
                                 "events_path": str(tmp_path / "out" / "events.json"), "write_events": True}},
            "tls": {"server_sans": ["localhost", "127.0.0.1"]},
        }
        for k, v in over.items():
            base[k] = v
        return load_server_config(None, base)
    return make
