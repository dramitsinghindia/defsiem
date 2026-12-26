"""Configuration loading for the DefSIEM server and agent.

Configuration is YAML merged over built-in defaults. Secrets are never stored
in the YAML: each secret has an ``*_env`` (environment variable) or
``*_file`` (file path) indirection.
"""
from __future__ import annotations

import copy
import os
import socket
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from .schema import merge

Config = Dict[str, Any]

SERVER_DEFAULTS: Config = {
    "site": "dc",
    "data_dir": "/var/lib/defsiem",
    "listen": {
        "agents": "0.0.0.0:1514",
        "enrollment": "0.0.0.0:1515",
        "api": "0.0.0.0:8443",
        "syslog_udp": "0.0.0.0:5514",
        "syslog_tcp": "0.0.0.0:5514",
        "syslog_tls": "",
    },
    "tls": {
        # Empty paths mean "<data_dir>/pki/<name>"; created on first start.
        "ca_cert": "",
        "ca_key": "",
        "server_cert": "",
        "server_key": "",
        "server_sans": ["localhost", "127.0.0.1"],
        "api_tls": True,
    },
    "rules": {"builtin": True, "dirs": []},
    "intel_dir": "",
    "outputs": {
        "file": {
            "enabled": True,
            "alerts_path": "/var/defsiem/logs/alerts/alerts.json",
            "events_path": "/var/defsiem/logs/events/events.json",
            "write_events": False,
            "max_bytes": 104857600,
            "backups": 5,
        },
        "opensearch": {
            "enabled": False,
            "url": "https://opensearch:9200",
            "username": "defsiem-ingest",
            "password_env": "DEFSIEM_OPENSEARCH_PASSWORD",
            "ca_cert": "",
            "alerts_prefix": "defsiem-alerts",
            "events_prefix": "defsiem-events",
            "ship_events": False,
            "batch_size": 500,
            "flush_seconds": 2.0,
        },
    },
    "bundles": {"trust_keys": []},
    "auth": {"jwt_secret_file": "", "token_ttl_seconds": 28800},
    "bootstrap": {
        "admin_password_env": "DEFSIEM_ADMIN_PASSWORD",
        "enrollment_token_env": "DEFSIEM_ENROLLMENT_TOKEN",
    },
    "pipeline": {"queue_size": 50000},
    "retention": {"alerts_days": 400},
}

AGENT_DEFAULTS: Config = {
    "name": "",
    "server": "defsiem-server:1514",
    "enrollment": "defsiem-server:1515",
    "server_name": "",
    "state_dir": "/var/lib/defsiem-agent",
    "ca_cert": "/etc/defsiem/ca.pem",
    "collect": {
        "files": [],
        "journald": {"enabled": False, "units": []},
        "fim": {"enabled": False, "paths": [], "interval_seconds": 300},
        "inventory": {"enabled": True, "interval_seconds": 3600},
        "windows_eventlog": {
            "enabled": False,
            "start": "end",           # "end": only new events; "beginning": backfill existing ones
            "interval_seconds": 2,
            "channels": [
                {"name": "Security"},
                {"name": "System"},
                {"name": "Microsoft-Windows-PowerShell/Operational", "event_ids": [4104]},
                {"name": "Microsoft-Windows-Sysmon/Operational"},
                {"name": "Microsoft-Windows-Windows Defender/Operational", "event_ids": [1116, 1117, 5001]},
            ],
        },
    },
    "batch": {"max_events": 500, "flush_seconds": 2.0},
    "spool": {"max_events": 1000000},
}


def _load_yaml(path: Optional[str]) -> Config:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top level must be a mapping")
    return data


def _require_mapping(cfg: Config, section: str) -> Dict[str, Any]:
    value = cfg.get(section)
    if not isinstance(value, dict):
        raise ValueError(f"config section '{section}' must be a mapping")
    return value


def load_server_config(path: Optional[str] = None, overrides: Optional[Config] = None) -> Config:
    cfg = merge(copy.deepcopy(SERVER_DEFAULTS), _load_yaml(path))
    if overrides:
        if not isinstance(overrides, dict):
            raise ValueError("config overrides must be a mapping")
        cfg = merge(cfg, overrides)
    for section in ("listen", "tls", "rules", "outputs", "bundles", "auth", "bootstrap", "pipeline", "retention"):
        _require_mapping(cfg, section)
    data = Path(cfg["data_dir"])
    pki = data / "pki"
    tls = cfg["tls"]
    tls["ca_cert"] = tls["ca_cert"] or str(pki / "ca.pem")
    tls["ca_key"] = tls["ca_key"] or str(pki / "ca-key.pem")
    tls["server_cert"] = tls["server_cert"] or str(pki / "server.pem")
    tls["server_key"] = tls["server_key"] or str(pki / "server-key.pem")
    cfg["intel_dir"] = cfg["intel_dir"] or str(data / "intel")
    cfg["auth"]["jwt_secret_file"] = cfg["auth"]["jwt_secret_file"] or str(data / "jwt.secret")
    dirs = cfg["rules"].get("dirs", [])
    if isinstance(dirs, str):
        dirs = [dirs]
    if not isinstance(dirs, list) or not all(isinstance(d, str) for d in dirs):
        raise ValueError("rules.dirs must be a list of directory paths")
    cfg["rules"]["dirs"] = list(dirs) or [str(data / "rules")]
    return cfg


def windows_program_data() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "DefSIEM"


def _platform_agent_defaults() -> Config:
    cfg = copy.deepcopy(AGENT_DEFAULTS)
    if os.name == "nt":
        base = windows_program_data()
        cfg["state_dir"] = str(base / "agent")
        cfg["ca_cert"] = str(base / "ca.pem")
        cfg["collect"]["windows_eventlog"]["enabled"] = True
        cfg["collect"]["inventory"]["enabled"] = True
    return cfg


def load_agent_config(path: Optional[str] = None, overrides: Optional[Config] = None) -> Config:
    cfg = merge(_platform_agent_defaults(), _load_yaml(path))
    if overrides:
        if not isinstance(overrides, dict):
            raise ValueError("config overrides must be a mapping")
        cfg = merge(cfg, overrides)
    for section in ("collect", "batch", "spool"):
        _require_mapping(cfg, section)
    cfg["name"] = cfg["name"] or socket.gethostname()
    return cfg


def split_hostport(value: str, default_port: int = 0) -> tuple:
    value = str(value).strip()
    host, sep, port = value.rpartition(":")
    if not sep:
        return value, default_port
    try:
        parsed = int(port)
    except ValueError as exc:
        raise ValueError(f"invalid host:port {value!r}") from exc
    if not 0 <= parsed <= 65535:
        raise ValueError(f"port out of range in {value!r}")
    return host.strip("[]") or "0.0.0.0", parsed


def read_secret(env: str = "", file: str = "") -> Optional[str]:
    if env and os.environ.get(env, "").strip():
        # Kubernetes Secrets created from files often carry a trailing newline.
        return os.environ[env].strip()
    if file and os.path.exists(file):
        with open(file, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    return None
