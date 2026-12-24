"""Native Windows service host for the DefSIEM agent (advapi32 via ctypes).

The Service Control Manager launches::

    "C:\\Program Files\\DefSIEM\\python\\python.exe" -m defsiem agent service-run -c <config>

``service-run`` connects to the SCM with ``StartServiceCtrlDispatcherW``,
reports START_PENDING -> RUNNING, runs the agent's asyncio loop in the
service thread, and translates STOP / SHUTDOWN controls into a graceful
agent shutdown (which also reports ``agent_stopped`` to the server).
"""
from __future__ import annotations

import asyncio
import ctypes
import logging
import sys
import threading
from typing import Any, Callable, Optional

log = logging.getLogger("defsiem.agent.service")

SERVICE_NAME = "DefSIEMAgent"
SERVICE_WIN32_OWN_PROCESS = 0x10
SERVICE_STOPPED, SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_RUNNING = 1, 2, 3, 4
SERVICE_ACCEPT_STOP, SERVICE_ACCEPT_SHUTDOWN = 0x1, 0x4
SERVICE_CONTROL_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN = 1, 4, 5
NO_ERROR, ERROR_CALL_NOT_IMPLEMENTED = 0, 120
ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063
ERROR_SERVICE_SPECIFIC_ERROR = 1066

# Keep ctypes callbacks alive for the life of the process.
_KEEP: list = []


def run_as_service(make_agent: Callable[[], Any]) -> int:
    """Block in the SCM dispatcher. ``make_agent`` builds an object with ``run()`` and ``stop()``."""
    if sys.platform != "win32":
        print("service-run is only available on Windows", file=sys.stderr)
        return 2
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)

    class SERVICE_STATUS(ctypes.Structure):
        _fields_ = [("dwServiceType", wintypes.DWORD), ("dwCurrentState", wintypes.DWORD),
                    ("dwControlsAccepted", wintypes.DWORD), ("dwWin32ExitCode", wintypes.DWORD),
                    ("dwServiceSpecificExitCode", wintypes.DWORD), ("dwCheckPoint", wintypes.DWORD),
                    ("dwWaitHint", wintypes.DWORD)]

    SERVICE_MAIN = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))
    HANDLER_EX = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID)

    class SERVICE_TABLE_ENTRYW(ctypes.Structure):
        _fields_ = [("lpServiceName", wintypes.LPWSTR), ("lpServiceProc", SERVICE_MAIN)]

    advapi.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, HANDLER_EX, wintypes.LPVOID]
    advapi.RegisterServiceCtrlHandlerExW.restype = ctypes.c_void_p
    advapi.SetServiceStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(SERVICE_STATUS)]
    advapi.SetServiceStatus.restype = wintypes.BOOL
    advapi.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
    advapi.StartServiceCtrlDispatcherW.restype = wintypes.BOOL

    state = {"handle": None, "checkpoint": 0, "loop": None, "agent": None, "exit": 0}
    status = SERVICE_STATUS(SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING, 0, NO_ERROR, 0, 0, 30000)
    lock = threading.Lock()

    def report(current: int, exit_code: int = NO_ERROR, wait_hint: int = 0) -> None:
        with lock:
            status.dwCurrentState = current
            status.dwWin32ExitCode = exit_code
            status.dwWaitHint = wait_hint
            status.dwControlsAccepted = 0 if current == SERVICE_START_PENDING else \
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            if current in (SERVICE_RUNNING, SERVICE_STOPPED):
                status.dwCheckPoint = 0
            else:
                state["checkpoint"] += 1
                status.dwCheckPoint = state["checkpoint"]
            if state["handle"]:
                advapi.SetServiceStatus(state["handle"], ctypes.byref(status))

    def handler(control, event_type, event_data, context):  # noqa: ARG001 - SCM signature
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            report(SERVICE_STOP_PENDING, wait_hint=20000)
            loop: Optional[asyncio.AbstractEventLoop] = state["loop"]
            agent = state["agent"]
            if loop and agent:
                loop.call_soon_threadsafe(agent.stop)
            return NO_ERROR
        if control == SERVICE_CONTROL_INTERROGATE:
            report(status.dwCurrentState)
            return NO_ERROR
        return ERROR_CALL_NOT_IMPLEMENTED

    def service_main(argc, argv):  # noqa: ARG001 - SCM signature
        handler_cb = HANDLER_EX(handler)
        _KEEP.append(handler_cb)
        state["handle"] = advapi.RegisterServiceCtrlHandlerExW(SERVICE_NAME, handler_cb, None)
        if not state["handle"]:
            log.error("RegisterServiceCtrlHandlerExW failed: %d", ctypes.get_last_error())
            return
        report(SERVICE_START_PENDING, wait_hint=30000)
        try:
            agent = make_agent()
            state["agent"] = agent
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            state["loop"] = loop
            report(SERVICE_RUNNING)
            loop.run_until_complete(agent.run(install_signals=False))
            loop.close()
            report(SERVICE_STOPPED)
        except Exception:
            log.exception("DefSIEM agent service failed")
            state["exit"] = 1
            report(SERVICE_STOPPED, exit_code=ERROR_SERVICE_SPECIFIC_ERROR)

    main_cb = SERVICE_MAIN(service_main)
    _KEEP.append(main_cb)
    table = (SERVICE_TABLE_ENTRYW * 2)(SERVICE_TABLE_ENTRYW(SERVICE_NAME, main_cb), SERVICE_TABLE_ENTRYW(None, SERVICE_MAIN()))
    if not advapi.StartServiceCtrlDispatcherW(table):
        err = ctypes.get_last_error()
        if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT:
            print("service-run must be started by the Service Control Manager "
                  "(use 'defsiem agent run' for a console session)", file=sys.stderr)
        else:
            print(f"StartServiceCtrlDispatcherW failed: {err}", file=sys.stderr)
        return 1
    return int(state["exit"])
