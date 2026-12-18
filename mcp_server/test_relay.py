"""Transport-level tests for ce_tcp_relay.

test_mcp.py drives a live Cheat Engine instance over the named pipe, so CI
cannot run it. Everything covered here is plain socket and frame logic, so it
runs anywhere.
"""

from __future__ import annotations

import queue
import socket
import socketserver
import sys
import threading
import types
from pathlib import Path

import pytest

# ce_tcp_relay imports pywin32 at module level; stub the two modules so the
# socket helpers can be imported and tested off-Windows.
if "pywintypes" not in sys.modules:
    _pywintypes = types.ModuleType("pywintypes")
    _pywintypes.error = OSError
    sys.modules["pywintypes"] = _pywintypes

if "win32file" not in sys.modules:
    _win32file = types.ModuleType("win32file")
    _win32file.GENERIC_READ = 0x80000000
    _win32file.GENERIC_WRITE = 0x40000000
    _win32file.OPEN_EXISTING = 3
    sys.modules["win32file"] = _win32file

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ce_tcp_relay


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # pragma: no cover - never accepts a client
        pass


def test_server_binds_ipv6_loopback():
    # An IPv6 host used to fail inside getaddrinfo because the server was
    # always AF_INET.
    server = ce_tcp_relay.RelayServer(("::1", 0), _Handler)
    try:
        assert server.address_family == socket.AF_INET6
        assert server.server_address[0] == "::1"
    finally:
        server.server_close()


def test_server_stays_ipv4_for_ipv4_host():
    server = ce_tcp_relay.RelayServer(("127.0.0.1", 0), _Handler)
    try:
        assert server.address_family == socket.AF_INET
    finally:
        server.server_close()


def test_frame_size_limit_is_enforced():
    limit = ce_tcp_relay.MAX_FRAME_SIZE_BYTES
    ce_tcp_relay.validate_frame_size(limit, "request")
    with pytest.raises(ConnectionError, match="too large"):
        ce_tcp_relay.validate_frame_size(limit + 1, "request")


def test_read_socket_exact_returns_none_on_clean_close():
    reader, writer = socket.socketpair()
    try:
        writer.close()
        assert ce_tcp_relay.read_socket_exact(reader, 4) is None
    finally:
        reader.close()


def test_read_socket_exact_raises_when_frame_is_cut_short():
    reader, writer = socket.socketpair()
    try:
        writer.sendall(b"\x01\x00")
        writer.close()
        with pytest.raises(ConnectionError, match="mid-frame"):
            ce_tcp_relay.read_socket_exact(reader, 4)
    finally:
        reader.close()


def test_main_reports_unbindable_address(monkeypatch, capsys):
    # Binding a non-local address is not guaranteed to fail: with
    # net.ipv4.ip_nonlocal_bind=1 the bind succeeds and the test would hang in
    # serve_forever(). Make the failure deterministic instead.
    def _refuse(*args, **kwargs):
        raise OSError("address not available")

    monkeypatch.setattr(ce_tcp_relay, "RelayServer", _refuse)
    monkeypatch.setattr(
        sys, "argv", ["ce_tcp_relay.py", "--host", "203.0.113.1", "--port", "65500"]
    )
    assert ce_tcp_relay.main() == 2
    assert "Cannot listen" in capsys.readouterr().err


def test_second_client_is_served_while_the_first_is_connected():
    # A serial TCPServer sits inside the first handler until that client
    # goes away, so an idle client used to block every later connection.
    arrivals = queue.Queue()
    release = threading.Event()

    class _BlockingHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            arrivals.put(self.client_address[1])
            release.wait(5)

    server = ce_tcp_relay.RelayServer(("127.0.0.1", 0), _BlockingHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    first = socket.create_connection(server.server_address)
    second = None
    try:
        arrivals.get(timeout=2)
        second = socket.create_connection(server.server_address)
        assert arrivals.get(timeout=2) is not None
    finally:
        release.set()
        first.close()
        if second is not None:
            second.close()
        server.shutdown()
        server.server_close()
