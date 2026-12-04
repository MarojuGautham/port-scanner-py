import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from scanner import expand_targets, parse_ports, scan_port


def test_parse_ports_range_and_list():
    assert parse_ports("22,80,100-102") == [22, 80, 100, 101, 102]


def test_parse_ports_invalid():
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_expand_cidr():
    assert expand_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]


def test_expand_hostname():
    assert expand_targets("example.com") == ["example.com"]


def test_scan_open_port():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    threading.Thread(target=server.accept, daemon=True).start()
    result = scan_port("127.0.0.1", port)
    server.close()
    assert result is not None and result["port"] == port


def test_scan_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # port is now closed
    assert scan_port("127.0.0.1", port, timeout=0.5) is None