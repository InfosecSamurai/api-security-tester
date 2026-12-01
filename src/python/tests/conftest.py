"""Tests must never resolve or connect to an external target."""
import ipaddress
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture(autouse=True)
def localhost_only(monkeypatch):
    resolve = socket.getaddrinfo
    connect = socket.socket.connect
    connect_ex = socket.socket.connect_ex

    def allowed(host):
        if host == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def safe_resolve(host, *args, **kwargs):
        assert allowed(host), "Non-local DNS is forbidden in tests"
        return resolve(host, *args, **kwargs)

    def safe_connect(sock, address):
        if sock.family in {socket.AF_INET, socket.AF_INET6}:
            assert allowed(address[0]), "Non-local connections are forbidden in tests"
        return connect(sock, address)

    def safe_connect_ex(sock, address):
        if sock.family in {socket.AF_INET, socket.AF_INET6}:
            assert allowed(address[0]), "Non-local connections are forbidden in tests"
        return connect_ex(sock, address)

    monkeypatch.setattr(socket, "getaddrinfo", safe_resolve)
    monkeypatch.setattr(socket.socket, "connect", safe_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", safe_connect_ex)
