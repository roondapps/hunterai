import socket

import pytest

from network_safety import UnsafeTargetError, resolve_public_target


def test_rejects_loopback_literal():
    with pytest.raises(UnsafeTargetError, match="non-public"):
        resolve_public_target("http://127.0.0.1/")


def test_rejects_private_dns_answer(monkeypatch):
    def private_answer(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", private_answer)
    with pytest.raises(UnsafeTargetError, match="non-public"):
        resolve_public_target("https://example.com")


def test_rejects_mixed_public_and_private_dns_answers(monkeypatch):
    def mixed_answers(*args, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.5", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_answers)
    with pytest.raises(UnsafeTargetError, match="non-public"):
        resolve_public_target("https://example.com")


def test_accepts_public_dns_answers(monkeypatch):
    def public_answer(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", public_answer)
    assert resolve_public_target("https://example.com") == ("1.1.1.1",)


@pytest.mark.parametrize("url", [
    "", "javascript:alert(1)", "file:///etc/passwd",
    "http://localhost/", "http://printer.local/",
    "https://user:pass@example.com/",
])
def test_rejects_invalid_or_local_urls(url):
    with pytest.raises(UnsafeTargetError):
        resolve_public_target(url)
