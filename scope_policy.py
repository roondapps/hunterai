"""Fail-closed scope validation for authorized security research."""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit


@dataclass(frozen=True)
class ScopeEntry:
    host: str
    wildcard: bool = False
    port: int | None = None


def _parse_scope_entry(value: str) -> ScopeEntry | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    wildcard = raw.startswith("*.")
    if wildcard:
        raw = raw[2:]
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            return None
        if parsed.username or parsed.password or not parsed.hostname:
            return None
        host = parsed.hostname.rstrip(".").lower().encode("idna").decode("ascii")
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return None
        if not host or any(ch.isspace() for ch in host):
            return None
        try:
            ip_address(host)
            if wildcard:
                return None
        except ValueError:
            labels = host.split(".")
            if len(labels) < 2 or any(not label or len(label) > 63 for label in labels):
                return None
        return ScopeEntry(host=host, wildcard=wildcard, port=port)
    except (UnicodeError, ValueError):
        return None


class ScopePolicy:
    """Explicit allowlist with deny precedence and fail-closed parsing."""

    def __init__(self, in_scope: list[str], out_scope: list[str] | None = None):
        raw_in = list(in_scope or [])
        raw_out = list(out_scope or [])
        parsed_in = [_parse_scope_entry(value) for value in raw_in]
        parsed_out = [_parse_scope_entry(value) for value in raw_out]
        self.invalid_entries = any(entry is None for entry in parsed_in + parsed_out)
        self.in_scope = tuple(entry for entry in parsed_in if entry is not None)
        self.out_scope = tuple(entry for entry in parsed_out if entry is not None)

    @classmethod
    def from_lists(cls, in_scope: list[str], out_scope: list[str] | None = None):
        return cls(in_scope, out_scope)

    @staticmethod
    def _matches(
        host: str, port: int, entry: ScopeEntry, include_descendants: bool = False
    ) -> bool:
        if entry.port is not None:
            if port != entry.port:
                return False
        elif port not in {80, 443}:
            return False
        if entry.wildcard:
            return host.endswith("." + entry.host) and host != entry.host
        if host == entry.host:
            return True
        return include_descendants and host.endswith("." + entry.host)

    def is_allowed_url(self, url: str) -> bool:
        if self.invalid_entries or not self.in_scope:
            return False
        if not isinstance(url, str) or not url.strip():
            return False
        try:
            parsed = urlsplit(url.strip())
            if parsed.scheme.lower() not in {"http", "https"}:
                return False
            if parsed.username or parsed.password or not parsed.hostname:
                return False
            host = parsed.hostname.rstrip(".").lower().encode("idna").decode("ascii")
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme.lower() == "https" else 80
            if not (1 <= port <= 65535):
                return False
        except (UnicodeError, ValueError):
            return False

        if any(
            self._matches(host, port, entry, include_descendants=True)
            for entry in self.out_scope
        ):
            return False
        return any(self._matches(host, port, entry) for entry in self.in_scope)

    def filter_urls(self, urls: list[str]) -> list[str]:
        result: list[str] = []
        seen: set[str] = set()
        for url in urls:
            if self.is_allowed_url(url) and url not in seen:
                result.append(url)
                seen.add(url)
        return result
