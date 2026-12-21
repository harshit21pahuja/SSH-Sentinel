"""Offline-first IP context, allowlist, and local IOC feed enrichment."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parent / "allowlist.json"
DEFAULT_IOC_FEED_PATH = Path(__file__).resolve().parent / "ioc_feeds.json"

# RFC 5737 / RFC 3849 documentation & lab test ranges
_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


@dataclass(frozen=True)
class AllowlistMatch:
    matched: bool
    label: str | None = None
    role: str | None = None
    suppress_auto_block: bool = False
    risk_delta: int = 0


@dataclass(frozen=True)
class IocMatch:
    matched: bool
    source: str | None = None
    feed_type: str | None = None
    category: str | None = None
    confidence: int = 0
    notes: str | None = None


def classify_ip_scope(ip_str: str) -> str:
    """Classify an IPv4/IPv6 address into a network scope."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "invalid"

    if addr.is_loopback:
        return "loopback"
    if any(addr in net for net in _TEST_NETS):
        return "documentation_test_net"
    if addr.is_private:
        return "private_rfc1918"
    if addr.is_global:
        return "public"
    return "reserved"


def load_allowlist(path: Path = DEFAULT_ALLOWLIST_PATH) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("entries", []))


def load_ioc_feed(path: Path = DEFAULT_IOC_FEED_PATH) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("indicators", []))


def match_allowlist(ip_str: str, entries: list[dict[str, Any]]) -> AllowlistMatch:
    """Check whether an IP belongs to a configured allowlist CIDR."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return AllowlistMatch(matched=False)

    for entry in entries:
        net = ipaddress.ip_network(entry["cidr"], strict=False)
        if addr in net:
            return AllowlistMatch(
                matched=True,
                label=entry.get("label"),
                role=entry.get("role"),
                suppress_auto_block=bool(entry.get("suppress_auto_block", False)),
                risk_delta=int(entry.get("risk_delta", 0)),
            )
    return AllowlistMatch(matched=False)


def match_ioc_feed(ip_str: str, indicators: list[dict[str, Any]]) -> IocMatch:
    """Check whether an IP matches a local threat-intelligence indicator."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return IocMatch(matched=False)

    for item in indicators:
        net = ipaddress.ip_network(item["cidr"], strict=False)
        if addr in net:
            return IocMatch(
                matched=True,
                source=item.get("source"),
                feed_type=item.get("feed_type", "local_ioc"),
                category=item.get("category"),
                confidence=int(item.get("confidence", 0)),
                notes=item.get("notes"),
            )
    return IocMatch(matched=False)
