"""Перетворення IPv4 між рядком і цілим числом. Усередині конвеєра IP — завжди uint32."""

from __future__ import annotations

import ipaddress


def ip_to_int(address: str) -> int:
    """'192.168.10.50' → 3232238130."""
    return int(ipaddress.IPv4Address(address))


def int_to_ip(value: int) -> str:
    """3232238130 → '192.168.10.50'."""
    return str(ipaddress.IPv4Address(int(value)))
