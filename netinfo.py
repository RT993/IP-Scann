"""netinfo: extra details for hosts found by ipscan.

For each live host this gives:

* its MAC address, read from the system ARP table (filled by the ping sweep),
* its vendor ("maker"), looked up from the MAC's OUI prefix,
* its traffic in MB.

Traffic caveat: a normal computer only sees the packets addressed to it. It
cannot read how much another device sends or receives on the network, so for
other hosts the traffic column is "n/a". For this computer the column shows
how many MB its network interfaces moved while the scan ran.

Standard library only.
"""

from __future__ import annotations

import csv
import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

UNKNOWN = "unknown"
NOT_AVAILABLE = "n/a"

# macOS ``arp -an``: "? (192.168.1.1) at 38:7:16:2b:20:6f on en0 ..."
# Linux ``arp -an`` uses the same shape; ``ip neigh`` is the fallback.
ARP_RE = re.compile(
    r"\((\d{1,3}(?:\.\d{1,3}){3})\) at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})"
)
IP_NEIGH_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}) dev \S+ lladdr ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})"
)

# A short built-in table of common OUI prefixes. It is not the full IEEE
# list; unknown prefixes are reported as "unknown".
OUI_VENDORS = {
    "00:00:0C": "Cisco",
    "00:03:93": "Apple",
    "00:05:02": "Apple",
    "00:0C:29": "VMware",
    "00:1B:63": "Apple",
    "00:1E:C2": "Apple",
    "00:15:5D": "Microsoft (Hyper-V)",
    "00:1D:D8": "Microsoft",
    "00:1A:11": "Google",
    "00:17:88": "Philips (Hue)",
    "00:50:56": "VMware",
    "00:E0:4C": "Realtek",
    "08:00:27": "Oracle (VirtualBox)",
    "18:B4:30": "Nest Labs",
    "3C:22:FB": "Apple",
    "3C:5A:B4": "Google",
    "50:C7:BF": "TP-Link",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "F0:18:98": "Apple",
}


@dataclass
class HostInfo:
    ip: str
    name: str = ""
    mac: str = UNKNOWN
    vendor: str = UNKNOWN
    traffic: str = NOT_AVAILABLE


def normalize_mac(mac: str) -> str:
    """'38:7:16:2b:20:6f' -> '38:07:16:2b:20:6f' (lowercase, zero-padded)."""
    return ":".join(part.zfill(2).lower() for part in mac.split(":"))


def _is_multicast_or_broadcast(mac: str) -> bool:
    return mac == "ff:ff:ff:ff:ff:ff" or bool(int(mac[:2], 16) & 0x01)


def parse_arp(text: str) -> dict[str, str]:
    """Map IPv4 string -> normalized MAC from ``arp -an``/``ip neigh`` output."""
    table: dict[str, str] = {}
    for pattern in (ARP_RE, IP_NEIGH_RE):
        for ip, mac in pattern.findall(text):
            mac = normalize_mac(mac)
            if mac != "00:00:00:00:00:00" and not _is_multicast_or_broadcast(mac):
                table.setdefault(ip, mac)
    return table


def arp_table() -> dict[str, str]:
    """Read the system ARP table. Returns an empty dict if it cannot be read."""
    for command in (["arp", "-an"], ["ip", "neigh"]):
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=5, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        table = parse_arp(result.stdout)
        if table:
            return table
    return {}


OUI_CSV = Path(__file__).with_name("oui.csv")  # prefix,vendor rows from the IEEE OUI list
_oui_cache: dict[str, str] | None = None


def _load_oui() -> dict[str, str]:
    """Vendors keyed by 6 hex digits (uppercase). Built-in table is the fallback."""
    global _oui_cache
    if _oui_cache is None:
        table = {}
        try:
            with OUI_CSV.open(encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    table[row["prefix"].upper()] = row["vendor"]
        except (OSError, KeyError):
            pass
        for key, vendor in OUI_VENDORS.items():
            table.setdefault(key.replace(":", "").upper(), vendor)
        _oui_cache = table
    return _oui_cache


def vendor_for(mac: str) -> str:
    """Vendor name for a normalized MAC address."""
    if mac == UNKNOWN:
        return UNKNOWN
    if int(mac[:2], 16) & 0x02:
        # Locally administered bit set: a random or virtual MAC.
        return "private/random MAC"
    return _load_oui().get(mac[:8].replace(":", "").upper(), UNKNOWN)


def local_addresses() -> dict[str, str]:
    """Map each IPv4 address of this computer to its interface's MAC.

    Reads ``ifconfig``, which exists on macOS and Linux. Also includes the
    address the default route uses, in case ifconfig is unavailable.
    """
    result: dict[str, str] = {}
    try:
        out = subprocess.run(
            ["ifconfig"], capture_output=True, text=True, timeout=5, check=False
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""

    mac = UNKNOWN
    ips: list[str] = []

    def flush() -> None:
        for ip in ips:
            result[ip] = mac

    for line in out.splitlines():
        if line and not line[0].isspace():  # a new interface block starts
            flush()
            mac, ips = UNKNOWN, []
            continue
        ether = re.search(r"ether ([0-9a-fA-F:]{17})", line)
        if ether:
            mac = normalize_mac(ether.group(1))
        inet = re.search(r"inet (\d{1,3}(?:\.\d{1,3}){3})", line)
        if inet and not inet.group(1).startswith("127."):
            ips.append(inet.group(1))
    flush()

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))  # no packet is sent for UDP connect
            result.setdefault(sock.getsockname()[0], UNKNOWN)
    except OSError:
        pass
    return result


def default_network() -> str | None:
    """The private IPv4 network this computer is on, e.g. '192.168.1.0/24'.

    Read from ``ifconfig`` (``inet <ip> netmask 0x<hex>``). Returns None if
    no private address is found.
    """
    try:
        out = subprocess.run(
            ["ifconfig"], capture_output=True, text=True, timeout=5, check=False
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    for ip, mask_hex in re.findall(r"inet (\d{1,3}(?:\.\d{1,3}){3}) netmask 0x([0-9a-fA-F]+)", out):
        address = IPv4Address(ip)
        if not (address.is_private and not address.is_loopback):
            continue
        prefix = bin(int(mask_hex, 16)).count("1")
        return str(IPv4Network(f"{ip}/{prefix}", strict=False))
    return None


def traffic_bytes() -> tuple[int, int] | None:
    """(received, sent) bytes across this computer's non-loopback interfaces.

    Returns None if the counters cannot be read on this platform.
    """
    try:
        if sys.platform == "darwin":
            out = subprocess.run(
                ["netstat", "-ib"], capture_output=True, text=True, timeout=5, check=False
            ).stdout
            rx = tx = 0
            for line in out.splitlines()[1:]:
                fields = line.split()
                if len(fields) < 10 or not fields[2].startswith("<Link#"):
                    continue
                if fields[0].startswith("lo"):
                    continue
                rx += int(fields[6])
                tx += int(fields[9])
            return rx, tx
        if sys.platform.startswith("linux"):
            rx = tx = 0
            with open("/proc/net/dev", encoding="utf-8") as fh:
                for line in fh.readlines()[2:]:
                    name, _, data = line.partition(":")
                    if name.strip() == "lo":
                        continue
                    cols = data.split()
                    rx += int(cols[0])
                    tx += int(cols[8])
            return rx, tx
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None
    return None


def gather(
    found: list[tuple[IPv4Address, str]],
    before: tuple[int, int] | None,
    after: tuple[int, int] | None,
) -> list[HostInfo]:
    """Build a HostInfo for each live host. Call after the ping sweep."""
    arp = arp_table()
    mine = local_addresses()
    moved_mb = None
    if before and after:
        moved_mb = ((after[0] + after[1]) - (before[0] + before[1])) / 1_000_000

    infos = []
    for ip, name in found:
        ip_text = str(ip)
        if ip_text in mine:
            mac = mine[ip_text]
            traffic = f"{moved_mb:.2f} MB" if moved_mb is not None else NOT_AVAILABLE
        else:
            mac = arp.get(ip_text, UNKNOWN)
            traffic = NOT_AVAILABLE
        infos.append(
            HostInfo(ip=ip_text, name=name, mac=mac, vendor=vendor_for(mac), traffic=traffic)
        )
    return infos


HEADER = f"{'IP':<16}{'MAC':<20}{'VENDOR':<26}{'TRAFFIC':<16}NAME"  # VENDOR_WIDTH cols


VENDOR_WIDTH = 26


def _fit(text: str, width: int) -> str:
    """Pad ``text`` to ``width``, cutting it with '…' so one space stays free."""
    if len(text) >= width - 1:
        return text[: width - 2] + "…" + " "
    return f"{text:<{width}}"


def format_row(info: HostInfo) -> str:
    return (
        f"{info.ip:<16}{info.mac:<20}{_fit(info.vendor, VENDOR_WIDTH)}"
        f"{info.traffic:<16}{info.name}".rstrip()
    )
