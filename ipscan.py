"""ipscan: a minimal terminal-style IP scanner.

Pings every host in a target address or network and prints the live ones.
Uses only the Python standard library and the system ``ping`` command.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import socket
import re
import subprocess
import sys
import threading
import time
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipaddress import IPv4Address

import netinfo

MAX_HOSTS = 4096  # guard against accidentally scanning huge networks
DEFAULT_TIMEOUT = 1.0
DEFAULT_WORKERS = 64

GREEN = "\033[38;5;117m"  # light blue (256-colour index 117)
DIM = "\033[38;5;26m"  # dark blue (256-colour index 26)
RESET = "\033[0m"


def range_hosts(spec: str) -> list[IPv4Address]:
    """Hosts in a range such as '192.168.1.100-110' or '192.168.1.100-192.168.1.110'.

    The end can be just the last octet. Both ends are included.
    """
    start_text, _, end_text = spec.partition("-")
    start = ipaddress.IPv4Address(start_text.strip())
    end_text = end_text.strip()
    if "." not in end_text:  # only the last octet was given
        end_text = ".".join(str(start).split(".")[:3] + [end_text])
    end = ipaddress.IPv4Address(end_text)
    if int(end) < int(start):
        raise ValueError(f"range end {end} is before start {start}")
    if int(end) - int(start) + 1 > MAX_HOSTS:
        raise ValueError(f"{int(end) - int(start) + 1} hosts is more than the limit of {MAX_HOSTS}")
    return [IPv4Address(n) for n in range(int(start), int(end) + 1)]


def parse_targets(spec: str) -> list[IPv4Address]:
    """Return the hosts named by ``spec``.

    ``spec`` can be a single IPv4 address, a CIDR network (192.168.1.0/24) or
    a range (192.168.1.100-110). Raises ValueError for invalid input or more
    than MAX_HOSTS hosts.
    """
    try:
        if "/" in spec:
            network = ipaddress.IPv4Network(spec, strict=False)
            hosts = list(network.hosts()) or [network.network_address]
        elif "-" in spec:
            hosts = range_hosts(spec)
        else:
            hosts = [ipaddress.IPv4Address(spec)]
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"invalid IPv4 address or network: {spec!r}") from exc
    except ipaddress.NetmaskValueError as exc:
        raise ValueError(f"invalid network prefix: {spec!r}") from exc
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"{len(hosts)} hosts is more than the limit of {MAX_HOSTS}")
    return hosts


def ping_command(ip: IPv4Address, timeout: float) -> list[str]:
    """Build a single-packet ping command for the current platform."""
    if sys.platform == "darwin":
        # macOS: -W takes milliseconds
        return ["ping", "-c", "1", "-W", str(int(timeout * 1000)), str(ip)]
    # Linux: -W takes seconds
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout))), str(ip)]


def is_up(ip: IPv4Address, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Return True if ``ip`` answers one ICMP echo request within ``timeout``."""
    try:
        result = subprocess.run(
            ping_command(ip, timeout),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 2,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    except OSError as exc:
        raise RuntimeError(f"cannot run ping: {exc}") from exc
    return result.returncode == 0


PING_TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms")


def ping_time(ip: IPv4Address, timeout: float = DEFAULT_TIMEOUT) -> float | None:
    """Round-trip time to ``ip`` in milliseconds, or None if it does not reply."""
    try:
        result = subprocess.run(
            ping_command(ip, timeout),
            capture_output=True, text=True, timeout=timeout + 2, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = PING_TIME_RE.search(result.stdout)
    return float(match.group(1)) if match else None


def measure_latency(
    ips: Iterable[IPv4Address], timeout: float = DEFAULT_TIMEOUT, workers: int = DEFAULT_WORKERS
) -> dict[str, float]:
    """Ping time in ms for each of ``ips`` that replies, keyed by IP text."""
    ips = list(ips)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        times = list(pool.map(lambda ip: ping_time(ip, timeout), ips))
    return {str(ip): t for ip, t in zip(ips, times) if t is not None}


def lookup_name(ip: IPv4Address) -> str:
    """Reverse-DNS name for ``ip``, or an empty string if none is known."""
    try:
        return socket.gethostbyaddr(str(ip))[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def scan(
    targets: Iterable[IPv4Address],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    stop: threading.Event | None = None,
) -> Iterator[tuple[IPv4Address, str]]:
    """Yield ``(ip, hostname)`` for each live host, in completion order.

    If ``stop`` is set, pings that have not started yet are cancelled and the
    generator ends early.
    """
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {pool.submit(is_up, ip, timeout): ip for ip in targets}
        for future in as_completed(futures):
            if stop is not None and stop.is_set():
                break
            ip = futures[future]
            if future.result():
                yield ip, lookup_name(ip)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def colour_enabled() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, code: str) -> str:
    return f"{code}{text}{RESET}" if colour_enabled() else text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ipscan", description="Ping a host or network and list the live addresses."
    )
    parser.add_argument("target", help="IPv4 address or CIDR network, e.g. 192.168.1.0/24")
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="seconds to wait for each reply (default: %(default)s)")
    parser.add_argument("-w", "--workers", type=int, default=DEFAULT_WORKERS,
                        help="parallel pings (default: %(default)s)")
    args = parser.parse_args(argv)

    if args.timeout <= 0 or args.workers < 1:
        parser.error("--timeout must be positive and --workers at least 1")
    try:
        targets = parse_targets(args.target)
    except ValueError as exc:
        parser.error(str(exc))

    print(paint(f"$ ipscan {args.target}", DIM))
    print(f"scanning {len(targets)} address(es)...")
    started = time.monotonic()
    before = netinfo.traffic_bytes()
    found: list[tuple[IPv4Address, str]] = []
    try:
        for ip, name in scan(targets, args.timeout, args.workers):
            found.append((ip, name))
    except KeyboardInterrupt:
        print(paint("\ninterrupted", DIM), file=sys.stderr)
        return 130
    except RuntimeError as exc:
        print(f"ipscan: error: {exc}", file=sys.stderr)
        return 1

    found = sorted(found)
    latencies = measure_latency([ip for ip, _ in found], args.timeout, args.workers)
    infos = netinfo.gather(
        found, before, netinfo.traffic_bytes(),
        latencies=latencies, names=netinfo.load_names(), mdns=True,
    )
    print(paint(netinfo.HEADER, DIM))
    for info in infos:
        print(paint(netinfo.format_row(info), GREEN))

    elapsed = time.monotonic() - started
    print(paint(f"done: {len(found)} up of {len(targets)} in {elapsed:.1f}s", DIM))
    return 0


if __name__ == "__main__":
    sys.exit(main())
