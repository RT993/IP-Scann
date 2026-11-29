import ipaddress

import pytest

import ipscan


def test_single_address():
    assert ipscan.parse_targets("10.0.0.5") == [ipaddress.IPv4Address("10.0.0.5")]


def test_cidr_returns_usable_hosts_only():
    hosts = ipscan.parse_targets("192.168.1.0/30")
    assert [str(h) for h in hosts] == ["192.168.1.1", "192.168.1.2"]


def test_cidr_with_host_bits_is_accepted():
    assert len(ipscan.parse_targets("192.168.1.7/24")) == 254


def test_slash_32_scans_its_address():
    assert ipscan.parse_targets("10.1.1.1/32") == [ipaddress.IPv4Address("10.1.1.1")]


@pytest.mark.parametrize("spec", ["not-an-ip", "256.1.1.1", "10.0.0.0/33", "10.0.0.0/"])
def test_invalid_input_is_rejected(spec):
    with pytest.raises(ValueError):
        ipscan.parse_targets(spec)


def test_oversized_network_is_rejected():
    with pytest.raises(ValueError, match="limit"):
        ipscan.parse_targets("10.0.0.0/16")


def test_ping_command_uses_platform_units(monkeypatch):
    ip = ipaddress.IPv4Address("10.0.0.1")
    monkeypatch.setattr(ipscan.sys, "platform", "darwin")
    assert ipscan.ping_command(ip, 1.5)[-2] == "1500"
    monkeypatch.setattr(ipscan.sys, "platform", "linux")
    assert ipscan.ping_command(ip, 1.5)[-2] == "2"


def test_main_rejects_bad_target(capsys):
    with pytest.raises(SystemExit) as exc:
        ipscan.main(["bogus"])
    assert exc.value.code == 2
    assert "invalid" in capsys.readouterr().err


def test_scan_yields_only_live_hosts(monkeypatch):
    live = {ipaddress.IPv4Address("10.0.0.2")}
    monkeypatch.setattr(ipscan, "is_up", lambda ip, timeout: ip in live)
    monkeypatch.setattr(ipscan, "lookup_name", lambda ip: "box")
    targets = ipscan.parse_targets("10.0.0.0/29")
    assert list(ipscan.scan(targets, workers=4)) == [(ipaddress.IPv4Address("10.0.0.2"), "box")]


def test_scan_stops_when_asked(monkeypatch):
    import threading

    stop = threading.Event()
    seen = []

    def fake_is_up(ip, timeout):
        seen.append(ip)
        stop.set()  # ask for a stop after the first ping finishes
        return True

    monkeypatch.setattr(ipscan, "is_up", fake_is_up)
    monkeypatch.setattr(ipscan, "lookup_name", lambda ip: "")
    targets = ipscan.parse_targets("10.0.0.0/24")
    results = list(ipscan.scan(targets, workers=1, stop=stop))
    assert len(results) <= 1
    assert len(seen) < len(targets)


def test_range_with_last_octet_end():
    hosts = ipscan.parse_targets("192.168.1.100-110")
    assert [str(h) for h in hosts] == [f"192.168.1.{n}" for n in range(100, 111)]


def test_range_with_full_end_address():
    hosts = ipscan.parse_targets("10.0.0.5-10.0.0.7")
    assert [str(h) for h in hosts] == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]


@pytest.mark.parametrize("spec", ["192.168.1.110-100", "192.168.1.1-", "192.168.1.1-300", "x-5"])
def test_invalid_range_is_rejected(spec):
    with pytest.raises(ValueError):
        ipscan.parse_targets(spec)


def test_range_over_limit_is_rejected():
    with pytest.raises(ValueError, match="limit"):
        ipscan.parse_targets("10.0.0.0-10.0.20.0")


def test_ping_time_is_read_from_output(monkeypatch):
    class Done:
        stdout = "64 bytes from 10.0.0.1: icmp_seq=0 ttl=64 time=12.345 ms\n"

    monkeypatch.setattr(ipscan.subprocess, "run", lambda *a, **k: Done())
    assert ipscan.ping_time(ipaddress.IPv4Address("10.0.0.1")) == 12.345


def test_ping_time_none_without_reply(monkeypatch):
    class Done:
        stdout = "Request timeout for icmp_seq 0\n"

    monkeypatch.setattr(ipscan.subprocess, "run", lambda *a, **k: Done())
    assert ipscan.ping_time(ipaddress.IPv4Address("10.0.0.1")) is None
