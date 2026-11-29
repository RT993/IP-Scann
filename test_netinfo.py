import ipaddress

import netinfo

MACOS_ARP = """\
? (192.168.1.1) at 38:7:16:2b:20:6f on en0 ifscope [ethernet]
? (192.168.1.20) at b8:27:eb:12:34:56 on en0 ifscope [ethernet]
? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
"""

LINUX_NEIGH = """\
192.168.1.1 dev wlan0 lladdr 00:1a:11:aa:bb:cc REACHABLE
192.168.1.30 dev wlan0 lladdr 3c:22:fb:01:02:03 STALE
"""


def test_normalize_mac_pads_and_lowercases():
    assert netinfo.normalize_mac("38:7:16:2B:20:6F") == "38:07:16:2b:20:6f"


def test_parse_macos_arp_skips_incomplete_and_broadcast():
    assert netinfo.parse_arp(MACOS_ARP) == {
        "192.168.1.1": "38:07:16:2b:20:6f",
        "192.168.1.20": "b8:27:eb:12:34:56",
    }


def test_parse_ip_neigh_output():
    assert netinfo.parse_arp(LINUX_NEIGH)["192.168.1.30"] == "3c:22:fb:01:02:03"


def test_vendor_lookup_known_and_unknown():
    assert "Raspberry Pi" in netinfo.vendor_for("b8:27:eb:12:34:56")
    assert netinfo.vendor_for("28:6f:b9:00:00:01").startswith("Nokia")
    assert netinfo.vendor_for("00:99:88:77:66:55") == netinfo.UNKNOWN
    assert netinfo.vendor_for(netinfo.UNKNOWN) == netinfo.UNKNOWN


def test_locally_administered_mac_is_flagged_as_private():
    assert netinfo.vendor_for("02:11:22:33:44:55") == "private/random MAC"


def test_guess_kind_from_vendor():
    assert netinfo.guess_kind("Sony Interactive Entertainment Inc.") == "game console"
    assert netinfo.guess_kind("FREEBOX SAS") == "router"
    assert netinfo.guess_kind("private/random MAC") == netinfo.PRIVATE_MAC_KIND
    assert netinfo.guess_kind("Some Unknown Vendor") == netinfo.UNKNOWN
    assert netinfo.guess_kind(netinfo.UNKNOWN) == netinfo.UNKNOWN


def test_gather_fills_mac_vendor_type_and_ping(monkeypatch):
    monkeypatch.setattr(netinfo, "arp_table", lambda: {"192.168.1.1": "00:1b:63:0a:0b:0c"})
    monkeypatch.setattr(netinfo, "local_addresses", lambda: {})
    found = [(ipaddress.IPv4Address("192.168.1.1"), "dns-name")]
    info = netinfo.gather(found, latencies={"192.168.1.1": 3.25})[0]
    assert info.mac == "00:1b:63:0a:0b:0c"
    assert info.vendor.startswith("Apple")
    assert info.kind == "Apple device"
    assert info.ping == "3.2 ms"


def test_gather_marks_missing_ping_as_not_available(monkeypatch):
    monkeypatch.setattr(netinfo, "arp_table", lambda: {})
    monkeypatch.setattr(netinfo, "local_addresses", lambda: {})
    found = [(ipaddress.IPv4Address("192.168.1.9"), "")]
    info = netinfo.gather(found)[0]
    assert info.mac == netinfo.UNKNOWN
    assert info.ping == netinfo.NOT_AVAILABLE


def test_format_row_has_ip_mac_vendor_type_and_ping():
    info = netinfo.HostInfo(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff",
                            vendor="Apple", kind="router", ping="2.0 ms")
    row = netinfo.format_row(info)
    assert "192.168.1.1" in row and "aa:bb:cc:dd:ee:ff" in row
    assert "Apple" in row and "router" in row and "2.0 ms" in row


def test_header_has_the_four_columns():
    assert netinfo.HEADER.split() == ["IP", "MAC", "VENDOR", "TYPE", "PING"]


def test_default_network_from_ifconfig(monkeypatch):
    ifconfig = (
        "lo0: flags=8049\n\tinet 127.0.0.1 netmask 0xff000000\n"
        "en0: flags=8863\n\tinet 192.168.1.203 netmask 0xffffff00 broadcast 192.168.1.255\n"
    )

    class Done:
        stdout = ifconfig

    monkeypatch.setattr(netinfo.subprocess, "run", lambda *a, **k: Done())
    assert netinfo.default_network() == "192.168.1.0/24"
