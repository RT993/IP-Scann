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
    table = netinfo.parse_arp(MACOS_ARP)
    assert table == {
        "192.168.1.1": "38:07:16:2b:20:6f",
        "192.168.1.20": "b8:27:eb:12:34:56",
    }


def test_parse_ip_neigh_output():
    table = netinfo.parse_arp(LINUX_NEIGH)
    assert table["192.168.1.30"] == "3c:22:fb:01:02:03"


def test_vendor_lookup_known_and_unknown():
    assert "Raspberry Pi" in netinfo.vendor_for("b8:27:eb:12:34:56")
    assert netinfo.vendor_for("28:6f:b9:00:00:01").startswith("Nokia")
    assert netinfo.vendor_for("00:99:88:77:66:55") == netinfo.UNKNOWN
    assert netinfo.vendor_for(netinfo.UNKNOWN) == netinfo.UNKNOWN


def test_locally_administered_mac_is_flagged_as_private():
    # second bit of the first octet set -> random/virtual address
    assert netinfo.vendor_for("02:11:22:33:44:55") == "private/random MAC"


def test_gather_marks_remote_traffic_not_available(monkeypatch):
    monkeypatch.setattr(netinfo, "arp_table", lambda: {"192.168.1.1": "00:1b:63:0a:0b:0c"})
    monkeypatch.setattr(netinfo, "local_addresses", lambda: {"192.168.1.50": "98:46:0a:8a:27:90"})
    found = [
        (ipaddress.IPv4Address("192.168.1.1"), "router"),
        (ipaddress.IPv4Address("192.168.1.50"), "me"),
    ]
    infos = netinfo.gather(found, before=(0, 0), after=(1_500_000, 500_000))
    router, me = infos
    assert router.mac == "00:1b:63:0a:0b:0c"
    assert me.mac == "98:46:0a:8a:27:90"
    assert router.vendor.startswith("Apple")
    assert router.traffic == netinfo.NOT_AVAILABLE
    assert me.traffic == "2.00 MB"


def test_format_row_has_all_columns():
    info = netinfo.HostInfo(ip="192.168.1.1", name="router", mac="aa:bb:cc:dd:ee:ff",
                            vendor="Apple", traffic="n/a")
    row = netinfo.format_row(info)
    assert "192.168.1.1" in row and "aa:bb:cc:dd:ee:ff" in row
    assert "Apple" in row and "n/a" in row and "router" in row


def test_default_network_from_ifconfig(monkeypatch):
    ifconfig = (
        "lo0: flags=8049\n\tinet 127.0.0.1 netmask 0xff000000\n"
        "en0: flags=8863\n\tinet 192.168.1.203 netmask 0xffffff00 broadcast 192.168.1.255\n"
    )

    class Done:
        stdout = ifconfig

    monkeypatch.setattr(netinfo.subprocess, "run", lambda *a, **k: Done())
    assert netinfo.default_network() == "192.168.1.0/24"
