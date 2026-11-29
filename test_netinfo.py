import ipaddress
import struct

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


def test_guess_kind_from_vendor():
    assert netinfo.guess_kind("Sony Interactive Entertainment Inc.") == "game console"
    assert netinfo.guess_kind("FREEBOX SAS") == "router"
    assert netinfo.guess_kind("private/random MAC") == netinfo.PRIVATE_MAC_KIND
    assert netinfo.guess_kind("Some Unknown Vendor") == netinfo.UNKNOWN
    assert netinfo.guess_kind(netinfo.UNKNOWN) == netinfo.UNKNOWN


def test_saved_names_round_trip(tmp_path):
    path = tmp_path / "names.json"
    assert netinfo.load_names(path) == {}
    netinfo.save_name("AA:BB:CC:DD:EE:0F", "Living room TV", path)
    netinfo.save_name("00:11:22:33:44:55", "Printer", path)
    assert netinfo.load_names(path) == {
        "aa:bb:cc:dd:ee:0f": "Living room TV",
        "00:11:22:33:44:55": "Printer",
    }


def _encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def test_mdns_query_asks_for_reverse_name():
    query = netinfo.build_ptr_query("192.168.1.18")
    assert query.startswith(b"\x00\x00\x00\x00\x00\x01")  # one question
    assert _encode_name("18.1.168.192.in-addr.arpa") in query


def test_mdns_response_parsed_and_compressed_name_followed():
    # header: response flag set, one answer
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    owner = _encode_name("18.1.168.192.in-addr.arpa")
    target = _encode_name("living-room-tv.local")
    answer = owner + struct.pack(">HHIH", 12, 0x8001, 120, len(target)) + target
    packet = header + answer
    assert netinfo.parse_ptr_records(packet) == [
        ("18.1.168.192.in-addr.arpa", "living-room-tv.local")
    ]


def test_mdns_response_with_pointer_name():
    # the target points back at the owner name stored earlier in the packet
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    owner = _encode_name("18.1.168.192.in-addr.arpa")
    answer = owner + struct.pack(">HHIH", 12, 0x8001, 120, 2) + b"\xc0\x0c"
    records = netinfo.parse_ptr_records(header + answer)
    assert records == [("18.1.168.192.in-addr.arpa", "18.1.168.192.in-addr.arpa")]


def test_garbage_packet_gives_no_records():
    assert netinfo.parse_ptr_records(b"\x00\x01") == []
    assert netinfo.parse_ptr_records(b"\x00" * 12) == []


def test_gather_uses_saved_name_latency_and_type(monkeypatch):
    monkeypatch.setattr(netinfo, "arp_table", lambda: {"192.168.1.1": "00:1b:63:0a:0b:0c"})
    monkeypatch.setattr(netinfo, "local_addresses", lambda: {})
    found = [(ipaddress.IPv4Address("192.168.1.1"), "dns-name")]
    infos = netinfo.gather(
        found, None, None,
        latencies={"192.168.1.1": 3.25},
        names={"00:1b:63:0a:0b:0c": "Main router"},
    )
    info = infos[0]
    assert info.name == "Main router"
    assert info.ping == "3.2 ms"
    assert info.kind == "Apple device"


def test_gather_falls_back_to_dns_name_without_saved_name(monkeypatch):
    monkeypatch.setattr(netinfo, "arp_table", lambda: {})
    monkeypatch.setattr(netinfo, "local_addresses", lambda: {})
    found = [(ipaddress.IPv4Address("192.168.1.9"), "dns-name")]
    info = netinfo.gather(found, None, None)[0]
    assert info.name == "dns-name"
    assert info.ping == netinfo.NOT_AVAILABLE
