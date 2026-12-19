"""Parsing logic tests. Run: python -m pytest   (or: python tests/test_scanner.py)"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from scanner import (parse_arp, normalize_mac, parse_default_route, parse_linux_route,
                     mac_for_ip_in_ipconfig, is_private_mac, short_vendor, merge_by_mac,
                     gateway_impersonators, subnet_hosts, parse_netsh_wlan, parse_iw_link,
                     signal_label)

WINDOWS_ARP = """
Interface: 192.168.100.142 --- 0xe
  Internet Address      Physical Address      Type
  192.168.100.1         3c-93-f4-a1-11-02     dynamic
  192.168.100.6         b0-b3-69-a2-12-03     dynamic
  192.168.100.17        b0-b3-69-a2-12-03     dynamic
  192.168.100.255       ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""

UNIX_NEIGH = """
192.168.1.1 lladdr a1:b2:c3:d4:e5:f6 REACHABLE
192.168.1.42 lladdr 00:11:22:33:44:55 STALE
192.168.1.99 FAILED
"""

# Real shape of `route print -4` (a VPN default route with a worse metric too).
ROUTE_PRINT = """
IPv4 Route Table
===========================================================================
Rutas activas:
Destino de red        Máscara de red   Puerta de enlace   Interfaz  Métrica
          0.0.0.0          0.0.0.0      10.8.0.1        10.8.0.5     50
          0.0.0.0          0.0.0.0    192.168.100.1  192.168.100.142     30
        127.0.0.0        255.0.0.0         En vínculo         127.0.0.1    331
"""

# `ipconfig /all` in Spanish: a Hyper-V adapter first, then the real Wi-Fi.
IPCONFIG = """
Adaptador de Ethernet vEthernet (WSL (Hyper-V firewall)):

   Descripción . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   Dirección física. . . . . . . . . : 00-15-5D-A3-13-04
   Dirección IPv4. . . . . . . . . . : 172.29.0.1(Preferido)

Adaptador de LAN inalámbrica Wi-Fi:

   Dirección física. . . . . . . . . : 2C-98-11-A4-14-05
   Dirección IPv4. . . . . . . . . . : 192.168.100.142(Preferido)
   Puerta de enlace predeterminada . : 192.168.100.1
   DUID de cliente DHCPv6. . . . . . : 00-01-00-01-2C-3A-11-22-33-a5-15-06
"""


def test_parse_windows_arp():
    t = parse_arp(WINDOWS_ARP)
    assert t["192.168.100.1"] == "3c:93:f4:a1:11:02", t
    assert "192.168.100.255" not in t and "224.0.0.22" not in t, "broadcast/multicast dropped"


def test_parse_linux_neigh():
    t = parse_arp(UNIX_NEIGH)
    assert t == {"192.168.1.1": "a1:b2:c3:d4:e5:f6", "192.168.1.42": "00:11:22:33:44:55"}, t


def test_normalize():
    assert normalize_mac("AB-CD-EF-A6-16-07") == "ab:cd:ef:a6:16:07"


def test_default_route_picks_lowest_metric():
    assert parse_default_route(ROUTE_PRINT) == ("192.168.100.142", "192.168.100.1")
    assert parse_default_route("no routes here") == ("", "")


def test_linux_route():
    assert parse_linux_route("default via 192.168.1.1 dev wlan0 proto dhcp metric 600") == \
        ("192.168.1.1", "wlan0")


def test_own_mac_from_ipconfig_skips_virtual_adapters():
    assert mac_for_ip_in_ipconfig(IPCONFIG, "192.168.100.142") == "2c:98:11:a4:14:05"
    assert mac_for_ip_in_ipconfig(IPCONFIG, "192.168.100.14") == "", "no partial IP match"


def test_private_mac():
    assert is_private_mac("9e:f2:d9:a7:17:08")
    assert is_private_mac("da:4e:19:a8:18:09")
    assert not is_private_mac("2c:98:11:a4:14:05")
    assert not is_private_mac("3c:93:f4:a1:11:02")


def test_short_vendor():
    assert short_vendor("HUAWEI TECHNOLOGIES CO.,LTD") == "Huawei"
    assert short_vendor("Shenzhen SDMC Technology CO.,Ltd.") == "SDMC"
    assert short_vendor("Earda Technologies co Ltd") == "Earda"
    assert short_vendor("Apple, Inc.") == "Apple"
    assert short_vendor("Samsung Electronics Co.,Ltd") == "Samsung"
    assert short_vendor("TP-LINK TECHNOLOGIES CO.,LTD.") == "TP-LINK"
    assert short_vendor("ZTE Corporation") == "ZTE"
    assert short_vendor("HUNAN FN-LINK TECHNOLOGY LIMITED") == "FN-LINK"
    assert short_vendor("TPVision Europe B.V") == "TPVision"
    assert short_vendor("CLOUD NETWORK TECHNOLOGY SINGAPORE PTE. LTD.") == "Cloud Network"
    assert short_vendor("Honor Device Co., Ltd.") == "Honor Device"
    assert short_vendor("Unknown") == "" and short_vendor("") == ""


def test_merge_by_mac():
    t = parse_arp(WINDOWS_ARP)
    m = merge_by_mac(t)
    assert m["b0:b3:69:a2:12:03"] == ["192.168.100.6", "192.168.100.17"], m
    assert len(m) == 2


def test_only_router_copies_are_flagged():
    t = parse_arp(WINDOWS_ARP)
    assert gateway_impersonators(t, "192.168.100.1") == [], "a box with 2 IPs is normal"
    t["192.168.100.66"] = "3c:93:f4:a1:11:02"  # someone answering as the router
    assert gateway_impersonators(t, "192.168.100.1") == ["192.168.100.66"]


def test_huawei_login_page_counters():
    from routers.huawei_hg8145 import parse_login_page
    page = """<input id="txt_Password" type="password">
      var FailStat = '0'; var LoginTimes = '1'; var LockLeftTime = '0';
      var errloginlockNum = '3'; var Var_DefaultLang = 'english'; var CfgMode = 'COMMON4';"""
    info = parse_login_page(page)
    assert info == {"is_login_page": True, "lock_left": 0, "login_times": 1, "lock_after": 3,
                    "lang": "english", "cfg_mode": "COMMON4"}, info
    assert parse_login_page("<frameset>logged in</frameset>")["is_login_page"] is False


NETSH_EN = """
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : HomeNetwork
    AP BSSID               : 3c:93:f4:a9:19:0a
    Band                   : 5 GHz
    Signal                 : 77%
    Rssi                   : -66
"""
# Spanish Windows, older build without an Rssi line: falls back to the % value.
NETSH_ES_NO_RSSI = """
    Nombre                 : Wi-Fi
    Estado                 : conectado
    SSID                   : CasaLopez
    BSSID de AP            : aa:bb:cc:dd:ee:ff
    Señal                  : 80%
"""


def test_netsh_wlan():
    assert parse_netsh_wlan(NETSH_EN) == {"ssid": "HomeNetwork", "rssi": -66, "band": "5 GHz"}
    assert parse_netsh_wlan(NETSH_ES_NO_RSSI) == {"ssid": "CasaLopez", "rssi": -60, "band": ""}
    assert parse_netsh_wlan("    State : disconnected") == {}, "on cable / Wi-Fi off -> no map anchor"


def test_iw_link_and_labels():
    t = "Connected to aa:bb\n\tSSID: Home\n\tfreq: 5180\n\tsignal: -48 dBm\n"
    assert parse_iw_link(t) == {"ssid": "Home", "rssi": -48, "band": "5 GHz"}
    assert signal_label(-48) == "very close to the router"
    assert signal_label(-66) == "a few rooms from the router"
    assert signal_label(None) == ""


def test_subnet():
    hosts = subnet_hosts("192.168.100.142")
    assert len(hosts) == 254 and hosts[0] == "192.168.100.1" and hosts[-1] == "192.168.100.254"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok  {name}")
    print("all passed")


def test_friendly_name():
    from scanner import friendly_name
    xml = "<root><device><friendlyName>Living Room TV &amp; Sound</friendlyName></device></root>"
    assert friendly_name(xml) == "Living Room TV & Sound"
    assert friendly_name("<root/>") == ""
