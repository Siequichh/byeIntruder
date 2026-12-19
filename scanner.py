"""LAN scanner: discover devices via ping sweep + ARP table.

Router-independent — works on any network. No npcap, no admin rights: we shell
out to the OS `ping`, `arp` and `route` so it runs anywhere Python runs.
"""
from __future__ import annotations

import concurrent.futures
import html
import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

_IS_WINDOWS = platform.system() == "Windows"
# Without this, every ping/arp flashes a console window when running as a windowed .exe.
_NO_WINDOW = {"creationflags": subprocess.CREATE_NO_WINDOW} if _IS_WINDOWS else {}

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b")
# MACs that are never a real client (broadcast / IPv4 multicast / IPv6 multicast / empty).
_SKIP_PREFIXES = ("ff:ff:ff", "01:00:5e", "33:33:", "00:00:00")


def _run(cmd: list[str], timeout: float = 10) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, **_NO_WINDOW).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _ipkey(ip: str) -> tuple[int, ...]:
    return tuple(int(o) for o in ip.split("."))


# ---------------------------------------------------------------- parsing (pure)

def normalize_mac(mac: str) -> str:
    return mac.replace("-", ":").lower()


def parse_arp(text: str) -> dict[str, str]:
    """Parse `arp -a` / `ip neigh` output into {ip: mac}."""
    table: dict[str, str] = {}
    for line in text.splitlines():
        ipm = _IP_RE.search(line)
        macm = _MAC_RE.search(line)
        if not (ipm and macm):
            continue
        mac = normalize_mac(macm.group(1))
        if any(mac.startswith(p) for p in _SKIP_PREFIXES):
            continue
        table[ipm.group(1)] = mac
    return table


_WIN_ROUTE_RE = re.compile(
    r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)", re.M)


def parse_default_route(text: str) -> tuple[str, str]:
    """`route print -4` -> (own_ip, gateway) of the lowest-metric default route.
    Numeric columns only, so it works whatever the Windows display language is."""
    routes = [(int(metric), ip, gw) for gw, ip, metric in _WIN_ROUTE_RE.findall(text)]
    if not routes:
        return "", ""
    _, ip, gw = min(routes)
    return ip, gw


_LINUX_ROUTE_RE = re.compile(r"default via (\S+) dev (\S+)")


def parse_linux_route(text: str) -> tuple[str, str]:
    """`ip route show default` -> (gateway, device)."""
    m = _LINUX_ROUTE_RE.search(text)
    return (m.group(1), m.group(2)) if m else ("", "")


def mac_for_ip_in_ipconfig(text: str, ip: str) -> str:
    """MAC of the `ipconfig /all` adapter block that holds `ip` (language-independent)."""
    if not ip:
        return ""
    ip_re = re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?![\d])")
    for block in re.split(r"\n(?=\S)", text):
        if ip_re.search(block):
            m = _MAC_RE.search(block)  # Physical Address comes first in the block
            return normalize_mac(m.group(1)) if m else ""
    return ""


def is_private_mac(mac: str) -> bool:
    """Randomized "private Wi-Fi address" (locally administered bit). Phones and
    laptops use these by default, so there's no maker to look up."""
    try:
        return bool(int(mac[1], 16) & 2)
    except (ValueError, IndexError):
        return False


_VENDOR_NOISE = re.compile(
    r"\b(co|company|corp|corporate|corporation|inc|incorporated|ltd|limited|llc|gmbh|ag|bv|plc"
    r"|technologies|technology|tech|electronics|electronic|communications|communication"
    r"|international|intl|industrial|holdings|group|networks|systems|pte|pvt|private|b\.v"
    r"|europe|singapore|usa|america|asia)\b\.?", re.I)
_VENDOR_CITY = re.compile(
    r"^(shenzhen|guangdong|guangzhou|hangzhou|beijing|shanghai|dongguan|xiamen|zhejiang|fujian"
    r"|jiangsu|qingdao|chengdu|wuhan|suzhou|nanjing|tianjin|zhuhai|foshan|hunan|hubei|sichuan"
    r"|anhui|shandong|henan|jiangxi|liaoning)\s+", re.I)


def short_vendor(vendor: str) -> str:
    """'HUAWEI TECHNOLOGIES CO.,LTD' -> 'Huawei'; 'Shenzhen SDMC Technology CO.,Ltd.' -> 'SDMC'."""
    v = (vendor or "").strip()
    if not v or v.lower() == "unknown":
        return ""
    s = _VENDOR_CITY.sub("", v)
    s = re.sub(r"[,()]", " ", s)
    s = _VENDOR_NOISE.sub(" ", s)
    s = re.sub(r"\s+", " ", s).strip(" .,-")
    if not s:
        return v
    if s.isupper() and s.replace(" ", "").isalpha() and len(s) > 4:  # HUAWEI -> Huawei; keep ZTE, SDMC
        s = s.title()
    return s


def merge_by_mac(table: dict[str, str]) -> dict[str, list[str]]:
    """{ip: mac} -> {mac: [ips sorted]}: one entry per physical device."""
    out: dict[str, list[str]] = {}
    for ip in sorted(table, key=_ipkey):
        out.setdefault(table[ip], []).append(ip)
    return out


def gateway_impersonators(table: dict[str, str], gateway: str) -> list[str]:
    """Other IPs answering with the router's MAC — the tell of ARP spoofing.
    (A normal device with two IPs is NOT flagged; only copies of the router are.)"""
    gw_mac = table.get(gateway)
    if not gw_mac:
        return []
    return sorted((ip for ip, mac in table.items() if mac == gw_mac and ip != gateway), key=_ipkey)


_SSID_RE = re.compile(r"^\s*SSID\s*:\s*(.+?)\s*$", re.M)
_RSSI_RE = re.compile(r"^\s*Rssi\s*:\s*(-?\d+)", re.M | re.I)
_PCT_RE = re.compile(r":\s*(\d{1,3})\s*%")
_GHZ_RE = re.compile(r"\b(2\.4|5|6)\s*GHz", re.I)


def parse_netsh_wlan(text: str) -> dict:
    """`netsh wlan show interfaces` -> {ssid, rssi (dBm), band} for the connected adapter, or {}.
    Works in any Windows language: SSID/Rssi labels aren't translated; the signal % fallback
    only needs the '%' sign."""
    m = _SSID_RE.search(text)
    if not m:
        return {}  # not connected over Wi-Fi (cable, or Wi-Fi off)
    rssi = None
    r = _RSSI_RE.search(text)
    if r:
        rssi = int(r.group(1))
    else:
        p = _PCT_RE.search(text)
        if p:
            rssi = round(int(p.group(1)) / 2 - 100)  # Windows' own % <-> dBm mapping
    band = _GHZ_RE.search(text)
    return {"ssid": m.group(1), "rssi": rssi, "band": f"{band.group(1)} GHz" if band else ""}


def parse_iw_link(text: str) -> dict:
    """Linux `iw dev <if> link` -> {ssid, rssi, band} or {}."""
    ssid = re.search(r"SSID:\s*(.+)", text)
    if not ssid:
        return {}
    sig = re.search(r"signal:\s*(-?\d+)", text)
    freq = re.search(r"freq:\s*(\d+)", text)
    band = ""
    if freq:
        f = int(freq.group(1))
        band = "2.4 GHz" if f < 3000 else "5 GHz" if f < 5925 else "6 GHz"
    return {"ssid": ssid.group(1).strip(), "rssi": int(sig.group(1)) if sig else None, "band": band}


def signal_label(rssi) -> str:
    """Plain-language distance hint. Signal strength only gives a rough distance, never a direction."""
    if rssi is None:
        return ""
    if rssi >= -50:
        return "very close to the router"
    if rssi >= -65:
        return "near the router"
    if rssi >= -75:
        return "a few rooms from the router"
    return "far from the router"


def subnet_hosts(own_ip: str) -> list[str]:
    # ponytail: assumes a /24 (every home router default). A /16 would only be partly
    # swept; read the real prefix from the adapter if that ever matters.
    net = ipaddress.ip_network(own_ip + "/24", strict=False)
    return [str(h) for h in net.hosts()]


# ---------------------------------------------------------------- system probes

def network() -> dict:
    """The adapter that actually reaches the internet: ip, gateway, mac, iface."""
    ip = gw = mac = iface = ""
    if _IS_WINDOWS:
        ip, gw = parse_default_route(_run(["route", "print", "-4"]))
        mac = mac_for_ip_in_ipconfig(_run(["ipconfig", "/all"]), ip)
    else:
        gw, iface = parse_linux_route(_run(["ip", "route", "show", "default"]))
        if iface:
            m = _IP_RE.search(_run(["ip", "-4", "-o", "addr", "show", "dev", iface]))
            ip = m.group(1) if m else ""
            try:
                mac = Path(f"/sys/class/net/{iface}/address").read_text().strip().lower()
            except OSError:
                mac = ""
    if not ip:  # last resort: ask the OS which local IP it would route through
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))  # no packet is sent for UDP connect
                ip = s.getsockname()[0]
        except OSError:
            ip = ""
    if ip and not gw:
        gw = ip.rsplit(".", 1)[0] + ".1"
    return {"ip": ip, "gateway": gw, "mac": mac, "iface": iface}


def default_gateway() -> str:
    return network()["gateway"]


def wifi_link(net: dict | None = None) -> dict:
    """This computer's own Wi-Fi link (ssid, rssi, band), or {} when on cable."""
    if _IS_WINDOWS:
        return parse_netsh_wlan(_run(["netsh", "wlan", "show", "interfaces"]))
    iface = (net or network())["iface"]
    return parse_iw_link(_run(["iw", "dev", iface, "link"])) if iface else {}


def _ping(ip: str) -> None:
    cmd = (["ping", "-n", "1", "-w", "500", ip] if _IS_WINDOWS
           else ["ping", "-c", "1", "-W", "1", ip])
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=2, **_NO_WINDOW)
    except (subprocess.TimeoutExpired, OSError):
        pass  # ponytail: no reply just means no ARP entry; that's fine


def _ping_sweep(ips: list[str], progress=None) -> None:
    total, done, lock = len(ips), 0, threading.Lock()

    def one(ip: str) -> None:
        nonlocal done
        _ping(ip)
        with lock:
            done += 1
            n = done
        if progress and (n % 8 == 0 or n == total):
            try:
                progress(n, total)
            except Exception:
                pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
        list(ex.map(one, ips))


def arp_table(net: dict) -> dict[str, str]:
    """ARP entries of the real LAN adapter only (skips WSL/Hyper-V/VPN adapters)."""
    if _IS_WINDOWS:
        text = _run(["arp", "-a", "-N", net["ip"]]) if net["ip"] else ""
        return parse_arp(text or _run(["arp", "-a"]))
    if net["iface"]:
        text = _run(["ip", "neigh", "show", "dev", net["iface"]])
        if text:
            return parse_arp(text)
    return parse_arp(_run(["arp", "-a"]))


def _vendor_lookup():
    try:
        from mac_vendor_lookup import MacLookup  # first use caches the OUI list locally
        ml = MacLookup()
    except Exception:
        return lambda mac: ""

    def lookup(mac: str) -> str:
        try:
            return ml.lookup(mac)
        except Exception:
            return ""
    return lookup


def _hostname(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name
    except Exception:
        return ""


# ---------- UPnP / SSDP names (TVs, Chromecasts, printers, consoles) ----------
# Works on any router: devices announce themselves. ponytail: no mDNS (phones rarely
# answer reverse lookups); the router's own device list covers phones better.
_SSDP = (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\n'
         b"MX: 1\r\nST: ssdp:all\r\n\r\n")


def friendly_name(xml: str) -> str:
    m = re.search(r"<friendlyName>([^<]{1,80})</friendlyName>", xml or "")
    return html.unescape(m.group(1)).strip() if m else ""


def upnp_names(timeout: float = 2.0) -> dict[str, str]:
    """{ip: friendlyName} from devices that answer an SSDP search."""
    locs: dict[str, set[str]] = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.3)
            s.sendto(_SSDP, ("239.255.255.250", 1900))
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                try:
                    data, (ip, _) = s.recvfrom(65507)
                except socket.timeout:
                    continue
                m = re.search(rb"(?im)^location:\s*(\S+)", data)
                url = m.group(1).decode(errors="ignore") if m else ""
                # only ask a device about itself (never follow a LOCATION elsewhere)
                if url.startswith("http://") and urlparse(url).hostname == ip:
                    locs.setdefault(ip, set()).add(url)
    except OSError:
        return {}

    def name_of(urls):
        for url in sorted(urls)[:4]:
            try:
                with urllib.request.urlopen(url, timeout=2) as r:
                    n = friendly_name(r.read(65536).decode(errors="ignore"))
                if n:
                    return n
            except Exception:
                continue
        return ""
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        names = dict(zip(locs, ex.map(name_of, locs.values())))
    return {ip: n for ip, n in names.items() if n}


def scan(progress=None) -> dict:
    """Sweep the LAN. Returns {devices, network, impersonators, error}.
    Each device: ip, ips, mac, vendor, hostname, private, is_self, is_gateway."""
    net = network()
    if not net["ip"]:
        return {"devices": [], "network": net, "impersonators": [], "wifi": {},
                "error": "You don't seem to be connected to a network."}

    bg = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    upnp = bg.submit(upnp_names)  # listens while the sweep runs
    _ping_sweep(subnet_hosts(net["ip"]), progress)
    table = arp_table(net)
    if net["mac"]:
        table[net["ip"]] = net["mac"]

    groups = merge_by_mac(table)
    lookup = _vendor_lookup()
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        names = list(ex.map(lambda ips: _hostname(ips[0]), groups.values()))

    upnp_by_ip = upnp.result()
    bg.shutdown()
    devices = []
    for (mac, ips), hostname in zip(groups.items(), names):
        hostname = hostname or next((upnp_by_ip[i] for i in ips if i in upnp_by_ip), "")
        private = is_private_mac(mac)
        devices.append({
            "ip": ips[0],
            "ips": ips,
            "mac": mac,
            "vendor": "" if private else short_vendor(lookup(mac)),
            "hostname": hostname,
            "private": private,
            "is_self": net["ip"] in ips,
            "is_gateway": net["gateway"] in ips,
        })
    devices.sort(key=lambda d: _ipkey(d["ip"]))
    wifi = wifi_link(net)
    for d in devices:
        d["rssi"] = wifi.get("rssi") if d["is_self"] else None
    return {"devices": devices, "network": net, "wifi": wifi,
            "impersonators": gateway_impersonators(table, net["gateway"]), "error": ""}


if __name__ == "__main__":
    res = scan()
    print("network:", res["network"], res["error"])
    for d in res["devices"]:
        tag = " (you)" if d["is_self"] else " (router)" if d["is_gateway"] else ""
        extra = f' +{len(d["ips"]) - 1}' if len(d["ips"]) > 1 else ""
        kind = "private address" if d["private"] else d["vendor"]
        print(f'{d["ip"] + extra:<20} {d["mac"]}  {kind:<22} {d["hostname"]}{tag}')
    if res["impersonators"]:
        print("!! router MAC also on:", res["impersonators"])
