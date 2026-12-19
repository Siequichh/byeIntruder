"""Huawei HG8145X6 / HG814x ONT adapter.

Login is implemented from the router's own login page (CfgMode COMMON4 firmware):
  1. POST /asp/GetRandCount.asp            -> one-time token (comes with a UTF-8 BOM)
  2. cookie  Cookie=body:Language:<lang>:id=-1
  3. POST /login.cgi  UserName, PassWord=base64(password), Language, x.X_HW_Token
  4. success = the panel no longer serves the login form.
Other firmwares (CfgMode DVODACOM2WIFI) use PBKDF2+SHA256 via /asp/GetRandInfo.asp; not
handled yet — login reports a clear failure and Kick out falls back to manual steps.

The router LOCKS logins after a few wrong attempts (errloginlockNum, usually 3). We read
its counters from the login page BEFORE trying, so the app never burns attempts while
it's locked, and we tell the user how many tries are left.

Kick out = Wi-Fi MAC filter in block-list mode, one rule per SSID (requests taken from the
panel's own JS and verified on HG8145X6-10). Changing the Wi-Fi password is NOT confirmed
yet, so it returns ok=False with Huawei-specific manual steps (no blind POSTs).
"""
from __future__ import annotations

import base64
import re

import requests

from .base import RouterAdapter, ActionResult, block_steps, unblock_steps, pw_steps

try:
    import urllib3
    urllib3.disable_warnings()
except Exception:
    pass

_VAR = r"var\s+{}\s*=\s*'([^']*)'"


def _var(html: str, name: str, default: str = "") -> str:
    m = re.search(_VAR.format(name), html)
    return m.group(1) if m else default


def _int(s: str, default: int = 0) -> int:
    try:
        return int(s)
    except (TypeError, ValueError):
        return default


def parse_login_page(html: str) -> dict:
    """Counters the login page exposes. Pure, testable."""
    return {
        "is_login_page": "txt_Password" in html,
        "lock_left": _int(_var(html, "LockLeftTime")),          # seconds
        "login_times": _int(_var(html, "LoginTimes")),          # failed attempts so far
        "lock_after": _int(_var(html, "errloginlockNum"), 3),
        "lang": _var(html, "Var_DefaultLang", "english") or "english",
        "cfg_mode": _var(html, "CfgMode").upper(),
    }


def login_succeeded(resp, session) -> bool:
    """login.cgi answers a good login with a session cookie (Cookie=sid=...) and/or a
    script that jumps to /index.asp; a bad one bounces back to the login page."""
    if any("sid=" in (c.value or "") for c in session.cookies):
        return True
    if "sid=" in resp.headers.get("Set-Cookie", ""):
        return True
    body = resp.text or ""
    return "index.asp" in body and "txt_Password" not in body


def _unescape(s: str) -> str:
    """The panel writes strings as JS \\xNN escapes ("192\\x2e168...")."""
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)


_MF_PAGE = "html/bbsp/wlanmacfilter/wlanmacfilter.asp"
_MF_SET = "set.cgi?x=InternetGatewayDevice.X_HW_Security"
_MF_ADD = "add.cgi?x=InternetGatewayDevice.X_HW_Security.WLANMacFilter"
_MF_DEL = "del.cgi?x=InternetGatewayDevice.X_HW_Security.WLANMacFilter"


def parse_mac_filter(html: str) -> dict:
    """State of the Wi-Fi MAC filter page. Pure, testable."""
    tok = re.search(r'id="hwonttoken"\s+value="([^"]*)"', html)
    rules = [{"domain": _unescape(d), "ssid": _unescape(s), "mac": _unescape(m).lower()}
             for d, s, _name, m in re.findall(
                 r'new stMacFilter\("([^"]*)","([^"]*)","([^"]*)","([^"]*)"\)', html)]
    # Wi-Fi networks the filter applies to: WLANConfiguration.N -> option value "SSID-N"
    ssids = ["SSID-" + n for n in re.findall(
        r'new stSsidBandInfo\("[^"]*WLANConfiguration(?:\.|\\x2e)(\d+)"', html)]
    return {"enabled": _var(html, "enableFilter") == "1", "whitelist": _var(html, "Mode") == "1",
            "rules": rules, "ssids": ssids, "token": tok.group(1) if tok else ""}


def parse_stations(text: str) -> dict[str, int]:
    """{mac: rssi} from getassociateddeviceinfo.asp (Wi-Fi clients on every band)."""
    out = {}
    for args in re.findall(r"new stAssociatedDevice\(([^)]*)\)", text):
        f = [_unescape(a) for a in re.findall(r'"([^"]*)"', args)]
        if len(f) > 5 and re.fullmatch(r"-?\d+", f[5]) and int(f[5]) < 0:
            out[f[1].lower()] = int(f[5])
    return out


def _kind(vendor_class: str) -> str:
    """DHCP vendor class -> what the device is ("android-dhcp-14" -> "Android 14")."""
    m = re.match(r"android-dhcp-(\d+)", vendor_class)
    if m:
        return f"Android {m.group(1)}"
    if vendor_class.startswith("MSFT"):
        return "Windows PC"
    return {"HWAP": "Huawei Wi-Fi mesh point"}.get(vendor_class, "")


def parse_lan_devices(text: str) -> dict[str, dict]:
    """{mac: {hostname, kind, link}} from GetLanUserDevInfo.asp: every device the router
    knows, wired or Wi-Fi, with the name it gave over DHCP. Online devices only."""
    devs = []
    for args in re.findall(r"new USERDevice(?:New)?\(([^)]*)\)", text):
        f = [_unescape(a) for a in re.findall(r'"([^"]*)"', args)]
        if len(f) >= 14 and f[6] == "Online":
            devs.append({"mac": f[2].lower(), "port": f[3], "vclass": f[5],
                         "hostname": f[13] or f[9]})  # alias set in the panel, else DHCP name
    # Devices behind a mesh point show up on the LAN port the mesh point is plugged into.
    meshes = {d["port"]: d["hostname"] or "a mesh point" for d in devs if d["vclass"] == "HWAP"}
    out = {}
    for d in devs:
        port = d["port"]
        if port.startswith("SSID"):
            # ponytail: Huawei numbers SSID1-4 as 2.4 GHz and SSID5-8 as 5 GHz
            link, via = ("Wi-Fi 5 GHz" if port[4:] >= "5" else "Wi-Fi 2.4 GHz"), ""
        elif port in meshes and d["vclass"] != "HWAP":
            link, via = f"through {meshes[port]} (mesh point)", meshes[port]
        else:
            link, via = f"cable, port {port.replace('LAN', 'LAN ')}", ""
        out[d["mac"]] = {"hostname": d["hostname"], "kind": _kind(d["vclass"]),
                         "link": link, "via": via}
    return out


def parse_mesh_points(html: str) -> list[tuple[str, list[str]]]:
    """[(instance, ["2.4G", "5G"])] for online mesh points in wlancoverinfo.asp."""
    out = []
    for args in re.findall(r"new stApDevice\(([^)]*)\)", html):
        f = [_unescape(a) for a in re.findall(r'"([^"]*)"', args)]
        if len(f) > 9 and f[8] == "1":  # ApOnlineFlag
            inst = f[0].rsplit(".", 1)[-1]
            out.append((inst, [b for b in f[9].split(",") if b in ("2.4G", "5G")]))
    return out


def parse_mesh_stations(text: str) -> dict[str, int]:
    """{mac: rssi} from WlanGetApSta.asp (Wi-Fi clients of one mesh point, one band)."""
    out = {}
    for args in re.findall(r"new ApSsidStation\(([^)]*)\)", text):
        f = [_unescape(a) for a in re.findall(r'"([^"]*)"', args)]
        if len(f) > 4 and re.fullmatch(r"-\d+", f[4]):
            out[f[0].lower()] = int(f[4])
    return out


class HuaweiHG8145(RouterAdapter):
    name = "huawei_hg8145"
    display_name = "Huawei HG8145 / HG814x (ONT)"
    brand = "huawei"
    automates = True       # Wi-Fi MAC filter, verified on HG8145X6-10 (COMMON4)
    reads_signals = True   # station list with RSSI

    def __init__(self, url: str, user: str = "", password: str = ""):
        super().__init__(url, user, password)
        self.s = requests.Session()
        self.s.verify = False
        self.s.headers.update({"Referer": self.url + "/", "User-Agent": "ByeIntruder"})

    def _page(self) -> dict:
        return parse_login_page(self.s.get(self.url + "/", timeout=8).text)

    def login(self) -> bool:
        self.last_error = ""
        try:
            info = self._page()
        except requests.RequestException:
            self.last_error = "Can't reach the router."
            return False
        if not info["is_login_page"]:
            return True  # already logged in with this session
        if info["lock_left"] > 0:
            self.last_error = (f"The router locked its login after too many wrong attempts. "
                               f"Try again in {info['lock_left']} seconds.")
            return False
        if not (self.user and self.password):
            self.last_error = "Enter the router's admin user and password first."
            return False
        if info["cfg_mode"] == "DVODACOM2WIFI":
            self.last_error = "This router firmware uses a login ByeIntruder doesn't support yet."
            return False

        lang = info["lang"]
        try:
            self.s.cookies.set("Cookie", f"body:Language:{lang}:id=-1", path="/")
            token = self.s.post(self.url + "/asp/GetRandCount.asp", timeout=8).text
            token = token.lstrip("﻿").strip()
            r = self.s.post(self.url + "/login.cgi", timeout=8, allow_redirects=False, data={
                "UserName": self.user,
                "PassWord": base64.b64encode(self.password.encode()).decode(),
                "Language": lang,
                "x.X_HW_Token": token,
            })
            # NOTE: "/" ALWAYS serves the login form on this firmware, even with a valid
            # session — success has to be judged from login.cgi's answer and /index.asp.
            if login_succeeded(r, self.s) and self._index_ok():
                return True
            after = self._page()
        except requests.RequestException:
            self.last_error = "The router stopped answering during login."
            return False

        if after["lock_left"] > 0:
            self.last_error = (f"Wrong user or password. The router is now locked for "
                               f"{after['lock_left']} seconds.")
        elif after["login_times"] > info["login_times"]:
            left = max(0, after["lock_after"] - after["login_times"])
            self.last_error = (f"The router says the user or password is wrong "
                               f"({left} tries left before it locks for a while). If you typed "
                               f"exactly what's on the sticker, your internet provider most "
                               f"likely changed it. Ask them for the router's admin login.")
        else:
            # Rejected without counting a wrong password.
            self.last_error = ("The router didn't accept a new session, but it didn't count a wrong "
                               "password either. Huawei routers usually allow one admin at a time: "
                               "log out of the router page in your browser (or close it and wait a "
                               "minute), then try again.")
        return False

    def _index_ok(self) -> bool:
        r = self.s.get(self.url + "/index.asp", timeout=8, allow_redirects=False)
        return r.status_code == 200 and "txt_Password" not in r.text

    # ---------- Wi-Fi MAC filter (Advanced > Security > Wi-Fi MAC Filtering) ----------
    # Requests copied from the panel's own wlanmacfilter.asp JS (AddSubmitParam,
    # SubmitForm, OnDeleteButtonClick). Every change is re-read from the page to confirm.
    def _filter(self) -> dict:
        return parse_mac_filter(self.s.get(self.url + "/" + _MF_PAGE, timeout=10).text)

    def _post(self, cgi: str, data: dict, token: str) -> None:
        self.s.post(f"{self.url}/{cgi}&RequestFile={_MF_PAGE}", timeout=10,
                    data={**data, "x.X_HW_Token": token})

    def block(self, mac: str) -> ActionResult:
        mac = mac.lower()

        def manual(why: str) -> ActionResult:
            return ActionResult(False, why + " Do it by hand:",
                                block_steps(self.url, mac, self.brand))
        try:
            if not self.login():
                return manual(self.last_error or "Couldn't log in to the router.")
            f = self._filter()
            if f["enabled"] and f["whitelist"]:
                return manual("Your router's Wi-Fi MAC filter is in allow-list mode, so a block "
                              "list would do nothing. Remove the device from the allow list.")
            if not f["ssids"]:
                return manual("Couldn't read your Wi-Fi networks from the router.")
            if not f["enabled"]:  # turn the filter on, as a block list (policy 0)
                self._post(_MF_SET, {"x.WlanMacFilterRight": 1, "x.WlanMacFilterPolicy": 0},
                           f["token"])
                f = self._filter()
            done = {r["ssid"] for r in f["rules"] if r["mac"] == mac}
            for ssid in f["ssids"]:  # one rule per Wi-Fi network (2.4 GHz and 5 GHz)
                if ssid not in done:
                    self._post(_MF_ADD, {"x.SourceMACAddress": mac.upper(), "x.SSIDName": ssid,
                                         "x.DeviceName": "ByeIntruder", "x.Enable": 1},
                               f["token"])
                    f = self._filter()
        except requests.RequestException:
            return manual("The router stopped answering.")
        if f["enabled"] and set(f["ssids"]) <= {r["ssid"] for r in f["rules"] if r["mac"] == mac}:
            return ActionResult(True, "Blocked on your router.")
        return manual("The router didn't save the block (its list may be full).")

    def unblock(self, mac: str) -> ActionResult:
        mac = mac.lower()
        steps = unblock_steps(self.url, mac, self.brand)
        try:
            if not self.login():
                return ActionResult(False, (self.last_error or "Couldn't log in.") + " Do it by hand:", steps)
            f = self._filter()
            mine = {r["domain"]: "" for r in f["rules"] if r["mac"] == mac}
            if mine:
                self._post(_MF_DEL, mine, f["token"])
                f = self._filter()
        except requests.RequestException:
            return ActionResult(False, "The router stopped answering. Do it by hand:", steps)
        if any(r["mac"] == mac for r in f["rules"]):
            return ActionResult(False, "The router didn't remove the block. Do it by hand:", steps)
        return ActionResult(True, "Unblocked. The device can join again with the Wi-Fi password.")

    def blocked_macs(self) -> list[str]:
        f = self._filter()
        if not f["enabled"] or f["whitelist"]:
            return []
        return sorted({r["mac"] for r in f["rules"]})

    def client_info(self) -> dict[str, dict]:
        r = self.s.post(self.url + "/html/bbsp/common/GetLanUserDevInfo.asp", timeout=10)
        return parse_lan_devices(r.text)

    def client_signals(self) -> dict[str, int]:
        r = self.s.post(self.url + "/html/amp/wlaninfo/getassociateddeviceinfo.asp", timeout=10)
        signals = parse_stations(r.text)
        # Devices on a mesh point (WA8021 & co.): signal measured to THAT point, not the router.
        page = self.s.get(self.url + "/html/amp/wificoverinfo/wlancoverinfo.asp", timeout=10).text
        for inst, bands in parse_mesh_points(page):
            for band in bands:
                r = self.s.post(self.url + "/html/amp/common/WlanGetApSta.asp?&1=1", timeout=10,
                                data={"apinst": inst, "rfband": band})
                signals.update(parse_mesh_stations(r.text))
        return signals

    def change_wifi_password(self, newpw: str) -> ActionResult:
        return ActionResult(False, "Automatic password change isn't available for this router "
                                   "yet. Do it by hand:", pw_steps(self.url, self.brand))
