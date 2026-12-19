"""ByeIntruder desktop app: pywebview window + Python API exposed to the web UI.

Run: python backend.py
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import webbrowser
from urllib.parse import urlparse

import requests
import webview

import config
import export
import routers
import scanner
from watcher import Watcher, security_alerts

# PyInstaller --onefile unpacks bundled files to sys._MEIPASS.
_BASE = pathlib.Path(getattr(sys, "_MEIPASS", pathlib.Path(__file__).parent))
WEB = _BASE / "web"


_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def _valid_mac(mac: str) -> bool:
    return bool(_MAC_RE.match(mac or ""))


def _login_key(cfg: dict) -> str:
    return f'{cfg.get("router_url")}|{cfg.get("router_type")}|{cfg.get("router_user")}'


class Api:
    def __init__(self):
        self._window = None
        self._watcher = Watcher(on_result=self._push_watch)
        self._last: list[dict] = []

    # ---------- config / onboarding ----------
    def get_config(self) -> dict:
        cfg = config.load_config()
        if not cfg.get("router_url"):
            gw = scanner.default_gateway()
            cfg["router_url"] = f"http://{gw}" if gw else ""
        cfg["has_password"] = bool(config.get_router_password())
        cfg["router_types"] = routers.router_types()
        return cfg

    def save_config(self, data: dict) -> dict:
        data = dict(data or {})
        before = self.get_config()  # with the detected router address filled in, like the UI
        pw = data.pop("router_pass", None)
        if pw:
            config.set_router_password(pw)
        data["configured"] = True
        merged = {**before, **data}
        changed = bool(pw) or _login_key(merged) != _login_key(before)
        if changed:
            data["router_login"] = None  # credentials changed: last login result is stale
        config.save_config(data)
        return {"ok": True, "login_changed": changed}

    def test_router(self, data: dict | None = None) -> dict:
        """The ONLY place that actually logs in (routers lock after a few wrong tries)."""
        data = dict(data or {})
        typed_pw = data.pop("router_pass", None)
        pw = typed_pw or config.get_router_password()
        cfg = {**self.get_config(), **data}
        try:
            adapter = routers.get_adapter(cfg, pw)
            ok = bool(adapter.login())
            msg = ("Login OK." if ok else
                   adapter.last_error or "Couldn't log in. Check the address, user and password.")
            result = {"ok": ok, "adapter": adapter.display_name, "message": msg}
        except Exception as e:
            result = {"ok": False, "adapter": "", "message": f"Error: {e}"}
        saved = self.get_config()
        # Remember the result only for the SAVED credentials (not a typed, unsaved password).
        if not typed_pw and _login_key(cfg) == _login_key(saved):
            config.save_config({"router_login": {"ok": result["ok"], "message": result["message"],
                                                 "key": _login_key(saved)}})
        return result

    def router_status(self) -> dict:
        """What the app can do with the router right now. Never logs in by itself."""
        cfg = self.get_config()
        url = cfg.get("router_url", "")
        host = urlparse(url).hostname or url
        base = {"host": host, "brand": "", "automates": False, "reads_signals": False}
        if not url:
            return {**base, "state": "unreachable", "label": "NO ROUTER FOUND",
                    "message": "We couldn't find your router. Are you connected to a WiFi network?"}
        try:
            requests.get(url, timeout=4, verify=False)
        except requests.RequestException:
            return {**base, "state": "unreachable", "label": "ROUTER NOT FOUND",
                    "message": f"Can't reach your router at {host}. Check the address in Router settings."}

        pw = config.get_router_password()
        adapter = routers.get_adapter(cfg, pw)
        brand = routers.BRAND_NAMES.get(adapter.brand, "")
        base.update(brand=brand, automates=adapter.automates, reads_signals=adapter.reads_signals)
        if isinstance(adapter, routers.ManualGuideAdapter):
            found = f"Found your {brand} router" if brand else "Found your router"
            return {**base, "state": "manual", "label": "MANUAL MODE",
                    "message": f"{found}, but there's no automatic control for it yet. "
                               f"Kick out will show you the steps."}
        if not (cfg.get("router_user") and pw):
            return {**base, "state": "not_linked", "label": "ROUTER NOT LINKED",
                    "message": f"Found your {brand + ' ' if brand else ''}router at {host}, but it "
                               f"isn't linked. We can see who's here, but we can't kick anyone "
                               f"out for you."}
        last = cfg.get("router_login") or {}
        if last.get("key") != _login_key(cfg):
            return {**base, "state": "not_linked", "label": "LOGIN NOT CHECKED",
                    "message": "Router login saved but not checked yet. Open Router settings "
                               "and press Test login."}
        if not last.get("ok"):
            return {**base, "state": "login_failed", "label": "LOGIN FAILED",
                    "message": last.get("message") or "Your router rejected the login."}
        if adapter.automates:
            return {**base, "state": "linked", "label": "ROUTER LINKED",
                    "message": f"Linked to your {adapter.display_name}. Kick out works from here."}
        return {**base, "state": "linked", "label": "ROUTER LINKED",
                "message": f"Logged in to your {adapter.display_name}. Automatic kick isn't "
                           f"supported on this model yet, so Kick out shows you the steps."}

    # ---------- scanning ----------
    def scan(self) -> dict:
        res = scanner.scan(progress=self._push_progress)
        devices = res["devices"]
        empty_counts = {"total": 0, "trusted": 0, "unknown": 0}
        if res["error"]:
            return {"devices": [], "alerts": [], "counts": empty_counts, "wifi": {},
                    "network": res["network"], "error": res["error"]}

        new = config.update_state(devices)
        cfg = config.load_config()
        trusted = cfg.get("trusted", {})
        state = config.load_state()
        signals, blocked, info = self._router_info()
        for d in devices:
            mac = d["mac"]
            known = info.get(mac, {})
            d["hostname"] = d["hostname"] or known.get("hostname", "")
            d["kind"], d["link"], d["via"] = (known.get(k, "") for k in ("kind", "link", "via"))
            if d["rssi"] is None:
                d["rssi"] = signals.get(mac)
            d["signal_label"] = scanner.signal_label(d["rssi"])
            d["status"] = ("self" if d["is_self"] else "router" if d["is_gateway"]
                           else "mesh" if d["kind"].endswith("mesh point")  # part of the network
                           else "trusted" if mac in trusted else "unknown")
            d["name"] = config.device_name(cfg, mac)
            rec = state["devices"].get(mac, {})
            d["first_seen"] = rec.get("first_seen", "")
            d["last_seen"] = rec.get("last_seen", "")
            d["is_new"] = mac in new and d["status"] == "unknown"
        counts = {"total": len(devices),
                  "trusted": sum(d["status"] == "trusted" for d in devices),
                  "unknown": sum(d["status"] == "unknown" for d in devices)}
        # Blocked on the router: mark the ones still listed, add the ones that are gone
        # (so they can be let back in). Not counted as "on your network".
        seen = {d["mac"]: d for d in devices}
        for mac in blocked:
            if mac in seen:
                seen[mac]["status"] = "blocked"
            else:
                devices.append({"ip": "", "ips": [], "mac": mac, "vendor": "", "hostname": "",
                                "private": scanner.is_private_mac(mac), "is_self": False,
                                "kind": "", "link": "", "via": "",
                                "is_gateway": False, "rssi": None, "signal_label": "",
                                "status": "blocked", "name": config.device_name(cfg, mac),
                                "first_seen": "", "last_seen": "", "is_new": False})
        self._last = devices
        return {"devices": devices, "alerts": security_alerts(res, state), "counts": counts,
                "network": res["network"], "wifi": res["wifi"], "error": ""}

    def _router_info(self) -> tuple[dict, list, dict]:
        """Per-device signal + blocked MACs from the router — only with a login already
        known to work (never risks a lockout) and only if the adapter supports it."""
        cfg = self.get_config()
        last = cfg.get("router_login") or {}
        if not (last.get("ok") and last.get("key") == _login_key(cfg)):
            return {}, [], {}
        adapter = routers.get_adapter(cfg, config.get_router_password())
        if not (adapter.reads_signals or adapter.automates):
            return {}, [], {}
        signals, blocked, info = {}, [], {}
        try:
            if adapter.login():
                if adapter.reads_signals:
                    signals = adapter.client_signals()
                if adapter.automates:
                    blocked = adapter.blocked_macs()
                info = adapter.client_info()
        except Exception:
            pass
        return signals, blocked, info

    def _push_progress(self, done: int, total: int) -> None:
        if self._window:
            try:
                self._window.evaluate_js(
                    f"window.onScanProgress && window.onScanProgress({done},{total})")
            except Exception:
                pass

    # ---------- allowlist + names ----------
    # Values come from the web UI: validate the MAC so junk never lands in config.json.
    def trust(self, mac: str, name: str = "") -> dict:
        if not _valid_mac(mac):
            return {"ok": False, "message": "Invalid MAC address."}
        config.trust(mac, name)
        return {"ok": True}

    def untrust(self, mac: str) -> dict:
        if not _valid_mac(mac):
            return {"ok": False, "message": "Invalid MAC address."}
        config.untrust(mac)
        return {"ok": True}

    def rename(self, mac: str, name: str) -> dict:
        """Name any device; an empty name clears it."""
        if not _valid_mac(mac):
            return {"ok": False, "message": "Invalid MAC address."}
        cfg = config.rename(mac, name)
        return {"ok": True, "name": config.device_name(cfg, mac)}

    # ---------- router actions ----------
    def _adapter(self):
        return routers.get_adapter(self.get_config(), config.get_router_password())

    def block(self, mac: str) -> dict:
        if not _valid_mac(mac):
            return {"ok": False, "message": "Invalid MAC address.", "manual_steps": []}
        return self._adapter().block(mac).as_dict()

    def unblock(self, mac: str) -> dict:
        if not _valid_mac(mac):
            return {"ok": False, "message": "Invalid MAC address.", "manual_steps": []}
        return self._adapter().unblock(mac).as_dict()

    def open_router(self) -> dict:
        """Open the router panel in the default browser (only the configured router URL)."""
        url = self.get_config().get("router_url", "")
        if not re.match(r"^https?://[\w.\-:\[\]]+/?$", url):
            return {"ok": False, "message": "Set your router address in Router settings first."}
        webbrowser.open(url)
        return {"ok": True}

    def change_wifi_password(self, newpw: str) -> dict:
        # WPA2/WPA3 personal: 8–63 printable characters
        if not newpw or not 8 <= len(newpw) <= 63:
            return {"ok": False, "message": "The Wi-Fi password must be 8 to 63 characters.",
                    "manual_steps": []}
        return self._adapter().change_wifi_password(newpw).as_dict()

    # ---------- export ----------
    def export_xlsx(self) -> dict:
        if not self._last:
            self.scan()
        try:
            res = self._window.create_file_dialog(
                webview.SAVE_DIALOG, save_filename="byeintruder-devices.xlsx",
                file_types=("Excel workbook (*.xlsx)",))
        except Exception:
            res = None
        if not res:
            return {"ok": False, "message": "Cancelled."}
        path = res if isinstance(res, str) else res[0]
        if not path.lower().endswith(".xlsx"):
            path += ".xlsx"
        try:
            export.write_xlsx(self._last, path, scanner.wifi_link(scanner.network()).get("ssid", ""))
        except PermissionError:
            return {"ok": False, "message": "Couldn't save: close the file in Excel and try again."}
        return {"ok": True, "message": f"Saved {len(self._last)} devices to Excel."}

    # ---------- watch ----------
    def start_watch(self, minutes: int = 5) -> dict:
        config.save_config({"watch_minutes": int(minutes)})
        self._watcher.start(int(minutes))
        return {"ok": True}

    def stop_watch(self) -> dict:
        self._watcher.stop()
        return {"ok": True}

    def _push_watch(self, payload: dict) -> None:
        if self._window:
            try:
                self._window.evaluate_js(
                    f"window.onWatchUpdate && window.onWatchUpdate({json.dumps(payload)})")
            except Exception:
                pass


def _log_to_file_when_windowed() -> None:
    """A --windowed .exe starts with no stdout/stderr; anything that writes there can
    kill the app silently. Send both to a log file users can attach to bug reports."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        config.DIR.mkdir(parents=True, exist_ok=True)
        log = open(config.DIR / "byeintruder.log", "a", encoding="utf-8", buffering=1)
    except OSError:
        log = open(__import__("os").devnull, "w")
    sys.stdout = sys.stdout or log
    sys.stderr = sys.stderr or log

    def excepthook(kind, value, tb):
        import traceback
        traceback.print_exception(kind, value, tb, file=sys.stderr)
    sys.excepthook = excepthook


def main():
    _log_to_file_when_windowed()
    api = Api()
    window = webview.create_window(
        "ByeIntruder", url=(WEB / "index.html").as_uri(),
        js_api=api, width=1240, height=820, min_size=(980, 660),
        background_color="#101512")
    api._window = window
    webview.start()


if __name__ == "__main__":
    main()
