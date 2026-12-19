"""Local config, trusted-device allowlist, device history/presence, router secret.

Stored under %APPDATA%/ByeIntruder (or ~/.config/ByeIntruder). Set BYEINTRUDER_HOME to
use another folder (tests do this). The router password goes to the OS keyring
(Windows Credential Manager), never to config.json.
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib

APP = "ByeIntruder"
DIR = (pathlib.Path(os.environ["BYEINTRUDER_HOME"]) if os.environ.get("BYEINTRUDER_HOME")
       else pathlib.Path(os.environ.get("APPDATA") or (pathlib.Path.home() / ".config")) / APP)
CONFIG = DIR / "config.json"
STATE = DIR / "state.json"
_KR_SERVICE = "ByeIntruder"
_KR_USER = "router-password"

DEFAULTS = {
    "router_url": "",       # empty = use the detected default gateway
    "router_type": "auto",
    "router_user": "",
    "trusted": {},          # mac -> name given when marked as "mine" (kept for old configs)
    "names": {},            # mac -> user-chosen name, for any device (mine or not)
    "watch_minutes": 5,
    "configured": False,
}
MAX_NAME = 60

# In-memory fallback if no keyring backend is available (password re-entered next run).
_mem_pw = {"v": ""}


def _read(path: pathlib.Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return json.loads(json.dumps(default))  # fresh copy


def load_config() -> dict:
    # deep-copy the defaults so mutating a loaded config never touches DEFAULTS
    return {**json.loads(json.dumps(DEFAULTS)), **_read(CONFIG, DEFAULTS)}


def save_config(patch: dict) -> dict:
    DIR.mkdir(parents=True, exist_ok=True)
    cfg = load_config()
    patch = dict(patch or {})
    patch.pop("router_pass", None)  # never persist the password in plaintext
    cfg.update(patch)
    CONFIG.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg


def device_name(cfg: dict, mac: str) -> str:
    """The name the user gave a device: explicit rename first, then the one set on trust."""
    return cfg.get("names", {}).get(mac) or cfg.get("trusted", {}).get(mac, "")


def rename(mac: str, name: str) -> dict:
    """Give any device a name. An empty name clears it."""
    name = " ".join((name or "").split())[:MAX_NAME]
    cfg = load_config()
    if name:
        cfg["names"][mac] = name
    else:
        cfg["names"].pop(mac, None)
        if mac in cfg["trusted"]:
            cfg["trusted"][mac] = ""
    return save_config(cfg)


def trust(mac: str, name: str = "") -> dict:
    cfg = load_config()
    cfg["trusted"][mac] = name or cfg["trusted"].get(mac, "")
    return save_config(cfg)


def untrust(mac: str) -> dict:
    cfg = load_config()
    cfg["trusted"].pop(mac, None)
    return save_config(cfg)


# ---- router password (keyring) ----
def set_router_password(pw: str) -> None:
    try:
        import keyring
        keyring.set_password(_KR_SERVICE, _KR_USER, pw or "")
    except Exception:
        _mem_pw["v"] = pw or ""


def get_router_password() -> str:
    try:
        import keyring
        v = keyring.get_password(_KR_SERVICE, _KR_USER)
        if v is not None:
            return v
    except Exception:
        pass
    return _mem_pw["v"]


# ---- history / presence ----
def _now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def load_state() -> dict:
    st = _read(STATE, {"devices": {}, "gateway_mac": ""})
    st.setdefault("devices", {})
    st.setdefault("gateway_mac", "")
    return st


def save_state(st: dict) -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, indent=2), encoding="utf-8")


def update_state(devices: list[dict]) -> set[str]:
    """Update first/last-seen per MAC. Return the set of MACs seen for the first time."""
    st = load_state()
    now = _now()
    new: set[str] = set()
    for d in devices:
        mac = d["mac"]
        rec = st["devices"].get(mac)
        if rec is None:
            new.add(mac)
            st["devices"][mac] = {"first_seen": now, "last_seen": now,
                                  "ip": d["ip"], "hostname": d.get("hostname", "")}
        else:
            rec["last_seen"] = now
            rec["ip"] = d["ip"]
            if d.get("hostname"):
                rec["hostname"] = d["hostname"]
    save_state(st)
    return new
