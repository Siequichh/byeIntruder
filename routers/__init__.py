"""Router adapter registry + brand detection + factory."""
from __future__ import annotations

import requests

from .base import RouterAdapter, ManualGuideAdapter, ActionResult  # noqa: F401
from .huawei_hg8145 import HuaweiHG8145

# Adapters that can actually automate (login/block/change). Add yours here.
_AUTOMATED = {HuaweiHG8145.name: HuaweiHG8145}

# Signals used to guess the brand from the panel's HTML/headers.
_BRANDS = {
    "huawei": ["huawei", "hg814", "hg8145", "echolife", "optixstar"],
    "tplink": ["tp-link", "tplink", "archer", "mercusys", "tether"],
    "openwrt": ["openwrt", "luci"],
    "zte": ["zte", "f670", "f660"],
    "arris": ["arris"],
    "dlink": ["d-link", "dlink"],
}


BRAND_NAMES = {"huawei": "Huawei", "tplink": "TP-Link", "openwrt": "OpenWrt", "zte": "ZTE",
               "arris": "Arris", "dlink": "D-Link", "generic": ""}


def router_types() -> list[dict]:
    out = [{"id": "auto", "name": "Auto-detect (recommended)"}]
    out += [{"id": c.name, "name": c.display_name} for c in _AUTOMATED.values()]
    out += [{"id": "manual", "name": "Other router (manual guide)"}]
    return out


def detect_brand(url: str) -> str:
    try:
        r = requests.get(url, timeout=5, verify=False)
        hay = (r.text[:6000] + " " + r.headers.get("Server", "") + " "
               + r.headers.get("WWW-Authenticate", "")).lower()
    except Exception:
        return "generic"
    for brand, needles in _BRANDS.items():
        if any(n in hay for n in needles):
            return brand
    return "generic"


def get_adapter(cfg: dict, password: str) -> RouterAdapter:
    url = cfg.get("router_url", "")
    user = cfg.get("router_user", "")
    rtype = cfg.get("router_type", "auto")

    if rtype in _AUTOMATED:
        return _AUTOMATED[rtype](url, user, password)

    brand = detect_brand(url) if rtype == "auto" else "generic"
    if rtype == "auto" and brand in _AUTOMATED_BY_BRAND:
        return _AUTOMATED_BY_BRAND[brand](url, user, password)
    return ManualGuideAdapter(url, user, password, brand=brand)


_AUTOMATED_BY_BRAND = {HuaweiHG8145.brand: HuaweiHG8145}
