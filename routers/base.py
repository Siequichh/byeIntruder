"""Router adapter interface + universal, brand-aware manual-guide fallback.

Detection (scanning) is router-independent. Blocking is not: every brand has a
different web panel, so automation lives in per-brand adapters. When no adapter
can automate, ManualGuideAdapter still covers the user with steps tailored to the
detected brand — so every router is supported, at least manually.
"""
from __future__ import annotations

from dataclasses import dataclass, field


class RouterError(Exception):
    pass


@dataclass
class ActionResult:
    ok: bool
    message: str
    manual_steps: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"ok": self.ok, "message": self.message, "manual_steps": self.manual_steps}


_CHANGE_PW_TIP = ("Tip: if intruders already know your WiFi password, also change it "
                  "(Change WiFi password) — a MAC block alone won't stop someone who can rejoin.")


def _login(url: str) -> list[str]:
    return [f"Open your router panel in a browser: {url}",
            "Log in with your router admin username and password."]


def block_steps(url: str, mac: str, brand: str = "generic") -> list[str]:
    per = {
        "huawei": ["Go to Advanced > Security > Wi-Fi MAC Filtering "
                   "(older models: WLAN > WLAN MAC Filter).",
                   "Tick Enable and set the filter mode to Blacklist.",
                   f"Click New, pick each Wi-Fi network (SSID), enter the MAC {mac} and Apply."],
        "tplink": ["Go to Advanced > Security > Access Control (or Wireless > Wireless MAC Filtering).",
                   "Enable Access Control and choose Blacklist / Block mode.",
                   f"Add the MAC {mac} to the blacklist and Save."],
        "zte": ["Go to Advanced > WLAN > Access Control List / MAC filtering.",
                "Set the mode to Blacklist / Deny.",
                f"Add the MAC {mac} and Apply."],
        "openwrt": ["Go to Network > Wireless > Edit > Advanced Settings > MAC Filter.",
                    "Set 'Allow listed only' off and choose 'Allow all except listed'.",
                    f"Add the MAC {mac} and Save & Apply."],
        "generic": ["Find a section named MAC Filter, Access Control, Device/Parental Control or Blacklist.",
                    "Switch it to blacklist / block / deny mode.",
                    f"Add the MAC {mac} and save/apply."],
    }
    return _login(url) + per.get(brand, per["generic"]) + [_CHANGE_PW_TIP]


def unblock_steps(url: str, mac: str, brand: str = "generic") -> list[str]:
    return _login(url) + ["Open the same MAC Filter / Access Control / Blacklist section.",
                          f"Remove the MAC {mac} from the blacklist and save/apply."]


def pw_steps(url: str, brand: str = "generic") -> list[str]:
    per = {
        "huawei": ["Go to WLAN > WLAN Basic/Advanced Configuration.",
                   "Select your SSID and set a new WPA2/WPA3 key, then Apply."],
        "tplink": ["Go to Wireless (or Advanced > Wireless > Wireless Settings).",
                   "Set a new password for each band (2.4G/5G) and Save."],
        "generic": ["Find Wireless / WiFi settings for each band (2.4GHz and 5GHz).",
                    "Set a new, strong WPA2/WPA3 password and save/apply."],
    }
    return _login(url) + per.get(brand, per["generic"]) + [
        "Reconnect your own devices with the new password. Intruders who don't know it stay out."]


class RouterAdapter:
    """Implement this per brand to automate blocking. See huawei_hg8145.py."""
    name = "generic"
    display_name = "Generic / Other"
    brand = "generic"
    automates = False      # True once block() really works on the router
    reads_signals = False  # True if client_signals() can read each device's Wi-Fi signal

    def __init__(self, url: str, user: str = "", password: str = ""):
        self.url = (url or "").rstrip("/")
        self.user = user
        self.password = password
        self.last_error = ""  # human-readable reason when login() returns False

    def login(self) -> bool:
        return True

    def client_signals(self) -> dict[str, int]:
        """{mac: rssi_dBm} for Wi-Fi clients, read from the router's station list.
        Lets the signal map place every device. Default: not supported."""
        return {}

    def client_info(self) -> dict[str, dict]:
        """{mac: {hostname, kind, link, via}} from the router's device list (DHCP names,
        wired devices too). Gives devices real names. Default: not supported."""
        return {}

    def blocked_macs(self) -> list[str]:
        """MACs currently blocked on the router, so the app can offer to let them back in."""
        return []

    def block(self, mac: str) -> ActionResult:
        raise NotImplementedError

    def unblock(self, mac: str) -> ActionResult:
        raise NotImplementedError

    def change_wifi_password(self, newpw: str) -> ActionResult:
        raise NotImplementedError


class ManualGuideAdapter(RouterAdapter):
    """Universal fallback: no automation, brand-aware instructions. Always works."""
    name = "manual"
    display_name = "Other router (manual guide)"

    def __init__(self, url: str, user: str = "", password: str = "", brand: str = "generic"):
        super().__init__(url, user, password)
        self.brand = brand

    def login(self) -> bool:
        return True  # nothing to log into; we just hand back steps

    def block(self, mac: str) -> ActionResult:
        return ActionResult(False, "Follow these steps in your router panel:",
                            block_steps(self.url, mac, self.brand))

    def unblock(self, mac: str) -> ActionResult:
        return ActionResult(False, "Follow these steps in your router panel:",
                            unblock_steps(self.url, mac, self.brand))

    def change_wifi_password(self, newpw: str) -> ActionResult:
        return ActionResult(False, "Follow these steps in your router panel:",
                            pw_steps(self.url, self.brand))
