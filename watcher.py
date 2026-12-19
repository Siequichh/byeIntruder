"""Background watch: periodic rescan, new-device + router-impersonation desktop alerts."""
from __future__ import annotations

import threading

import config
from scanner import scan


def _toast(title: str, body: str) -> None:
    try:
        from windows_toasts import WindowsToaster, Toast
        t = Toast()
        t.text_fields = [title, body]
        WindowsToaster("ByeIntruder").show_toast(t)
    except Exception:
        print(f"[notify] {title}: {body}")


def security_alerts(result: dict, state: dict) -> list[str]:
    """Only real ARP-spoofing tells: another IP answering with the router's MAC, or the
    router's MAC changing. A normal device that simply has two IPs is not flagged."""
    alerts: list[str] = []
    gw = result["network"].get("gateway", "")
    for ip in result.get("impersonators", []):
        alerts.append(f"Another device ({ip}) is answering as your router ({gw}). "
                      f"Someone may be intercepting traffic on your network.")

    gw_mac = next((d["mac"] for d in result["devices"] if d["is_gateway"]), "")
    old_mac, old_ip = state.get("gateway_mac", ""), state.get("gateway_ip", "")
    if gw_mac and old_mac and old_ip == gw and gw_mac != old_mac:
        alerts.append(f"Your router's hardware address changed ({old_mac} → {gw_mac}). "
                      f"If you didn't replace the router or switch networks, someone may be "
                      f"impersonating it.")
    if gw_mac and (gw_mac != old_mac or gw != old_ip):
        state["gateway_mac"], state["gateway_ip"] = gw_mac, gw
        config.save_state(state)
    return alerts


class Watcher:
    def __init__(self, on_result=None):
        self.on_result = on_result
        self._timer: threading.Timer | None = None
        self._running = False
        self._interval = 300

    def start(self, minutes: int) -> None:
        self.stop()
        self._running = True
        self._interval = max(1, int(minutes)) * 60
        self._tick()

    def stop(self) -> None:
        self._running = False
        if self._timer:
            self._timer.cancel()
            self._timer = None

    def _tick(self) -> None:
        if not self._running:
            return
        try:
            result = scan()
            devices = result["devices"]
            new = config.update_state(devices)
            trusted = config.load_config().get("trusted", {})
            new_unknown = [d for d in devices if d["mac"] in new and d["mac"] not in trusted
                           and not d["is_self"] and not d["is_gateway"]]
            if len(new_unknown) > 3:  # first run on a fresh install: one summary, not a storm
                _toast("New devices on your network",
                       f"{len(new_unknown)} devices you haven't marked as yours.")
            else:
                for d in new_unknown:
                    who = "Private address (likely a phone)" if d["private"] else (d["vendor"] or "Unknown maker")
                    _toast("New device on your network", f'{who} · {d["ip"]} · {d["mac"]}')
            for a in security_alerts(result, config.load_state()):
                _toast("Security warning", a)
            if self.on_result:
                self.on_result({"new": [d["mac"] for d in new_unknown]})
        except Exception as e:  # never let the loop die
            print("[watch] error:", e)
        finally:
            if self._running:
                self._timer = threading.Timer(self._interval, self._tick)
                self._timer.daemon = True
                self._timer.start()
