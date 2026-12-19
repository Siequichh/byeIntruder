# Contributing to ByeIntruder

Thanks for helping! The most valuable contribution is **support for another router**, but bug
reports, better manual steps for your brand, translations and UI fixes are all welcome.

## Set up

```powershell
git clone https://github.com/<you>/byeintruder.git
cd byeintruder
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python backend.py        # opens the app
.venv\Scripts\python -m pytest -q      # runs the tests
```

Linux/macOS work for development (use `.venv/bin/python`); the app targets Windows.

## How the code is organised

| File | What it does |
|------|--------------|
| `backend.py` | Desktop window (pywebview) and the API the interface calls. |
| `scanner.py` | Finds devices: ping sweep + ARP table, own Wi‑Fi signal. Pure parsing functions are tested. |
| `config.py` | Settings, device names, trusted list, history. Password goes to the OS keyring. |
| `watcher.py` | Background re-scan, desktop notifications, router-impersonation alerts. |
| `export.py` | Excel export (one readable row per device). |
| `routers/base.py` | `RouterAdapter` interface + brand-aware manual steps (the universal fallback). |
| `routers/huawei_hg8145.py` | Example adapter (Huawei ONT). |
| `routers/__init__.py` | Adapter registry and brand detection. |
| `web/` | Interface: plain HTML/CSS/JS, fonts bundled so it works offline. |
| `tests/` | `pytest` tests (also runnable with `python tests/test_x.py`). |

## Adding your router

1. Open your router's admin page in Chrome/Edge with **DevTools → Network** recording.
2. Do each action by hand — log in, block a device, change the Wi‑Fi password — and note the
   requests (URL, method, form fields, tokens, cookies).
   Tip: you can often skip the guessing by **reading the page's own JavaScript** (View
   source on the MAC-filter page): the Huawei adapter's block/unblock requests were copied
   from the functions behind the panel's *Apply* and *Delete* buttons, with GETs only.
3. Copy `routers/huawei_hg8145.py` to `routers/<brand>_<model>.py` and implement:
   - `login()` → `True`/`False`, and set `self.last_error` to a human explanation on failure.
   - `block(mac)`, `unblock(mac)`, `change_wifi_password(pw)` → `ActionResult`.
   - optional `client_signals()` → `{mac: rssi_dBm}` and set `reads_signals = True`
     (this places devices on the signal map).
   - optional `client_info()` → `{mac: {hostname, kind, link, via}}` from the router's
     device / DHCP list (gives devices real names, wired ones too).
   - set `automates = True` only once blocking really works on real hardware.
4. Register it in `routers/__init__.py` (`_AUTOMATED`, and `_AUTOMATED_BY_BRAND` if
   auto-detection should pick it).
5. Add a test for anything you parse (pages, tokens) with a **saved sample of the page**,
   not a live router.

Rules for adapters — routers are fragile and lock people out:

- **Never fire a request you haven't seen the real panel make.** If something isn't
  confirmed, return `ok=False` with manual steps instead of guessing.
- **Respect login lockouts.** Read the router's failed-attempt counter before trying if it
  exposes one, and never retry a failed login automatically.
- **Never log or print passwords**, tokens or session cookies.

Don't have the skills to write an adapter? Open a *Router support* issue with your model and
the requests you captured (remove passwords and MACs first) — that's already a big help.

## Router families: what's shared and what isn't

There's no universal API for blocking a device. What repeats is the *family* (same vendor
firmware sold by many ISPs), so one adapter usually covers many models:

| Family | Login | Blocking | Notes |
|---|---|---|---|
| Huawei ONTs (HG8145/HG8245/EG8145…, many ISPs) | form POST, base64 password + `x.X_HW_Token` (newer `DVODACOM2WIFI` firmware: PBKDF2) | `add.cgi` / `del.cgi` on `InternetGatewayDevice.X_HW_Security.WLANMacFilter` | implemented here |
| ZTE ONTs (F660/F670L/F680…) | form POST with a page token, SHA256 on newer firmware | Wi‑Fi MAC filter page | same TR‑098 data model as Huawei underneath |
| TP-Link (Archer, Deco) | encrypted JSON (`stok` token, RSA/AES on new firmware), one admin at a time | access control / blacklist | see [tplinkrouterc6u](https://github.com/AlexandrErohin/TP-Link-Archer-C6U) |
| Netgear | SOAP (Genie API) | `allow_block_device(mac, Block/Allow)` | see [pynetgear](https://github.com/unludo/pynetgear) |
| ASUS / Asuswrt-Merlin | HTTP(S) JSON (`appGet.cgi`) | MAC filter or parental block | see [asusrouter](https://pypi.org/project/asusrouter/) |
| AVM Fritz!Box | TR-064 (SOAP, standard) | `X_AVM-DE_HostFilter` → disallow internet per device | blocks internet, not Wi‑Fi |
| OpenWrt | ubus / LuCI RPC (JSON) | `wireless.*.macfilter=deny` + `maclist` | the cleanest API of all |

Where a maintained library exists, wrapping it in an adapter beats re-implementing the
protocol. Common traps: one admin session at a time, login lockouts, and a token that must
be re-read from the page before each change.

## Pull requests

- Keep PRs focused: one router, one fix or one feature.
- `python -m pytest -q` must pass. Add tests for new parsing logic.
- Use type hints and short docstrings that explain *why*, not *what*.
- **Privacy:** no real IPs, MACs, network names or screenshots of your network in code,
  tests or issues. Use made-up values (`192.168.1.x`, `aa:bb:cc:…`).
- UI changes: keep the interface in a proportional font, monospace only for IPs/MACs, one
  primary button per view, no modals unless something truly blocks. Attach a screenshot
  with demo data.
- ByeIntruder is defensive and only uses the router's own settings. PRs that add attacks
  (ARP spoofing, deauth, cracking) won't be merged.
