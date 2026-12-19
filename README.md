# ByeIntruder

**See who's on your WiFi and kick out intruders.** A small, fast desktop app (Windows,
Python) that scans your local network, flags devices you don't recognize, and helps you
block them on your router — or change your WiFi password, which is the real fix when
intruders already know it.

> Defensive tool for **your own network**. It uses **your own** router credentials. It does
> not attack anything.

![status](https://img.shields.io/badge/status-beta-yellow) ![license](https://img.shields.io/badge/license-MIT-blue)

![ByeIntruder: device list and signal map (demo data)](docs/screenshot.png)

<sub>Screenshot uses made-up demo data — no real network, IPs or MACs.</sub>

## Download & use

No Python, no installer — just one file.

1. Go to the [**Releases**](../../releases) page and download **`ByeIntruder.exe`**.
2. Double-click it.
3. If Windows shows **"Windows protected your PC"**, click **More info → Run anyway**.
   That screen appears for any app that isn't paid-signed; it's normal for community builds.

Then:

1. ByeIntruder finds your router by itself. Enter its admin login (usually on a sticker under
   the router), or press **Skip**. If the sticker login doesn't work, your internet provider
   probably changed it — ask them for it. Routers lock the login after ~3 wrong tries, so the
   app checks that before trying and tells you how many tries are left.
2. Press **Scan network** — in about 10 seconds you see everything connected.
3. Mark your own devices with **That's mine**. Anything left as **Unknown** is a stranger.
   Press **Kick out**, and if the intruder knows your password, use **Change Wi-Fi password** too.

### Example: kicking out a device

In the screenshot above, the *Private address* at `192.168.1.7` (made-up data) was
**Unknown**, with a weak signal (−77 dBm, far from the router). One click on **Kick out**:

1. ByeIntruder logs in to the router with the saved login and adds the device's MAC to
   the router's **Wi‑Fi MAC filter** (block list) on every Wi‑Fi band.
2. It reads the filter back to confirm the router saved it. Only then does the row turn
   **Blocked**. The device loses Wi‑Fi right away and can't rejoin, even with the password.
3. Changed your mind? **Let back in** removes the block. Blocked devices stay in the list,
   even after they're gone, so you can always undo it.

On routers without automatic control yet, **Kick out** shows the exact steps for your
brand, and the router address in them opens the panel in your browser.

> A phone with a *private address* can change its MAC and come back. If the intruder knows
> your Wi‑Fi password, **Change Wi‑Fi password** is the fix that sticks.

> Works on Windows 10 and 11. Windows 11 already has everything it needs. On an older
> Windows 10, if the window stays blank, install Microsoft's free
> [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

## Why another one?

| Tool | Detects devices | Blocks on the router |
|------|:---:|:---:|
| Fing / Wireless Network Watcher | ✅ | ❌ |
| Pi.Alert / NetAlertX | ✅ | ❌ |
| NetSec | ✅ | only Netgear / AT&T |
| **ByeIntruder** | ✅ (any router) | ✅ adapter **or** guided manual steps for **any** router |

Most tools stop at "there's a stranger on your network". ByeIntruder helps you actually do
something about it — on any router, with a clean desktop UI.

## Features

- **Universal detection** — ping sweep + ARP, works on any router, no npcap, no admin.
- **Trusted list** — mark your own devices; everything else shows up as *Unknown*.
- **Real device names** — instead of "Unknown device": names announced by TVs, TV boxes and
  printers (UPnP, works on any router) and, on supported routers, the name each phone or PC
  gave the router, its type (*Android 14*, *Windows PC*) and how it's connected (Wi‑Fi band,
  cable port, or through a mesh point).
- **Name your devices** — click any device and *Rename* it ("Mom's phone", "Printer"…).
- **Kick out / Let back in** — automated on supported routers (the block is read back from
  the router before it's shown); on any other router you get **step-by-step instructions
  tailored to your brand**.
- **Change WiFi password** — the one fix that works on every router and actually stops
  someone who already knows your key.
- **Background watch + desktop alerts** — get a Windows notification when a new unknown
  device joins.
- **History & presence** — first-seen / last-seen per device.
- **ARP-spoofing warning** — alerts if your gateway's MAC changes or a MAC appears on two
  IPs (possible man-in-the-middle / evil twin).
- **Router status, always visible** — tells you if your router isn't linked, can't be found,
  rejected the login, or has no automatic control yet, instead of failing silently.
- **Signal map** — shows how far devices are from the router, based on real signal strength.
  Your own computer is always placed (when it's on Wi-Fi); other devices appear when your
  router is linked and shares their signal. Wi-Fi can tell distance roughly, never direction,
  so the map says so instead of faking a floor plan. Devices without a signal reading sit in
  a strip under the map (never on a ring, which would look like a distance), and the app
  tells you why.
- **Export to Excel** — one readable row per device (name, status, type, connection,
  signal, IP, MAC, first/last seen), unknown devices first, with filters ready.

## What works automatically, and what doesn't (yet)

There's **no universal API** to block a client on *any* router — every brand has its own web
panel. The only router-agnostic way to cut a device off is **ARP spoofing**, and ByeIntruder
**deliberately does not do that** (see below). So, plainly:

- **Detection, naming, the signal map** — the same on every router, nothing to configure.
- **Kick out / Let back in** — automatic, right now, only on **Huawei HG8145 / HG814x ONTs**
  (see [Supported routers](#supported-routers-automation) below). On any other router it
  shows you the exact steps for your brand instead of guessing or sending blind requests.
- **Change Wi-Fi password** — manual steps on **every** router for now, Huawei included.
  It's still the fix that matters most if an intruder already knows your password: a MAC
  block only keeps out devices the router recognizes, a new password locks out everyone
  who doesn't have it.

One router automated isn't "universal" by itself — it's a starting point. Automation grows
one adapter at a time as people add their own router; see
[Add your router](#add-your-router).

## Install & run (from source)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python backend.py
```

Tests: `python -m pytest` (install dev tools with `pip install -r requirements-dev.txt`).

Build the standalone `.exe` yourself: see [build.md](build.md).

## Supported routers (automation)

| Router | Status |
|--------|--------|
| Huawei HG8145 / HG814x ONT | login (lockout-aware), **Kick out / Let back in** (Wi‑Fi MAC filter on every band), per-device signal for the map, device names / type / connection (wired and mesh too). Changing the Wi‑Fi password is still guided steps. Verified on HG8145X6-10 |
| Everything else | detection + brand-aware manual guide (TP-Link, ZTE, OpenWrt, generic…) |

### Add your router

Automation per router is just one small adapter. To add one:

1. Open your router panel with the browser DevTools **Network** tab recording.
2. Do the action manually (log in, add a MAC filter, change the key) and note the requests.
3. Copy `routers/huawei_hg8145.py`, implement `login`, `block`, `unblock`,
   `change_wifi_password` with those requests, and register it in `routers/__init__.py`.
4. Open a PR. 🙌

## Security notes & limitations

- A **MAC block keeps a device out until *you* remove it** from the blacklist.
- Modern phones **randomize their MAC**, so a determined intruder can rotate it. The durable
  fix is a **strong WPA2/WPA3 password** they don't have — hence the Change-password button.
- The Huawei automation is **best-effort** and depends on your firmware; the manual guide
  always works.
- Your router password is stored in the **Windows Credential Manager**, never in a plain file.
  Nothing leaves your computer except a one-time download of the device-maker list.

## What it doesn't do (on purpose)

- **No attacks on devices.** Some tools "kick" people by sending fake network traffic
  (ARP spoofing, deauth). That can break the WiFi for everyone at home and works just as well
  against other people's networks. ByeIntruder only uses your own router's settings.
- **Not a 24/7 server.** It's a desktop app you open when you want to check (or leave on with
  *Keep watching*). Server-style extras like Telegram/email alerts, webhooks or Home Assistant
  belong in tools like NetAlertX, not here.

## Contributing

This started as a fix for one home network, and it gets better with every router people
add. Any help is welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)** for setup, project layout
and the rules for router adapters:

- **Your router isn't automated?** Follow [Add your router](#add-your-router) — even a
  half-working adapter or a list of the requests your panel makes is a great PR or issue.
- **Better manual steps for your brand** — the instructions live in `routers/base.py`.
- **Translations, bug reports, screenshots of it working on your router** — open an issue.

## License

MIT — see [LICENSE](LICENSE).
Fonts: Archivo and IBM Plex Mono, under the SIL Open Font License
([web/fonts/OFL.txt](web/fonts/OFL.txt)).
