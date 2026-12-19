# Building the ByeIntruder .exe

You only need this if you want to build the app yourself. Regular users download the
ready-made `ByeIntruder.exe` from the GitHub **Releases** page.

## Prereqs

- Windows 10/11 and Python 3.10+ (`winget install Python.Python.3.12`)
- Windows 11 already ships the WebView2 runtime that pywebview needs. On older Windows 10,
  install Microsoft's "Edge WebView2 Runtime".

## Build

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\pyinstaller --noconfirm --windowed --onefile --name ByeIntruder `
  --add-data "web;web" `
  --collect-submodules keyring `
  backend.py
```

The result is `dist\ByeIntruder.exe`, one file with the interface and fonts inside it.

- `--windowed`: no console window behind the app.
- `--collect-submodules keyring`: includes the Windows Credential Manager backend, where
  the router password is stored.

## Notes

- The first scan downloads the list of device makers (OUI) once, then works offline.
- User data (config, names, history) is stored in `%APPDATA%\ByeIntruder`, not next to the exe.
- Windows SmartScreen warns about any unsigned exe. That's expected for a community build:
  users click **More info → Run anyway**.
- Releases are built automatically by GitHub Actions when a `v*` tag is pushed
  (`.github/workflows/release.yml`), so you rarely need to build by hand.
