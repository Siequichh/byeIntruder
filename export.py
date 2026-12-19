"""Excel export of a scan: one readable row per device, ready to filter and share."""
from __future__ import annotations

from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

STATUS = {"self": "You", "router": "Router", "mesh": "Mesh point", "trusted": "Mine",
          "unknown": "Unknown", "blocked": "Blocked"}
# Same colours as the app (status text), readable on a white sheet.
STATUS_COLOR = {"Unknown": "B26A00", "Blocked": "C0392B", "Mine": "1E8449"}

COLUMNS = [  # (header, width)
    ("Name", 28), ("Status", 12), ("Type", 22), ("Connected", 30), ("Signal (dBm)", 13),
    ("Signal", 26), ("IP", 16), ("Other IPs", 16), ("MAC", 19), ("Maker", 20),
    ("Device name", 24), ("First seen", 17), ("Last seen", 17),
]


def display_name(d: dict) -> str:
    """Mirror of displayName() in web/app.js."""
    if d.get("name"):
        return d["name"]
    if d.get("status") == "router":
        return f'{d["vendor"]} router' if d.get("vendor") else "Your router"
    if d.get("status") == "self":
        return "This computer"
    if d.get("hostname"):
        return d["hostname"]
    if d.get("private"):
        return "Private address"
    if d.get("vendor"):
        return d["vendor"] if d["vendor"].lower().endswith("device") else f'{d["vendor"]} device'
    return "Unidentified device"


def _when(iso: str):
    try:
        return datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return None


def row_for(d: dict) -> list:
    rssi = d.get("rssi")
    signal = (f'to {d["via"]} (mesh point)' if rssi is not None and d.get("via")
              else d.get("signal_label", ""))
    maker = "Private address (phone, tablet or laptop)" if d.get("private") else d.get("vendor", "")
    ips = d.get("ips") or []
    return [display_name(d), STATUS.get(d.get("status"), d.get("status", "")), d.get("kind", ""),
            d.get("link", "") or ("not connected" if not d.get("ip") else ""), rssi, signal,
            d.get("ip", ""), ", ".join(ips[1:]), d.get("mac", ""), maker, d.get("hostname", ""),
            _when(d.get("first_seen", "")), _when(d.get("last_seen", ""))]


def write_xlsx(devices: list[dict], path: str, network: str = "") -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "Devices"
    ws["A1"] = f"ByeIntruder · {network or 'your network'} · {datetime.now():%Y-%m-%d %H:%M}"
    ws["A1"].font = Font(bold=True, size=13)

    head = 3
    for i, (title, width) in enumerate(COLUMNS, 1):
        c = ws.cell(head, i, title)
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="101512")
        c.alignment = Alignment(vertical="center")
        ws.column_dimensions[get_column_letter(i)].width = width

    # Unknown first: that's what the person exports this for.
    order = {"unknown": 0, "blocked": 1, "trusted": 2, "mesh": 3, "self": 4, "router": 5}
    for r, d in enumerate(sorted(devices, key=lambda d: order.get(d.get("status"), 9)), head + 1):
        for i, value in enumerate(row_for(d), 1):
            c = ws.cell(r, i, value)
            if isinstance(value, datetime):
                c.number_format = "yyyy-mm-dd hh:mm"
        status = ws.cell(r, 2)
        if status.value in STATUS_COLOR:
            status.font = Font(bold=True, color=STATUS_COLOR[status.value])

    last = head + max(len(devices), 1)
    ws.auto_filter.ref = f"A{head}:{get_column_letter(len(COLUMNS))}{last}"
    ws.freeze_panes = ws.cell(head + 1, 2)  # header and Name column stay visible
    wb.save(path)
