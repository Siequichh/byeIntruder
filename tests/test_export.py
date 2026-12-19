from openpyxl import load_workbook

from export import display_name, write_xlsx


def test_display_name():
    assert display_name({"name": "Mom's phone", "hostname": "x"}) == "Mom's phone"
    assert display_name({"status": "router", "vendor": "Huawei"}) == "Huawei router"
    assert display_name({"private": True}) == "Private address"
    assert display_name({"vendor": "Samsung"}) == "Samsung device"


def test_write_xlsx(tmp_path):
    devs = [
        {"ip": "192.168.1.4", "ips": ["192.168.1.4"], "mac": "02:00:00:00:00:04", "status": "trusted",
         "name": "TV", "rssi": -50, "signal_label": "near", "first_seen": "2026-12-18T11:01:46"},
        {"ip": "192.168.1.7", "ips": ["192.168.1.7", "192.168.1.8"], "mac": "02:00:00:00:00:07",
         "status": "unknown", "private": True, "kind": "Android 14", "rssi": -60, "via": "Mesh-1"},
    ]
    path = tmp_path / "d.xlsx"
    write_xlsx(devs, str(path), "Home-WiFi")
    ws = load_workbook(path)["Devices"]
    assert "Home-WiFi" in ws["A1"].value
    assert ws["A3"].value == "Name" and ws.auto_filter.ref.startswith("A3")
    assert [ws["A4"].value, ws["B4"].value, ws["C4"].value] == ["Private address", "Unknown", "Android 14"]
    assert ws["F4"].value == "to Mesh-1 (mesh point)" and ws["H4"].value == "192.168.1.8"
    assert ws["A5"].value == "TV" and ws["L5"].value.year == 2026
