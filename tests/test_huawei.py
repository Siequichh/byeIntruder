"""Parsers for the Huawei HG8145 panel, fed with trimmed copies of real pages
(MACs and IPs made up)."""
from routers.huawei_hg8145 import parse_lan_devices, parse_mac_filter, parse_stations

FILTER_PAGE = r'''
var enableFilter = '1';
var Mode = '0';
var SSIDBandList = new Array(new stSsidBandInfo("InternetGatewayDevice.LANDevice.1.WLANConfiguration.1","Device\x2eWiFi\x2eSSID\x2e1","2\x2e4GHz"),new stSsidBandInfo("InternetGatewayDevice.LANDevice.1.WLANConfiguration.5","Device\x2eWiFi\x2eSSID\x2e5","5GHz"),null);
var MacFilterSrc = new Array(new stMacFilter("InternetGatewayDevice\x2eX_HW_Security\x2eWLANMacFilter\x2e1","SSID\x2d1","ByeIntruder","02\x3a00\x3a00\x3aAA\x3aBB\x3aCC"),null);
<input type="hidden" name="onttoken" id="hwonttoken" value="abc123">
'''

STATIONS = r'''function() {
  return new Array(new stAssociatedDevice("InternetGatewayDevice\x2eLANDevice\x2e1\x2eWLANConfiguration\x2e1\x2eAssociatedDevice\x2e1","64\x3aBB\x3a1E\x3a00\x3a00\x3a01","21218","173","173","\x2d41","\x2d79","38","53","11bgn","0","0","0","192\x2e168\x2e1\x2e4","","2\x2a2","0","1","1","1","0"),new stAssociatedDevice("InternetGatewayDevice\x2eLANDevice\x2e1\x2eWLANConfiguration\x2e5\x2eAssociatedDevice\x2e1","9E\x3aE1\x3a58\x3a00\x3a00\x3a02","1474","292","390","\x2d70","\x2d88","18","24","11ac","0","0","0","192\x2e168\x2e1\x2e17","Phone","1\x2a1","1","1","1","1","0"),null);
}'''


def test_parse_mac_filter():
    f = parse_mac_filter(FILTER_PAGE)
    assert f["enabled"] and not f["whitelist"]
    assert f["ssids"] == ["SSID-1", "SSID-5"]
    assert f["token"] == "abc123"
    assert f["rules"] == [{"domain": "InternetGatewayDevice.X_HW_Security.WLANMacFilter.1",
                           "ssid": "SSID-1", "mac": "02:00:00:aa:bb:cc"}]


def test_parse_mac_filter_empty():
    f = parse_mac_filter("var enableFilter = '0';\nvar Mode = '1';\nvar MacFilterSrc = new Array(null);")
    assert not f["enabled"] and f["whitelist"] and f["rules"] == [] and f["token"] == ""


def test_parse_stations():
    assert parse_stations(STATIONS) == {"64:bb:1e:00:00:01": -41, "9e:e1:58:00:00:02": -70}


LAN_DEVS = r'''
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.1","192\x2e168\x2e1\x2e2","a4\x3a6d\x3aa4\x3a00\x3a00\x3a01","LAN3","DHCP","HWAP","Online","ETH","10\x3a30","WA8021V5","1","1","0","","0","48560")
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.2","192\x2e168\x2e1\x2e7","02\x3a00\x3a00\x3a00\x3a00\x3a02","LAN3","DHCP","android\x2ddhcp\x2d14","Online","ETH","10\x3a30","Pixel-8","1","0","0","","0","48560")
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.3","192\x2e168\x2e1\x2e9","34\x3a5a\x3a60\x3a00\x3a00\x3a03","LAN4","DHCP","MSFT 5\x2e0","Online","ETH","10\x3a30","DESKTOP\x2d1","1","0","0","Office PC","0","48560")
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.4","192\x2e168\x2e1\x2e17","02\x3a00\x3a00\x3a00\x3a00\x3a04","SSID5","DHCP","android\x2ddhcp\x2d13","Online","WIFI","10\x3a30","Galaxy\x2dA32","1","0","0","","0","48560")
new USERDevice("InternetGatewayDevice.LANDevice.1.X_HW_UserDev.5","0\x2e0\x2e0\x2e0","02\x3a00\x3a00\x3a00\x3a00\x3a05","SSID1","DHCP","","Offline","WIFI","10\x3a30","iPhone","0","0","0","","0","0")
'''


def test_parse_lan_devices():
    d = parse_lan_devices(LAN_DEVS)
    assert "02:00:00:00:00:05" not in d  # offline
    assert d["a4:6d:a4:00:00:01"]["kind"] == "Huawei Wi-Fi mesh point"
    assert d["a4:6d:a4:00:00:01"]["link"] == "cable, port LAN 3"
    phone = d["02:00:00:00:00:02"]  # on the mesh point's port -> behind it
    assert (phone["hostname"], phone["kind"], phone["via"]) == ("Pixel-8", "Android 14", "WA8021V5")
    assert d["34:5a:60:00:00:03"]["hostname"] == "Office PC"  # panel alias wins
    assert d["34:5a:60:00:00:03"]["link"] == "cable, port LAN 4"
    assert d["02:00:00:00:00:04"]["link"] == "Wi-Fi 5 GHz"
