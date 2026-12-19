"""Config / names / trust tests, against a throwaway data folder.
Run: python -m pytest   (or: python tests/test_config.py)"""
import importlib
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

MAC = "aa:bb:cc:dd:ee:01"


def fresh_config():
    """Import config pointed at an empty temp folder (never touches the real %APPDATA%)."""
    os.environ["BYEINTRUDER_HOME"] = tempfile.mkdtemp(prefix="byeintruder-test-")
    import config
    return importlib.reload(config)


def test_defaults_are_not_shared():
    config = fresh_config()
    a = config.load_config()
    a["names"]["x"] = "y"
    assert config.load_config()["names"] == {}, "mutating a loaded config must not leak into DEFAULTS"


def test_rename_any_device_and_clear():
    config = fresh_config()
    cfg = config.rename(MAC, "  Neighbour's   phone? ")
    assert config.device_name(cfg, MAC) == "Neighbour's phone?", "whitespace is collapsed"
    cfg = config.rename(MAC, "")
    assert config.device_name(cfg, MAC) == "", "empty name clears it"


def test_rename_is_capped():
    config = fresh_config()
    cfg = config.rename(MAC, "x" * 500)
    assert len(config.device_name(cfg, MAC)) == config.MAX_NAME


def test_trust_keeps_explicit_name():
    config = fresh_config()
    config.rename(MAC, "Living room TV")
    cfg = config.trust(MAC, "samsung-tv")          # hostname suggested on "That's mine"
    assert MAC in cfg["trusted"]
    assert config.device_name(cfg, MAC) == "Living room TV", "a rename beats the trust-time name"
    cfg = config.untrust(MAC)
    assert MAC not in cfg["trusted"] and config.device_name(cfg, MAC) == "Living room TV"


def test_password_never_written_to_json():
    config = fresh_config()
    config.save_config({"router_user": "root", "router_pass": "secret123"})
    assert "secret123" not in config.CONFIG.read_text(encoding="utf-8")


def test_first_seen_history():
    config = fresh_config()
    dev = [{"ip": "192.168.1.5", "mac": MAC, "hostname": ""}]
    assert config.update_state(dev) == {MAC}, "first time -> new"
    assert config.update_state(dev) == set(), "second time -> not new"
    assert config.load_state()["devices"][MAC]["ip"] == "192.168.1.5"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok  {name}")
    print("all passed")
