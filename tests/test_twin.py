"""Tests for sanitized TR-181 snapshots and containerlab twin bundle creation."""

import json
from pathlib import Path

from usp_mcp.twin import sanitize_snapshot, write_twin_bundle


def test_snapshot_strips_secrets_controllers_and_remaps_ports(tmp_path: Path) -> None:
    raw = {
        "Device.MQTT.Client.1.": {"BrokerAddress": "prod.isp.example", "Password": "prod-password"},
        "Device.LocalAgent.Controller.1.": {"EndpointID": "self::prod-acs"},
        "Device.LocalAgent.ControllerTrust.Role.1.": {"Name": "ProdAdmin"},
        "Device.DeviceInfo.X_ISPX-CO_ImageKey.1.": {"Key": "prod-key"},
        "Device.Ethernet.Interface.1.": {"Name": "wan", "HardwareAlias": "hw0", "Enable": "true"},
        "Device.Ethernet.Interface.2.": {"Name": "lan1", "Enable": "true"},
        "Device.PPP.Interface.1.": {"Username": "sub@isp", "Password": "ppp-secret", "Enable": "true"},
        "Device.WiFi.AccessPoint.1.Security.": {"KeyPassphrase": "wifi-secret", "ModeEnabled": "WPA3-Personal"},
    }
    rows = sanitize_snapshot(raw, secret_paths={"Device.PPP.Interface.{i}.Password"})
    blob = json.dumps(rows)
    for forbidden in ("prod-password", "self::prod-acs", "ProdAdmin", "prod-key", "ppp-secret", "wifi-secret", "hw0"):
        assert forbidden not in blob

    eth_rows = {r["number"]: r["values"] for r in rows if r["table"] == "Device.Ethernet.Interface."}
    assert eth_rows[1]["Name"] == "eth1"
    assert eth_rows[2]["Name"] == "eth2"

    bundle = write_twin_bundle(tmp_path / "twin", rows)
    assert Path(bundle["first_json"]).exists()
    topo = Path(bundle["lab_clab_yml"]).read_text(encoding="utf-8")
    assert "dot1os-router:latest" in topo
    assert "first.json:/etc/dot1os/first.json:ro" in topo
