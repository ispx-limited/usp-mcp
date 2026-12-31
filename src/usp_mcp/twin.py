"""Sanitized TR-181 snapshot builder and containerlab twin bundle writer."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from usp_mcp.guardrails import BLOCKED_ADMIN_PREFIXES, _leaf_is_sensitive
from usp_mcp.schema import path_template

_ROW_RE = re.compile(r"^(Device\.[^.]+\.(?:[^.]+\.)*?)(\d+)\.$")
_EXCLUDED_TABLES = (
    *BLOCKED_ADMIN_PREFIXES,
    "Device.MQTT.Client.",
    "Device.LocalAgent.Subscription.",
    "Device.LocalAgent.Request.",
    "Device.DeviceInfo.VendorLogFile.",
)
_PORT_MAP: dict[str, str] = {
    "wan": "eth1",
    "eth0": "eth1",
    "lan1": "eth2",
    "lan2": "eth2",
    "lan3": "eth2",
    "lan4": "eth2",
}


def _remap_port_names(value: str) -> str:
    return _PORT_MAP.get(value.strip().lower(), value)


def sanitize_snapshot(
    raw_tree: dict[str, dict[str, str]],
    secret_paths: set[str] | None = None,
    controller_broker: str = "mqtt://203.0.113.1:1883",
    controller_id: str = "self::usp-mcp",
) -> list[dict[str, Any]]:
    """Builds a secret-free first.json suitable for a dot1os-router containerlab twin."""
    secret_paths = secret_paths or set()
    rows: list[dict[str, Any]] = []
    broker_addr = controller_broker.split("://", 1)[-1].rsplit(":", 1)[0]
    broker_port = controller_broker.rsplit(":", 1)[-1] if ":" in controller_broker.split("://", 1)[-1] else "1883"

    # Emit clean lab controller and scoped AI role (no secrets, no real ACS details).
    rows.extend(
        [
            {
                "table": "Device.MQTT.Client.",
                "number": 1,
                "values": {
                    "Enable": "true",
                    "Alias": "twin-broker",
                    "BrokerAddress": broker_addr,
                    "BrokerPort": broker_port,
                    "TransportProtocol": "TCP/IP",
                },
            },
            {
                "table": "Device.LocalAgent.ControllerTrust.Role.",
                "number": 1,
                "values": {"Enable": "true", "Alias": "ai-twin", "Name": "AITwin"},
            },
            {
                "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
                "number": 1,
                "values": {
                    "Enable": "true",
                    "Order": "1",
                    "Targets": "Device.",
                    "Param": "rwxn",
                    "Obj": "rwxn",
                    "InstantiatedObj": "rwxn",
                    "CommandEvent": "rwxn",
                },
            },
            {
                "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
                "number": 2,
                "values": {
                    "Enable": "true",
                    "Order": "2",
                    "Targets": "Device.LocalAgent.Controller.",
                    "Param": "----",
                    "Obj": "----",
                    "InstantiatedObj": "----",
                    "CommandEvent": "----",
                },
            },
            {
                "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
                "number": 3,
                "values": {
                    "Enable": "true",
                    "Order": "3",
                    "Targets": "Device.LocalAgent.ControllerTrust.",
                    "Param": "----",
                    "Obj": "----",
                    "InstantiatedObj": "----",
                    "CommandEvent": "----",
                },
            },
            {
                "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
                "number": 4,
                "values": {
                    "Enable": "true",
                    "Order": "4",
                    "Targets": "Device.DeviceInfo.X_ISPX-CO_ImageKey.",
                    "Param": "----",
                    "Obj": "----",
                    "InstantiatedObj": "----",
                    "CommandEvent": "----",
                },
            },
            {
                "table": "Device.LocalAgent.Controller.",
                "number": 1,
                "values": {
                    "Enable": "true",
                    "Alias": "usp-mcp",
                    "EndpointID": controller_id,
                    "AssignedRole": "Device.LocalAgent.ControllerTrust.Role.1",
                },
            },
            {
                "table": "Device.LocalAgent.Controller.1.MTP.",
                "number": 1,
                "values": {
                    "Enable": "true",
                    "Protocol": "MQTT",
                    "MQTT.Reference": "Device.MQTT.Client.1",
                },
            },
        ]
    )

    for obj_path, params in sorted(raw_tree.items()):
        if any(obj_path.startswith(prefix) for prefix in _EXCLUDED_TABLES):
            continue
        match = _ROW_RE.match(obj_path)
        if match is None:
            continue
        table, number = match.group(1), int(match.group(2))
        clean_values: dict[str, str] = {}
        for name, value in sorted(params.items()):
            full_path = f"{obj_path}{name}"
            if path_template(full_path) in secret_paths or _leaf_is_sensitive(full_path):
                continue
            if name in ("HardwareAlias", "Place", "SysfsPath"):
                continue
            clean_values[name] = _remap_port_names(value) if name in ("Name", "IfName") else value
        if clean_values:
            rows.append({"table": table, "number": number, "values": clean_values})

    return rows


def write_twin_bundle(
    output_dir: str | Path,
    first_rows: list[dict[str, Any]],
    lab_name: str = "usp-twin",
    router_image: str = "dot1os-router:latest",
) -> dict[str, str]:
    """Writes first.json and lab.clab.yml for containerlab deployment."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    first_path = out / "first.json"
    first_path.write_text(json.dumps(first_rows, indent=2) + "\n", encoding="utf-8")

    topo = f"""name: {lab_name}
mgmt: {{ network: "{lab_name}", ipv4-subnet: "172.31.239.0/24" }}
topology:
  kinds:
    linux: {{ image: dot1os-emulator, cmd: sleep infinity }}
  nodes:
    cpe:
      kind: linux
      image: {router_image}
      cmd: ""
      binds: ["./first.json:/etc/dot1os/first.json:ro"]
    home:
      kind: linux
      exec: ["ip route del default"]
  links:
    - endpoints: ["cpe:eth2", "home:eth1"]
"""
    lab_path = out / "lab.clab.yml"
    lab_path.write_text(topo, encoding="utf-8")
    return {"first_json": str(first_path), "lab_clab_yml": str(lab_path), "row_count": str(len(first_rows))}
