"""Live end-to-end test against a real dot1os-router Docker container.

Run with: USP_MCP_LIVE_DOCKER=1 uv run pytest tests/test_live_dot1os.py
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from usp_mcp.backends.base import UspError
from usp_mcp.backends.usp_direct import UspDirectBackend
from usp_mcp.schema import SchemaIndex
from usp_mcp.server import BridgeConfig, build_server

ROUTER_IMAGE = os.environ.get("USP_MCP_ROUTER_IMAGE", "dot1os-router:latest")
LIVE = os.environ.get("USP_MCP_LIVE_DOCKER") == "1"


def _decode(result: Any) -> dict[str, Any]:
    if getattr(result, "structured_content", None) is not None:
        return dict(result.structured_content)
    return json.loads(result.content[0].text)


def _first_json(broker_ip: str, port: int) -> list[dict[str, Any]]:
    return [
        {
            "table": "Device.MQTT.Client.",
            "number": 1,
            "values": {
                "Enable": "true",
                "Alias": "mcp",
                "BrokerAddress": broker_ip,
                "BrokerPort": str(port),
                "TransportProtocol": "TCP/IP",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.",
            "number": 1,
            "values": {"Enable": "true", "Alias": "ai-support", "Name": "AISupport"},
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 1,
            "values": {
                "Enable": "true",
                "Order": "1",
                "Targets": "Device.",
                "Param": "r--n",
                "Obj": "r--n",
                "InstantiatedObj": "r--n",
                "CommandEvent": "r--n",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 2,
            "values": {
                "Enable": "true",
                "Order": "2",
                "Targets": "Device.LocalAgent.Subscription.",
                "Param": "rwxn",
                "Obj": "rwxn",
                "InstantiatedObj": "rwxn",
                "CommandEvent": "----",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 3,
            "values": {
                "Enable": "true",
                "Order": "3",
                "Targets": "Device.LocalAgent.X_ISPX-CO_Validate()",
                "Param": "----",
                "Obj": "----",
                "InstantiatedObj": "----",
                "CommandEvent": "r-xn",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 4,
            "values": {
                "Enable": "true",
                "Order": "4",
                "Targets": "Device.LocalAgent.X_ISPX-CO_ReplayEvents()",
                "Param": "----",
                "Obj": "----",
                "InstantiatedObj": "----",
                "CommandEvent": "r-xn",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 5,
            "values": {
                "Enable": "true",
                "Order": "5",
                "Targets": "Device.DeviceInfo.FriendlyName",
                "Param": "rw-n",
                "Obj": "----",
                "InstantiatedObj": "----",
                "CommandEvent": "----",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 6,
            "values": {
                "Enable": "true",
                "Order": "6",
                "Targets": "Device.LocalAgent.Controller.",
                "Param": "----",
                "Obj": "----",
                "InstantiatedObj": "----",
                "CommandEvent": "----",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 7,
            "values": {
                "Enable": "true",
                "Order": "7",
                "Targets": "Device.LocalAgent.ControllerTrust.",
                "Param": "----",
                "Obj": "----",
                "InstantiatedObj": "----",
                "CommandEvent": "----",
            },
        },
        {
            "table": "Device.LocalAgent.ControllerTrust.Role.1.Permission.",
            "number": 8,
            "values": {
                "Enable": "true",
                "Order": "8",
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
                "EndpointID": "self::usp-mcp",
                "AssignedRole": "Device.LocalAgent.ControllerTrust.Role.1",
            },
        },
        {
            "table": "Device.LocalAgent.Controller.1.MTP.",
            "number": 1,
            "values": {"Enable": "true", "Protocol": "MQTT", "MQTT.Reference": "Device.MQTT.Client.1"},
        },
    ]


@pytest.mark.skipif(not LIVE, reason="set USP_MCP_LIVE_DOCKER=1 to run against dot1os-router")
async def test_live_dot1os_router_end_to_end(tmp_path: Path) -> None:
    backend = UspDirectBackend(mode="server", host="0.0.0.0", port=0, request_timeout=15.0)
    await backend.start()
    first_path = tmp_path / "first.json"
    first_path.write_text(json.dumps(_first_json("172.17.0.1", backend.bound_port)), encoding="utf-8")
    cname = f"usp-mcp-live-{int(time.time())}"
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--privileged",
            "--name",
            cname,
            "-v",
            f"{first_path}:/etc/dot1os/first.json:ro",
            ROUTER_IMAGE,
        ],
        check=True,
        capture_output=True,
    )
    try:
        ep = ""
        for _ in range(100):
            gws = await backend.list_gateways()
            if gws:
                ep = gws[0].endpoint
                break
            await asyncio.sleep(0.2)
        if not ep:
            logs = subprocess.run(["docker", "logs", cname], check=False, capture_output=True, text=True)
            raise AssertionError(f"dot1os-router did not connect:\n{logs.stdout}\n{logs.stderr}")

        schema = SchemaIndex.from_file()
        mcp = build_server(
            backend, schema=schema, config=BridgeConfig(allow_writes=True), manage_backend_lifespan=False
        )

        summary = _decode(await mcp.call_tool("gateway_summary", {"endpoint": ep}))
        assert "Device.DeviceInfo." in summary["device_info"]

        val_ok = _decode(
            await mcp.call_tool(
                "validate_changes",
                {
                    "endpoint": ep,
                    "operations": [{"Set": {"path": "Device.DeviceInfo.FriendlyName", "value": "twin-ok"}}],
                },
            )
        )
        assert val_ok["valid"] is True

        val_bad = _decode(
            await mcp.call_tool(
                "validate_changes",
                {"endpoint": ep, "operations": [{"Set": {"path": "Device.NoSuch.Param", "value": "x"}}]},
            )
        )
        assert val_bad["valid"] is False

        applied = _decode(
            await mcp.call_tool(
                "apply_changes",
                {
                    "endpoint": ep,
                    "operations": [{"Set": {"path": "Device.DeviceInfo.FriendlyName", "value": "twin-ok"}}],
                },
            )
        )
        assert applied["applied"] is True
        after = await backend.get(ep, ["Device.DeviceInfo.FriendlyName"])
        assert after["Device.DeviceInfo."]["FriendlyName"] == "twin-ok"

        with pytest.raises(Exception) as guard_exc:
            await mcp.call_tool(
                "apply_changes",
                {
                    "endpoint": ep,
                    "operations": [
                        {"Set": {"path": "Device.LocalAgent.Controller.1.EndpointID", "value": "self::evil"}}
                    ],
                },
            )
        assert "blocked" in str(guard_exc.value.__cause__ or guard_exc.value)

        with pytest.raises(UspError) as exc:
            await backend.set(ep, {"Device.LocalAgent.Controller.1.": {"EndpointID": "self::evil"}})
        assert exc.value.code in (7006, 7010, 7013, 7016)

        replay = _decode(await mcp.call_tool("replay_events", {"endpoint": ep}))
        assert replay["buffer_start"].endswith("Z")

        twin = _decode(await mcp.call_tool("snapshot_for_twin", {"endpoint": ep, "output_dir": str(tmp_path / "twin")}))
        assert Path(twin["first_json"]).exists()
        assert Path(twin["lab_clab_yml"]).exists()
    finally:
        subprocess.run(["docker", "stop", cname], check=False, capture_output=True)
        await backend.stop()
