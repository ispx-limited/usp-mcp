"""Unit tests for HerderBackend using httpx.MockTransport."""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest

from usp_mcp.backends.base import UspError
from usp_mcp.backends.herder import HerderBackend, _normalize_api_base
from usp_mcp.backends.parsers import REPLAY_CMD, VALIDATE_CMD

DEVICE_ID = str(uuid.uuid4())
ENDPOINT = "os::02D105-HERDER1"


def _make_transport(
    *,
    fail_replay_unsupported: bool = False,
    fail_task_type: str | None = None,
    empty_live_get: bool = False,
) -> tuple[httpx.MockTransport, list[tuple[str, str, Any]]]:
    tasks: dict[str, dict[str, Any]] = {}
    seen: list[tuple[str, str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer oacs_test_key"
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen.append((request.method, request.url.path, body))
        path = request.url.path

        if request.method == "GET" and path == "/api/v1/devices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": DEVICE_ID,
                            "oui": "02D105",
                            "serial_number": "HERDER1",
                            "model": "TestGW",
                            "firmware_version": "0.2.0",
                            "wan_address": "192.0.2.10",
                        }
                    ]
                },
            )

        if request.method == "GET" and path == f"/api/v1/devices/{DEVICE_ID}/parameters":
            return httpx.Response(
                200,
                json={"data": [{"path": "Device.DeviceInfo.ModelName", "value": "CachedGW"}]},
            )

        if request.method == "GET" and path == f"/api/v1/devices/{DEVICE_ID}/events":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"at": "2026-12-31T10:00:00Z", "kind": "reboot", "detail": {"cause": "spontaneous"}},
                    ]
                },
            )

        if request.method == "POST" and path == "/api/v1/tasks":
            assert "idempotency_key" in body
            tid = str(uuid.uuid4())
            ttype = body["task_type"]
            if fail_task_type == ttype:
                tasks[tid] = {
                    "id": tid,
                    "status": "failed",
                    "error_message": "denied",
                    "result": {"fault_code": 7006},
                }
            elif ttype == "GetParameterValues":
                result = (
                    {}
                    if empty_live_get
                    else {
                        "getResp": {
                            "reqPathResults": [
                                {
                                    "requestedPath": "Device.DeviceInfo.",
                                    "resolvedPathResults": [
                                        {
                                            "resolvedPath": "Device.DeviceInfo.",
                                            "resultParams": {"FriendlyName": "home"},
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                )
                tasks[tid] = {"id": tid, "status": "completed", "result": result}
            elif ttype == "GetInstances":
                tasks[tid] = {
                    "id": tid,
                    "status": "completed",
                    "result": {
                        "getInstancesResp": {
                            "reqPathResults": [
                                {
                                    "requestedPath": "Device.WiFi.SSID.",
                                    "currInsts": [
                                        {
                                            "instantiatedObjPath": "Device.WiFi.SSID.1.",
                                            "uniqueKeys": {"Alias": "a"},
                                        }
                                    ],
                                }
                            ]
                        }
                    },
                }
            elif ttype == "GetSupportedDM":
                tasks[tid] = {
                    "id": tid,
                    "status": "completed",
                    "result": {"getSupportedDmResp": {"reqObjResults": [{"requestedObjPath": "Device."}]}},
                }
            elif ttype == "SetParameterValues":
                assert body["payload"]["parameters"] == [{"name": "Device.DeviceInfo.FriendlyName", "value": "study"}]
                tasks[tid] = {
                    "id": tid,
                    "status": "completed",
                    "result": {"setResp": {"updatedObjResults": []}},
                }
            elif ttype == "AddObject":
                tasks[tid] = {
                    "id": tid,
                    "status": "completed",
                    "result": {
                        "addResp": {
                            "createdObjResults": [
                                {
                                    "requestedPath": body["payload"]["obj_path"],
                                    "operStatus": {
                                        "operSuccess": {
                                            "instantiatedPath": f"{body['payload']['obj_path']}1.",
                                            "uniqueKeys": {"Alias": "pm1"},
                                        }
                                    },
                                }
                            ]
                        }
                    },
                }
            elif ttype == "DeleteObject":
                tasks[tid] = {
                    "id": tid,
                    "status": "completed",
                    "result": {
                        "deleteResp": {
                            "deletedObjResults": [
                                {
                                    "requestedPath": body["payload"]["obj_paths"][0],
                                    "operStatus": {"operSuccess": {"affectedPaths": body["payload"]["obj_paths"]}},
                                }
                            ]
                        }
                    },
                }
            elif ttype == "Operate":
                cmd = body["payload"]["command"]
                if cmd == VALIDATE_CMD:
                    tasks[tid] = {
                        "id": tid,
                        "status": "completed",
                        "result": {
                            "operateResp": {
                                "operationResults": [
                                    {
                                        "reqOutputArgs": {
                                            "outputArgs": {
                                                "Valid": "true",
                                                "Managers": "device",
                                                "ReachabilityTrial": "false",
                                            }
                                        }
                                    }
                                ]
                            }
                        },
                    }
                elif cmd == REPLAY_CMD:
                    if fail_replay_unsupported:
                        tasks[tid] = {
                            "id": tid,
                            "status": "completed",
                            "result": {
                                "operateResp": {
                                    "operationResults": [
                                        {
                                            "cmdFailure": {
                                                "errCode": 7022,
                                                "errMsg": "unsupported command",
                                            }
                                        }
                                    ]
                                }
                            },
                        }
                    else:
                        tasks[tid] = {
                            "id": tid,
                            "status": "completed",
                            "result": {
                                "operateResp": {
                                    "operationResults": [
                                        {
                                            "reqOutputArgs": {
                                                "outputArgs": {
                                                    "BufferStart": "2026-12-31T09:50:00Z",
                                                    "EventCount": "1",
                                                    "Truncated": "false",
                                                    "Events": json.dumps(
                                                        [
                                                            {
                                                                "seq": 2,
                                                                "first_time": "2026-12-31T09:55:00Z",
                                                                "last_time": "2026-12-31T09:56:00Z",
                                                                "count": 3,
                                                                "path": "Device.PPP.X_ISPX-CO_Fault!",
                                                                "values": {"Reason": "auth"},
                                                            }
                                                        ]
                                                    ),
                                                }
                                            }
                                        }
                                    ]
                                }
                            },
                        }
                else:
                    tasks[tid] = {
                        "id": tid,
                        "status": "completed",
                        "result": {
                            "operateResp": {
                                "operationResults": [{"reqOutputArgs": {"outputArgs": {"Status": "Complete"}}}]
                            }
                        },
                    }
            return httpx.Response(201, json={"id": tid, "status": "pending"})

        if request.method == "GET" and path.startswith("/api/v1/tasks/"):
            tid = path.rsplit("/", 1)[1]
            return httpx.Response(200, json=tasks[tid])

        return httpx.Response(404, json={"detail": f"unexpected {request.method} {path}"})

    return httpx.MockTransport(handler), seen


def test_normalize_api_base() -> None:
    assert _normalize_api_base("https://acs.example") == "https://acs.example/api/v1"
    assert _normalize_api_base("https://acs.example/") == "https://acs.example/api/v1"
    assert _normalize_api_base("https://acs.example/api") == "https://acs.example/api/v1"
    assert _normalize_api_base("https://acs.example/api/v1/") == "https://acs.example/api/v1"


async def test_herder_backend_all_operations() -> None:
    transport, _seen = _make_transport()
    backend = HerderBackend(
        "https://acs.example",
        api_key="oacs_test_key",
        poll_interval=0.01,
        transport=transport,
    )
    await backend.start()
    try:
        gws = await backend.list_gateways()
        assert len(gws) == 1
        assert gws[0].endpoint == ENDPOINT

        got = await backend.get(ENDPOINT, ["Device.DeviceInfo."])
        assert got["Device.DeviceInfo."]["FriendlyName"] == "home"

        # Serial number and UUID resolve without extra failure.
        insts = await backend.get_instances(DEVICE_ID, ["Device.WiFi.SSID."])
        assert insts["Device.WiFi.SSID."][0]["path"] == "Device.WiFi.SSID.1."

        dm = await backend.get_supported_dm("HERDER1", ["Device."])
        assert dm["reqObjResults"][0]["requestedObjPath"] == "Device."

        set_res = await backend.set(ENDPOINT, {"Device.DeviceInfo.": {"FriendlyName": "study"}})
        assert "setResp" in set_res

        add_res = await backend.add(ENDPOINT, "Device.NAT.PortMapping.", {"Enable": "true"})
        assert add_res["created_path"] == "Device.NAT.PortMapping.1."

        del_res = await backend.delete(ENDPOINT, ["Device.NAT.PortMapping.1."])
        assert del_res["Device.NAT.PortMapping.1."] == ["Device.NAT.PortMapping.1."]

        op_res = await backend.operate(ENDPOINT, "Device.IP.Diagnostics.IPPing()", {"Host": "1.1.1.1"})
        assert op_res["Status"] == "Complete"

        val = await backend.validate_commit(
            ENDPOINT, [{"Set": {"path": "Device.DeviceInfo.FriendlyName", "value": "x"}}]
        )
        assert val.valid is True
        assert val.managers == ["device"]

        replay = await backend.replay_events(ENDPOINT)
        assert replay.event_count == 1
        assert replay.events[0].count == 3
    finally:
        await backend.stop()


async def test_herder_fallbacks_and_errors() -> None:
    transport, _ = _make_transport(fail_replay_unsupported=True, empty_live_get=True)
    backend = HerderBackend("https://acs.example/api", api_key="oacs_test_key", poll_interval=0.01, transport=transport)
    await backend.start()
    try:
        got = await backend.get(ENDPOINT, ["Device.DeviceInfo."])
        assert got["Device.DeviceInfo."]["ModelName"] == "CachedGW"

        replay = await backend.replay_events(ENDPOINT)
        assert replay.event_count == 1
        assert replay.events[0].path == "Device.Events.reboot!"
        assert replay.events[0].values["cause"] == "spontaneous"
    finally:
        await backend.stop()

    fail_transport, _ = _make_transport(fail_task_type="Operate")
    fail_backend = HerderBackend(
        "https://acs.example/api/v1", api_key="oacs_test_key", poll_interval=0.01, transport=fail_transport
    )
    await fail_backend.start()
    try:
        with pytest.raises(UspError) as exc:
            await fail_backend.operate(ENDPOINT, "Device.Denied()")
        assert exc.value.code == 7006
    finally:
        await fail_backend.stop()
