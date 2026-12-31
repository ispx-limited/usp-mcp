"""Integration tests for EmbeddedMqttBroker and UspDirectBackend using a mock USP agent."""

from __future__ import annotations

import asyncio
import json
import struct

import pytest

from usp_mcp.backends.usp_direct import REPLAY_CMD, VALIDATE_CMD, UspDirectBackend, UspError
from usp_mcp.usp.codec import (
    ADD,
    ADD_RESP,
    DELETE,
    DELETE_RESP,
    GET,
    GET_RESP,
    NOTIFY,
    NOTIFY_RESP,
    OPERATE,
    OPERATE_RESP,
    SET,
    SET_RESP,
    encode_error,
    parse_notify,
    parse_record,
    wrap_record,
)
from usp_mcp.usp.mqtt_server import _encode_remaining, _encode_str, _read_str
from usp_mcp.usp.pb import all_of, as_str, f_bool, f_entry, f_msg, f_str, first, parse_fields, parse_map


async def _mqtt_send(writer: asyncio.StreamWriter, kind: int, body: bytes) -> None:
    writer.write(bytes([kind]) + _encode_remaining(len(body)) + body)
    await writer.drain()


async def _mqtt_read(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    kind = (await reader.readexactly(1))[0]
    length = 0
    for shift in range(0, 28, 7):
        b = (await reader.readexactly(1))[0]
        length |= (b & 0x7F) << shift
        if not (b & 0x80):
            return kind, await reader.readexactly(length) if length else b""
    raise AssertionError("bad mqtt length")


async def _run_mock_agent(port: int, stop: asyncio.Event) -> list[str]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    gw = "os::02D105-MOCK1"
    received_notify_resps: list[str] = []
    values: dict[str, dict[str, str]] = {
        "Device.DeviceInfo.": {"FriendlyName": "home", "ModelName": "MockGW"},
        "Device.LocalAgent.Subscription.": {},
    }
    subs: dict[str, str] = {}

    connect = _encode_str("MQTT") + bytes([4, 0x02, 0, 60]) + _encode_str(gw)
    await _mqtt_send(writer, 0x10, connect)
    assert (await _mqtt_read(reader))[0] == 0x20

    sub_body = struct.pack("!H", 1) + _encode_str(f"usp/v1/agent/{gw}/#") + b"\x00"
    await _mqtt_send(writer, 0x82, sub_body)
    assert (await _mqtt_read(reader))[0] == 0x90

    ob = f_str(1, "02D105") + f_str(2, "MockGW") + f_str(3, "MOCK1") + f_str(4, "1.3")
    ob_rec = wrap_record(gw, "self::usp-mcp", "boot-1", NOTIFY, f_msg(1, f_msg(8, f_bool(2, True) + f_msg(8, ob))))
    topic = f"usp/v1/controller/{gw}/reply-to=usp%2Fv1%2Fagent%2F{gw}"
    await _mqtt_send(writer, 0x30, _encode_str(topic) + ob_rec)

    async def send_rec(payload: bytes) -> None:
        await _mqtt_send(writer, 0x30, _encode_str(topic) + payload)

    while not stop.is_set():
        try:
            kind, body = await asyncio.wait_for(_mqtt_read(reader), timeout=0.1)
        except TimeoutError:
            continue
        if (kind & 0xF0) != 0x30:
            continue
        _, pos = _read_str(body, 0)
        if kind & 0x06:
            pos += 2
        rec = parse_record(body[pos:])
        if rec.msg_type == NOTIFY_RESP:
            received_notify_resps.append(rec.msg_id)
            continue
        req = parse_fields(bytes(first(rec.body, 1, b"")))
        if rec.msg_type == GET:
            g = parse_fields(bytes(first(req, 1, b"")))
            res_entries = bytearray()
            for p_raw in all_of(g, 1):
                p = as_str(p_raw)
                if p.startswith("Device.Forbidden."):
                    res_entries.extend(f_msg(1, f_str(1, p) + f_msg(2, b"")))
                    await send_rec(encode_error(gw, rec.from_id, rec.msg_id, 7006, "Permission denied"))
                    res_entries = bytearray()
                    break
                matched = bytearray()
                for obj_path, params in values.items():
                    if obj_path.startswith(p):
                        matched.extend(
                            f_msg(4, f_str(1, obj_path) + b"".join(f_entry(2, k, v) for k, v in params.items()))
                        )
                res_entries.extend(f_msg(1, f_str(1, p) + bytes(matched)))
            if res_entries:
                await send_rec(
                    wrap_record(gw, rec.from_id, rec.msg_id, GET_RESP, f_msg(2, f_msg(1, bytes(res_entries))))
                )
        elif rec.msg_type == SET:
            s = parse_fields(bytes(first(req, 4, b"")))
            uo = parse_fields(bytes(first(s, 2, b"")))
            obj_path = as_str(first(uo, 1, b""))
            updated = {}
            for ps_raw in all_of(uo, 2):
                ps = parse_fields(bytes(ps_raw))
                k, v = as_str(first(ps, 1, b"")), as_str(first(ps, 2, b""))
                values.setdefault(obj_path, {})[k] = v
                updated[k] = v
            ok = f_msg(1, f_str(1, obj_path) + b"".join(f_entry(3, k, v) for k, v in updated.items()))
            sr = f_msg(1, f_str(1, obj_path) + f_msg(2, f_msg(2, ok)))
            await send_rec(wrap_record(gw, rec.from_id, rec.msg_id, SET_RESP, f_msg(2, f_msg(4, sr))))
        elif rec.msg_type == ADD:
            a = parse_fields(bytes(first(req, 5, b"")))
            co = parse_fields(bytes(first(a, 2, b"")))
            table = as_str(first(co, 1, b""))
            kv = {}
            for ps_raw in all_of(co, 2):
                ps = parse_fields(bytes(ps_raw))
                kv[as_str(first(ps, 1, b""))] = as_str(first(ps, 2, b""))
            idx = len(subs) + 1
            row = f"{table}{idx}."
            subs[kv.get("ReferenceList", "")] = kv.get("ID", f"s{idx}")
            values[row] = kv
            ar = f_msg(1, f_str(1, table) + f_msg(2, f_msg(2, f_str(1, row) + f_entry(3, "ID", kv.get("ID", "")))))
            await send_rec(wrap_record(gw, rec.from_id, rec.msg_id, ADD_RESP, f_msg(2, f_msg(5, ar))))
        elif rec.msg_type == DELETE:
            d = parse_fields(bytes(first(req, 6, b"")))
            path = as_str(first(d, 2, b""))
            values.pop(path, None)
            dr = f_msg(1, f_str(1, path) + f_msg(2, f_msg(2, f_str(1, path))))
            await send_rec(wrap_record(gw, rec.from_id, rec.msg_id, DELETE_RESP, f_msg(2, f_msg(6, dr))))
        elif rec.msg_type == OPERATE:
            op = parse_fields(bytes(first(req, 7, b"")))
            cmd = as_str(first(op, 1, b""))
            cmd_key = as_str(first(op, 2, b""))
            args = parse_map(op, 4)
            ack = f_msg(1, f_str(1, cmd) + f_str(2, "Device.LocalAgent.Request.1"))
            await send_rec(wrap_record(gw, rec.from_id, rec.msg_id, OPERATE_RESP, f_msg(2, f_msg(7, ack))))
            sub_id = subs.get(cmd, "")
            if cmd == VALIDATE_CMD:
                ops = json.loads(args["Operations"])
                valid = "true" if ops else "false"
                out_args = {"Valid": valid, "Managers": "device", "ReachabilityTrial": "false"}
            elif cmd == REPLAY_CMD:
                events = [
                    {
                        "seq": 1,
                        "first_time": "2026-12-31T10:00:00Z",
                        "last_time": "2026-12-31T10:00:05Z",
                        "count": 2,
                        "path": "Device.PPP.X_ISPX-CO_Fault!",
                        "values": {"Code": "timeout"},
                    }
                ]
                out_args = {
                    "BufferStart": "2026-12-31T09:55:00Z",
                    "EventCount": "1",
                    "Truncated": "false",
                    "Events": json.dumps(events),
                }
            else:
                out_args = {"Status": "Complete"}
            obj_part, name_part = cmd.rsplit(".", 1)
            oc = (
                f_str(1, f"{obj_part}.")
                + f_str(2, name_part)
                + f_str(3, cmd_key)
                + f_msg(4, b"".join(f_entry(1, k, v) for k, v in out_args.items()))
            )
            await send_rec(
                wrap_record(
                    gw, rec.from_id, f"oc-{cmd_key}", NOTIFY, f_msg(1, f_msg(8, f_str(1, sub_id) + f_msg(7, oc)))
                )
            )

    writer.close()
    await writer.wait_closed()
    return received_notify_resps


async def test_direct_backend_full_lifecycle() -> None:
    backend = UspDirectBackend(mode="server", host="127.0.0.1", port=0, request_timeout=5.0)
    await backend.start()
    stop = asyncio.Event()
    agent_task = asyncio.create_task(_run_mock_agent(backend.bound_port, stop))
    try:
        for _ in range(50):
            if await backend.list_gateways():
                break
            await asyncio.sleep(0.05)
        gws = await backend.list_gateways()
        assert len(gws) == 1
        ep = gws[0].endpoint
        assert ep == "os::02D105-MOCK1"
        assert gws[0].product_class == "MockGW"

        got = await backend.get(ep, ["Device.DeviceInfo."])
        assert got["Device.DeviceInfo."]["FriendlyName"] == "home"

        with pytest.raises(UspError) as exc:
            await backend.get(ep, ["Device.Forbidden."])
        assert exc.value.code == 7006

        await backend.set(ep, {"Device.DeviceInfo.": {"FriendlyName": "office"}})
        got2 = await backend.get(ep, ["Device.DeviceInfo."])
        assert got2["Device.DeviceInfo."]["FriendlyName"] == "office"

        added = await backend.add(
            ep, "Device.LocalAgent.Subscription.", {"ID": "extra", "ReferenceList": "Device.Boot!"}
        )
        assert added["path"].startswith("Device.LocalAgent.Subscription.")
        deleted = await backend.delete(ep, [added["path"]])
        assert deleted[added["path"]] == [added["path"]]

        val = await backend.validate_commit(ep, [{"Set": {"path": "Device.DeviceInfo.FriendlyName", "value": "x"}}])
        assert val.valid is True
        assert val.managers == ["device"]

        replay = await backend.replay_events(ep)
        assert replay.event_count == 1
        assert replay.events[0].path == "Device.PPP.X_ISPX-CO_Fault!"
    finally:
        stop.set()
        notify_resps = await agent_task
        await backend.stop()
    assert "boot-1" in notify_resps


def test_parse_notify_on_board_request() -> None:
    ob = f_str(1, "02D105") + f_str(2, "GW") + f_str(3, "S1") + f_str(4, "1.3")
    rec = parse_record(
        wrap_record("os::g", "self::c", "b1", NOTIFY, f_msg(1, f_msg(8, f_bool(2, True) + f_msg(8, ob))))
    )
    note = parse_notify(rec.body)
    assert note.kind == "on_board_request"
    assert note.send_resp is True
    assert note.payload["serial_number"] == "S1"
