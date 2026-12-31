"""TR-369 USP 1.3 record and message codecs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .pb import Field, all_of, as_str, f_bool, f_entry, f_msg, f_str, f_varint, first, parse_fields, parse_map

VERSION = "1.3"

# USP Header.MsgType values (usp-msg-1-5.proto)
ERROR = 0
GET = 1
GET_RESP = 2
NOTIFY = 3
SET = 4
SET_RESP = 5
OPERATE = 6
OPERATE_RESP = 7
ADD = 8
ADD_RESP = 9
DELETE = 10
DELETE_RESP = 11
GET_SUPPORTED_DM = 12
GET_SUPPORTED_DM_RESP = 13
GET_INSTANCES = 14
GET_INSTANCES_RESP = 15
NOTIFY_RESP = 16


class UspError(Exception):
    """Error returned by a USP Agent."""

    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"USP error {code}: {message}")


@dataclass
class UspRecord:
    version: str
    to_id: str
    from_id: str
    msg_id: str
    msg_type: int
    body: list[Field]


@dataclass
class UspNotification:
    subscription_id: str
    send_resp: bool
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)


def wrap_record(from_id: str, to_id: str, msg_id: str, msg_type: int, body_bytes: bytes) -> bytes:
    header = f_str(1, msg_id) + f_varint(2, msg_type)
    msg = f_msg(1, header) + f_msg(2, body_bytes)
    nsc = f_msg(2, msg)
    return f_str(1, VERSION) + f_str(2, to_id) + f_str(3, from_id) + f_msg(7, nsc)


def parse_record(raw: bytes) -> UspRecord:
    rec = parse_fields(raw)
    version = as_str(first(rec, 1, b""))
    to_id = as_str(first(rec, 2, b""))
    from_id = as_str(first(rec, 3, b""))
    nsc_raw = first(rec, 7)
    if not isinstance(nsc_raw, (bytes, bytearray)):
        raise ValueError("record missing no_session_context payload")
    nsc = parse_fields(bytes(nsc_raw))
    msg_raw = first(nsc, 2)
    if not isinstance(msg_raw, (bytes, bytearray)):
        raise ValueError("record missing USP message")
    msg = parse_fields(bytes(msg_raw))
    hdr_raw = first(msg, 1, b"")
    body_raw = first(msg, 2, b"")
    hdr = parse_fields(bytes(hdr_raw)) if isinstance(hdr_raw, (bytes, bytearray)) else []
    body = parse_fields(bytes(body_raw)) if isinstance(body_raw, (bytes, bytearray)) else []
    msg_id = as_str(first(hdr, 1, b""))
    msg_type = int(first(hdr, 2, 0))
    return UspRecord(version=version, to_id=to_id, from_id=from_id, msg_id=msg_id, msg_type=msg_type, body=body)


def _req(field_num: int, content: bytes) -> bytes:
    return f_msg(1, f_msg(field_num, content))


def encode_get(from_id: str, to_id: str, msg_id: str, paths: list[str], max_depth: int = 0) -> bytes:
    content = b"".join(f_str(1, p) for p in paths) + f_varint(2, max_depth)
    return wrap_record(from_id, to_id, msg_id, GET, _req(1, content))


def encode_get_supported_dm(
    from_id: str,
    to_id: str,
    msg_id: str,
    paths: list[str],
    first_level_only: bool = True,
    return_commands: bool = True,
    return_events: bool = True,
    return_params: bool = True,
) -> bytes:
    content = (
        b"".join(f_str(1, p) for p in paths)
        + f_bool(2, first_level_only)
        + f_bool(3, return_commands)
        + f_bool(4, return_events)
        + f_bool(5, return_params)
    )
    return wrap_record(from_id, to_id, msg_id, GET_SUPPORTED_DM, _req(2, content))


def encode_get_instances(
    from_id: str, to_id: str, msg_id: str, paths: list[str], first_level_only: bool = True
) -> bytes:
    content = b"".join(f_str(1, p) for p in paths) + f_bool(2, first_level_only)
    return wrap_record(from_id, to_id, msg_id, GET_INSTANCES, _req(3, content))


def encode_set(
    from_id: str,
    to_id: str,
    msg_id: str,
    objects: dict[str, dict[str, str]],
    allow_partial: bool = False,
) -> bytes:
    update_objs = bytearray()
    for obj_path, params in objects.items():
        settings = b"".join(f_msg(2, f_str(1, k) + f_str(2, v) + f_bool(3, False)) for k, v in params.items())
        update_objs.extend(f_msg(2, f_str(1, obj_path) + settings))
    return wrap_record(from_id, to_id, msg_id, SET, _req(4, f_bool(1, allow_partial) + bytes(update_objs)))


def encode_add(
    from_id: str,
    to_id: str,
    msg_id: str,
    table: str,
    params: dict[str, str],
    allow_partial: bool = False,
) -> bytes:
    settings = b"".join(f_msg(2, f_str(1, k) + f_str(2, v) + f_bool(3, False)) for k, v in params.items())
    create_obj = f_msg(2, f_str(1, table) + settings)
    return wrap_record(from_id, to_id, msg_id, ADD, _req(5, f_bool(1, allow_partial) + create_obj))


def encode_delete(
    from_id: str,
    to_id: str,
    msg_id: str,
    paths: list[str],
    allow_partial: bool = False,
) -> bytes:
    content = f_bool(1, allow_partial) + b"".join(f_str(2, p) for p in paths)
    return wrap_record(from_id, to_id, msg_id, DELETE, _req(6, content))


def encode_operate(
    from_id: str,
    to_id: str,
    msg_id: str,
    command: str,
    command_key: str,
    args: dict[str, str] | None = None,
    send_resp: bool = True,
) -> bytes:
    input_args = b"".join(f_entry(4, k, v) for k, v in (args or {}).items())
    content = f_str(1, command) + f_str(2, command_key) + f_bool(3, send_resp) + input_args
    return wrap_record(from_id, to_id, msg_id, OPERATE, _req(7, content))


def encode_notify_resp(from_id: str, to_id: str, msg_id: str, subscription_id: str) -> bytes:
    body = f_msg(2, f_msg(8, f_str(1, subscription_id)))
    return wrap_record(from_id, to_id, msg_id, NOTIFY_RESP, body)


def encode_error(from_id: str, to_id: str, msg_id: str, code: int, message: str) -> bytes:
    from .pb import f_fixed32

    body = f_msg(3, f_fixed32(1, code) + f_str(2, message))
    return wrap_record(from_id, to_id, msg_id, ERROR, body)


def _check_error(body: list[Field]) -> None:
    err_raw = first(body, 3)
    if isinstance(err_raw, (bytes, bytearray)):
        err = parse_fields(bytes(err_raw))
        raise UspError(int(first(err, 1, 7000)), as_str(first(err, 2, b"")))


def _resp_msg(body: list[Field], field_num: int) -> list[Field]:
    _check_error(body)
    resp_raw = first(body, 2)
    if not isinstance(resp_raw, (bytes, bytearray)):
        raise UspError(7000, "missing response body")
    resp = parse_fields(bytes(resp_raw))
    inner_raw = first(resp, field_num)
    if not isinstance(inner_raw, (bytes, bytearray)):
        raise UspError(7000, f"missing response field {field_num}")
    return parse_fields(bytes(inner_raw))


def parse_get_resp(body: list[Field]) -> dict[str, dict[str, str]]:
    gr = _resp_msg(body, 1)
    out: dict[str, dict[str, str]] = {}
    errors: list[UspError] = []
    for rpr_raw in all_of(gr, 1):
        rpr = parse_fields(bytes(rpr_raw))
        err_code = int(first(rpr, 2, 0))
        if err_code:
            errors.append(UspError(err_code, as_str(first(rpr, 3, b""))))
            continue
        for res_raw in all_of(rpr, 4):
            res = parse_fields(bytes(res_raw))
            obj_path = as_str(first(res, 1, b""))
            out.setdefault(obj_path, {}).update(parse_map(res, 2))
    if not out and errors:
        raise errors[0]
    return out


def parse_get_supported_dm_resp(body: list[Field]) -> dict[str, Any]:
    gsdm = _resp_msg(body, 2)
    objects: dict[str, Any] = {}
    for ror_raw in all_of(gsdm, 1):
        ror = parse_fields(bytes(ror_raw))
        err_code = int(first(ror, 2, 0))
        if err_code:
            raise UspError(err_code, as_str(first(ror, 3, b"")))
        for so_raw in all_of(ror, 5):
            so = parse_fields(bytes(so_raw))
            path = as_str(first(so, 1, b""))
            commands = []
            for cmd_raw in all_of(so, 4):
                cmd = parse_fields(bytes(cmd_raw))
                commands.append(
                    {
                        "name": as_str(first(cmd, 1, b"")),
                        "input": [as_str(x) for x in all_of(cmd, 2)],
                        "output": [as_str(x) for x in all_of(cmd, 3)],
                    }
                )
            events = []
            for ev_raw in all_of(so, 5):
                ev = parse_fields(bytes(ev_raw))
                events.append({"name": as_str(first(ev, 1, b"")), "args": [as_str(x) for x in all_of(ev, 2)]})
            params = []
            for p_raw in all_of(so, 6):
                p = parse_fields(bytes(p_raw))
                params.append({"name": as_str(first(p, 1, b"")), "writable": bool(first(p, 2, 0))})
            objects[path] = {
                "is_multi_instance": bool(first(so, 3, 0)),
                "params": params,
                "commands": commands,
                "events": events,
            }
    return objects


def parse_get_instances_resp(body: list[Field]) -> dict[str, list[dict[str, Any]]]:
    gir = _resp_msg(body, 3)
    out: dict[str, list[dict[str, Any]]] = {}
    for rpr_raw in all_of(gir, 1):
        rpr = parse_fields(bytes(rpr_raw))
        req_path = as_str(first(rpr, 1, b""))
        err_code = int(first(rpr, 2, 0))
        if err_code:
            raise UspError(err_code, as_str(first(rpr, 3, b"")))
        rows = []
        for ci_raw in all_of(rpr, 4):
            ci = parse_fields(bytes(ci_raw))
            rows.append({"path": as_str(first(ci, 1, b"")), "unique_keys": parse_map(ci, 2)})
        out[req_path] = rows
    return out


def parse_set_resp(body: list[Field]) -> dict[str, Any]:
    sr = _resp_msg(body, 4)
    results: dict[str, Any] = {}
    for uor_raw in all_of(sr, 1):
        uor = parse_fields(bytes(uor_raw))
        req_path = as_str(first(uor, 1, b""))
        st_raw = first(uor, 2, b"")
        st = parse_fields(bytes(st_raw)) if isinstance(st_raw, (bytes, bytearray)) else []
        err_raw = first(st, 1)
        if isinstance(err_raw, (bytes, bytearray)):
            err = parse_fields(bytes(err_raw))
            raise UspError(int(first(err, 1, 7012)), as_str(first(err, 2, b"")))
        ok_raw = first(st, 2)
        updated: dict[str, dict[str, str]] = {}
        if isinstance(ok_raw, (bytes, bytearray)):
            ok = parse_fields(bytes(ok_raw))
            for uir_raw in all_of(ok, 1):
                uir = parse_fields(bytes(uir_raw))
                updated[as_str(first(uir, 1, b""))] = parse_map(uir, 3)
        results[req_path] = updated
    return results


def parse_add_resp(body: list[Field]) -> dict[str, Any]:
    ar = _resp_msg(body, 5)
    cor_raw = first(ar, 1)
    if not isinstance(cor_raw, (bytes, bytearray)):
        raise UspError(7000, "missing created_obj_results")
    cor = parse_fields(bytes(cor_raw))
    st_raw = first(cor, 2, b"")
    st = parse_fields(bytes(st_raw)) if isinstance(st_raw, (bytes, bytearray)) else []
    err_raw = first(st, 1)
    if isinstance(err_raw, (bytes, bytearray)):
        err = parse_fields(bytes(err_raw))
        raise UspError(int(first(err, 1, 7019)), as_str(first(err, 2, b"")))
    ok_raw = first(st, 2)
    ok = parse_fields(bytes(ok_raw)) if isinstance(ok_raw, (bytes, bytearray)) else []
    return {"path": as_str(first(ok, 1, b"")), "unique_keys": parse_map(ok, 3)}


def parse_delete_resp(body: list[Field]) -> dict[str, list[str]]:
    dr = _resp_msg(body, 6)
    out: dict[str, list[str]] = {}
    for dor_raw in all_of(dr, 1):
        dor = parse_fields(bytes(dor_raw))
        req_path = as_str(first(dor, 1, b""))
        st_raw = first(dor, 2, b"")
        st = parse_fields(bytes(st_raw)) if isinstance(st_raw, (bytes, bytearray)) else []
        err_raw = first(st, 1)
        if isinstance(err_raw, (bytes, bytearray)):
            err = parse_fields(bytes(err_raw))
            raise UspError(int(first(err, 1, 7012)), as_str(first(err, 2, b"")))
        ok_raw = first(st, 2)
        ok = parse_fields(bytes(ok_raw)) if isinstance(ok_raw, (bytes, bytearray)) else []
        out[req_path] = [as_str(p) for p in all_of(ok, 1)]
    return out


def parse_operate_resp(body: list[Field]) -> list[dict[str, Any]]:
    op_resp = _resp_msg(body, 7)
    out: list[dict[str, Any]] = []
    for res_raw in all_of(op_resp, 1):
        res = parse_fields(bytes(res_raw))
        command = as_str(first(res, 1, b""))
        fail_raw = first(res, 4)
        if isinstance(fail_raw, (bytes, bytearray)):
            fail = parse_fields(bytes(fail_raw))
            raise UspError(int(first(fail, 1, 7022)), as_str(first(fail, 2, b"")))
        req_obj_path = as_str(first(res, 2, b""))
        req_out_raw = first(res, 3)
        req_out = parse_map(parse_fields(bytes(req_out_raw)), 1) if isinstance(req_out_raw, (bytes, bytearray)) else {}
        out.append({"command": command, "req_obj_path": req_obj_path, "output_args": req_out})
    return out


def parse_notify(body: list[Field]) -> UspNotification:
    req_raw = first(body, 1)
    if not isinstance(req_raw, (bytes, bytearray)):
        raise ValueError("notify missing request")
    req = parse_fields(bytes(req_raw))
    n_raw = first(req, 8)
    if not isinstance(n_raw, (bytes, bytearray)):
        raise ValueError("request missing notify field")
    n = parse_fields(bytes(n_raw))
    sub_id = as_str(first(n, 1, b""))
    send_resp = bool(first(n, 2, 0))

    if (raw := first(n, 3)) is not None and isinstance(raw, (bytes, bytearray)):
        ev = parse_fields(bytes(raw))
        return UspNotification(
            sub_id,
            send_resp,
            "event",
            {
                "obj_path": as_str(first(ev, 1, b"")),
                "event_name": as_str(first(ev, 2, b"")),
                "params": parse_map(ev, 3),
            },
        )
    if (raw := first(n, 4)) is not None and isinstance(raw, (bytes, bytearray)):
        vc = parse_fields(bytes(raw))
        return UspNotification(
            sub_id,
            send_resp,
            "value_change",
            {"param_path": as_str(first(vc, 1, b"")), "param_value": as_str(first(vc, 2, b""))},
        )
    if (raw := first(n, 5)) is not None and isinstance(raw, (bytes, bytearray)):
        oc = parse_fields(bytes(raw))
        return UspNotification(
            sub_id,
            send_resp,
            "obj_creation",
            {"obj_path": as_str(first(oc, 1, b"")), "unique_keys": parse_map(oc, 2)},
        )
    if (raw := first(n, 6)) is not None and isinstance(raw, (bytes, bytearray)):
        od = parse_fields(bytes(raw))
        return UspNotification(sub_id, send_resp, "obj_deletion", {"obj_path": as_str(first(od, 1, b""))})
    if (raw := first(n, 7)) is not None and isinstance(raw, (bytes, bytearray)):
        op = parse_fields(bytes(raw))
        fail_raw = first(op, 5)
        if isinstance(fail_raw, (bytes, bytearray)):
            fail = parse_fields(bytes(fail_raw))
            return UspNotification(
                sub_id,
                send_resp,
                "oper_complete",
                {
                    "obj_path": as_str(first(op, 1, b"")),
                    "command_name": as_str(first(op, 2, b"")),
                    "command_key": as_str(first(op, 3, b"")),
                    "error_code": int(first(fail, 1, 7022)),
                    "error_msg": as_str(first(fail, 2, b"")),
                },
            )
        out_raw = first(op, 4)
        out_args = parse_map(parse_fields(bytes(out_raw)), 1) if isinstance(out_raw, (bytes, bytearray)) else {}
        return UspNotification(
            sub_id,
            send_resp,
            "oper_complete",
            {
                "obj_path": as_str(first(op, 1, b"")),
                "command_name": as_str(first(op, 2, b"")),
                "command_key": as_str(first(op, 3, b"")),
                "output_args": out_args,
            },
        )
    if (raw := first(n, 8)) is not None and isinstance(raw, (bytes, bytearray)):
        ob = parse_fields(bytes(raw))
        return UspNotification(
            sub_id,
            send_resp,
            "on_board_request",
            {
                "oui": as_str(first(ob, 1, b"")),
                "product_class": as_str(first(ob, 2, b"")),
                "serial_number": as_str(first(ob, 3, b"")),
                "agent_supported_protocol_versions": as_str(first(ob, 4, b"")),
            },
        )
    return UspNotification(sub_id, send_resp, "unknown", {})
