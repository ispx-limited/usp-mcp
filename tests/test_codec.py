"""Unit tests for TR-369 protobuf wire codec and USP 1.3 messages."""

import pytest

from usp_mcp.usp.codec import (
    ADD,
    ADD_RESP,
    DELETE,
    DELETE_RESP,
    ERROR,
    GET,
    GET_INSTANCES,
    GET_INSTANCES_RESP,
    GET_RESP,
    GET_SUPPORTED_DM,
    GET_SUPPORTED_DM_RESP,
    NOTIFY,
    NOTIFY_RESP,
    OPERATE,
    OPERATE_RESP,
    SET,
    SET_RESP,
    UspError,
    encode_add,
    encode_delete,
    encode_error,
    encode_get,
    encode_get_instances,
    encode_get_supported_dm,
    encode_notify_resp,
    encode_operate,
    encode_set,
    parse_add_resp,
    parse_delete_resp,
    parse_get_instances_resp,
    parse_get_resp,
    parse_get_supported_dm_resp,
    parse_notify,
    parse_operate_resp,
    parse_record,
    parse_set_resp,
    wrap_record,
)
from usp_mcp.usp.pb import f_bool, f_entry, f_fixed32, f_msg, f_str, f_varint, parse_fields


def test_request_envelopes_round_trip() -> None:
    checks = [
        (encode_get("self::c", "os::g", "m1", ["Device.DeviceInfo."]), GET, "m1"),
        (encode_get_instances("self::c", "os::g", "m2", ["Device.WiFi.SSID."], True), GET_INSTANCES, "m2"),
        (encode_get_supported_dm("self::c", "os::g", "m3", ["Device."]), GET_SUPPORTED_DM, "m3"),
        (encode_set("self::c", "os::g", "m4", {"Device.DeviceInfo.": {"FriendlyName": "home"}}), SET, "m4"),
        (encode_add("self::c", "os::g", "m5", "Device.LocalAgent.Subscription.", {"ID": "s1"}), ADD, "m5"),
        (encode_delete("self::c", "os::g", "m6", ["Device.LocalAgent.Subscription.1."]), DELETE, "m6"),
        (
            encode_operate("self::c", "os::g", "m7", "Device.IP.Diagnostics.IPPing()", "k1", {"Host": "1.1.1.1"}),
            OPERATE,
            "m7",
        ),
        (encode_notify_resp("self::c", "os::g", "m8", "s1"), NOTIFY_RESP, "m8"),
    ]
    for raw, expected_type, expected_id in checks:
        rec = parse_record(raw)
        assert rec.version == "1.3"
        assert rec.from_id == "self::c"
        assert rec.to_id == "os::g"
        assert rec.msg_id == expected_id
        assert rec.msg_type == expected_type


def test_parse_responses_and_errors() -> None:
    gr = f_msg(
        1,
        f_str(1, "Device.DeviceInfo.") + f_msg(4, f_str(1, "Device.DeviceInfo.") + f_entry(2, "ModelName", "TestGW")),
    )
    rec = parse_record(wrap_record("os::g", "self::c", "1", GET_RESP, f_msg(2, f_msg(1, gr))))
    assert parse_get_resp(rec.body) == {"Device.DeviceInfo.": {"ModelName": "TestGW"}}

    gi = f_msg(
        1,
        f_str(1, "Device.WiFi.SSID.") + f_msg(4, f_str(1, "Device.WiFi.SSID.1.") + f_entry(2, "Alias", "main")),
    )
    rec = parse_record(wrap_record("os::g", "self::c", "2", GET_INSTANCES_RESP, f_msg(2, f_msg(3, gi))))
    assert parse_get_instances_resp(rec.body)["Device.WiFi.SSID."][0]["path"] == "Device.WiFi.SSID.1."

    so = (
        f_str(1, "Device.DeviceInfo.")
        + f_bool(3, False)
        + f_msg(6, f_str(1, "FriendlyName") + f_bool(2, True))
        + f_msg(5, f_str(1, "Boot!") + f_str(2, "Cause"))
        + f_msg(4, f_str(1, "Reboot()"))
    )
    rec = parse_record(
        wrap_record("os::g", "self::c", "3", GET_SUPPORTED_DM_RESP, f_msg(2, f_msg(2, f_msg(1, f_msg(5, so)))))
    )
    dm = parse_get_supported_dm_resp(rec.body)
    assert dm["Device.DeviceInfo."]["params"] == [{"name": "FriendlyName", "writable": True}]

    sr = f_msg(
        1,
        f_str(1, "Device.DeviceInfo.")
        + f_msg(2, f_msg(2, f_msg(1, f_str(1, "Device.DeviceInfo.") + f_entry(3, "FriendlyName", "lab")))),
    )
    rec = parse_record(wrap_record("os::g", "self::c", "4", SET_RESP, f_msg(2, f_msg(4, sr))))
    assert parse_set_resp(rec.body)["Device.DeviceInfo."]["Device.DeviceInfo."]["FriendlyName"] == "lab"

    ar = f_msg(1, f_str(1, "Device.X.") + f_msg(2, f_msg(2, f_str(1, "Device.X.1.") + f_entry(3, "ID", "s1"))))
    rec = parse_record(wrap_record("os::g", "self::c", "5", ADD_RESP, f_msg(2, f_msg(5, ar))))
    assert parse_add_resp(rec.body)["path"] == "Device.X.1."

    dr = f_msg(1, f_str(1, "Device.X.1.") + f_msg(2, f_msg(2, f_str(1, "Device.X.1."))))
    rec = parse_record(wrap_record("os::g", "self::c", "6", DELETE_RESP, f_msg(2, f_msg(6, dr))))
    assert parse_delete_resp(rec.body)["Device.X.1."] == ["Device.X.1."]

    op = f_msg(1, f_str(1, "Device.Test()") + f_str(2, "Device.LocalAgent.Request.1"))
    rec = parse_record(wrap_record("os::g", "self::c", "7", OPERATE_RESP, f_msg(2, f_msg(7, op))))
    assert parse_operate_resp(rec.body)[0]["req_obj_path"] == "Device.LocalAgent.Request.1"

    err_rec = parse_record(encode_error("os::g", "self::c", "8", 7006, "Permission denied"))
    assert err_rec.msg_type == ERROR
    with pytest.raises(UspError) as exc:
        parse_get_resp(err_rec.body)
    assert exc.value.code == 7006

    # OperationComplete notification with error
    oc = (
        f_str(1, "Device.LocalAgent.")
        + f_str(2, "X_ISPX-CO_Validate()")
        + f_str(3, "k1")
        + f_msg(5, f_fixed32(1, 7022) + f_str(2, "bad json"))
    )
    n_rec = parse_record(
        wrap_record(
            "os::g", "self::c", "n1", NOTIFY, f_msg(1, f_msg(8, f_str(1, "sub1") + f_bool(2, True) + f_msg(7, oc)))
        )
    )
    note = parse_notify(n_rec.body)
    assert note.kind == "oper_complete"
    assert note.send_resp is True
    assert note.payload["error_code"] == 7022

    # Truncated varint rejected
    with pytest.raises(ValueError):
        parse_fields(bytes([0x08, 0xFF]))
    assert f_varint(1, 0) == b""
