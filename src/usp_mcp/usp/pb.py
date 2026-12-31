"""Pure-Python Protocol Buffers wire encoder/decoder matching TR-369 USP 1.3.

Field numbers follow Broadband Forum usp-msg-1-5.proto and usp-record-1-5.proto.
"""

from __future__ import annotations

import struct
from typing import Any

Field = tuple[int, Any]


def varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def f_varint(num: int, value: int) -> bytes:
    return varint((num << 3) | 0) + varint(value) if value else b""


def f_bool(num: int, value: bool) -> bytes:
    return f_varint(num, 1 if value else 0)


def f_fixed32(num: int, value: int) -> bytes:
    return varint((num << 3) | 5) + struct.pack("<I", value & 0xFFFFFFFF) if value else b""


def f_bytes(num: int, data: bytes) -> bytes:
    return varint((num << 3) | 2) + varint(len(data)) + data if data else b""


def f_str(num: int, text: str) -> bytes:
    return f_bytes(num, text.encode("utf-8"))


def f_msg(num: int, data: bytes) -> bytes:
    """Writes a sub-message even when empty so a proto3 oneof arm is selected."""
    return varint((num << 3) | 2) + varint(len(data)) + data


def f_entry(num: int, key: str, value: str) -> bytes:
    return f_msg(num, f_str(1, key) + f_str(2, value))


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(buf):
            raise ValueError("truncated varint")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
    raise ValueError("varint too long")


def parse_fields(buf: bytes) -> list[Field]:
    out: list[Field] = []
    pos = 0
    length = len(buf)
    while pos < length:
        key, pos = _read_varint(buf, pos)
        num = key >> 3
        wire_type = key & 0x7
        if num == 0:
            raise ValueError("invalid field number 0")
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
        elif wire_type == 1:
            if pos + 8 > length:
                raise ValueError("truncated fixed64")
            val = struct.unpack("<Q", buf[pos : pos + 8])[0]
            pos += 8
        elif wire_type == 2:
            size, pos = _read_varint(buf, pos)
            if pos + size > length:
                raise ValueError("truncated length-delimited field")
            val = buf[pos : pos + size]
            pos += size
        elif wire_type == 5:
            if pos + 4 > length:
                raise ValueError("truncated fixed32")
            val = struct.unpack("<I", buf[pos : pos + 4])[0]
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
        out.append((num, val))
    return out


def first(fields: list[Field], num: int, default: Any = None) -> Any:
    for field_num, val in fields:
        if field_num == num:
            return val
    return default


def all_of(fields: list[Field], num: int) -> list[Any]:
    return [val for field_num, val in fields if field_num == num]


def as_str(val: Any) -> str:
    if isinstance(val, (bytes, bytearray)):
        return val.decode("utf-8", errors="replace")
    return ""


def parse_map(fields: list[Field], num: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in all_of(fields, num):
        if not isinstance(raw, (bytes, bytearray)):
            continue
        entry = parse_fields(bytes(raw))
        key = as_str(first(entry, 1, b""))
        val = as_str(first(entry, 2, b""))
        out[key] = val
    return out
