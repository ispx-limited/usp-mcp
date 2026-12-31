"""Lightweight asyncio MQTT 3.1.1 broker for direct LAN and lab USP testing."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

MAX_PACKET_BYTES = 512 * 1024

MessageCallback = Callable[[str, str, bytes], Awaitable[None]]


def _encode_remaining(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out.append(byte)
        if length == 0:
            break
    return bytes(out)


def _encode_str(text: str) -> bytes:
    data = text.encode("utf-8")
    return struct.pack("!H", len(data)) + data


def _read_str(buf: bytes, pos: int) -> tuple[str, int]:
    if pos + 2 > len(buf):
        raise ValueError("truncated mqtt string length")
    size = struct.unpack("!H", buf[pos : pos + 2])[0]
    pos += 2
    if pos + size > len(buf):
        raise ValueError("truncated mqtt string body")
    return buf[pos : pos + size].decode("utf-8", errors="replace"), pos + size


def topic_matches(pattern: str, topic: str) -> bool:
    pat_parts = pattern.split("/")
    top_parts = topic.split("/")
    for idx, pat in enumerate(pat_parts):
        if pat == "#":
            return True
        if idx >= len(top_parts):
            return False
        if pat not in ("+", top_parts[idx]):
            return False
    return len(pat_parts) == len(top_parts)


@dataclass
class _Client:
    client_id: str
    writer: asyncio.StreamWriter
    subscriptions: list[str] = field(default_factory=list)


class EmbeddedMqttBroker:
    """Minimal MQTT 3.1.1 broker supporting CONNECT, SUBSCRIBE, PUBLISH, and PINGREQ."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 1883,
        username: str | None = None,
        password: str | None = None,
        on_message: MessageCallback | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.on_message = on_message
        self._server: asyncio.AbstractServer | None = None
        self._clients: dict[int, _Client] = {}
        self._next_pkt_id = 1
        self.bound_port: int = port

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = sockets[0].getsockname()[1]

    async def stop(self) -> None:
        for client in list(self._clients.values()):
            client.writer.close()
        self._clients.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def publish(self, topic: str, payload: bytes) -> int:
        sent = 0
        pkt_id = self._next_pkt_id
        self._next_pkt_id = (self._next_pkt_id % 65535) + 1
        body = _encode_str(topic) + struct.pack("!H", pkt_id) + payload
        packet = b"\x32" + _encode_remaining(len(body)) + body
        for cid, client in list(self._clients.items()):
            if any(topic_matches(sub, topic) for sub in client.subscriptions):
                try:
                    client.writer.write(packet)
                    await client.writer.drain()
                    sent += 1
                except (ConnectionError, OSError):
                    self._clients.pop(cid, None)
        return sent

    async def _read_packet(self, reader: asyncio.StreamReader) -> tuple[int, bytes]:
        head = await reader.readexactly(1)
        kind = head[0]
        length = 0
        for shift in range(0, 28, 7):
            byte = (await reader.readexactly(1))[0]
            length |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                if length > MAX_PACKET_BYTES:
                    raise ValueError("mqtt packet exceeds maximum size")
                body = await reader.readexactly(length) if length else b""
                return kind, body
        raise ValueError("malformed mqtt remaining length")

    def _auth_ok(self, flags: int, user: str, pwd: str) -> bool:
        if self.username and (not (flags & 0x80) or not hmac.compare_digest(user, self.username)):
            return False
        return not (self.password and (not (flags & 0x40) or not hmac.compare_digest(pwd, self.password)))

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        cid = id(writer)
        client: _Client | None = None
        try:
            kind, body = await self._read_packet(reader)
            if (kind & 0xF0) != 0x10:
                return
            _, pos = _read_str(body, 0)  # protocol name
            pos += 1  # protocol level
            flags = body[pos]
            pos += 1
            pos += 2  # keepalive
            client_id, pos = _read_str(body, pos)
            if flags & 0x04:  # will flag
                _, pos = _read_str(body, pos)
                _, pos = _read_str(body, pos)
            user = ""
            pwd = ""
            if flags & 0x80:
                user, pos = _read_str(body, pos)
            if flags & 0x40:
                pwd, pos = _read_str(body, pos)
            if not self._auth_ok(flags, user, pwd):
                writer.write(b"\x20\x02\x00\x04")
                await writer.drain()
                return
            writer.write(b"\x20\x02\x00\x00")
            await writer.drain()
            client = _Client(client_id=client_id, writer=writer)
            self._clients[cid] = client

            while True:
                kind, body = await self._read_packet(reader)
                pkt_type = kind & 0xF0
                if pkt_type == 0x80:  # SUBSCRIBE
                    pkt_id = struct.unpack("!H", body[:2])[0]
                    pos = 2
                    codes = bytearray()
                    while pos < len(body):
                        topic, pos = _read_str(body, pos)
                        qos = body[pos] if pos < len(body) else 0
                        pos += 1
                        client.subscriptions.append(topic)
                        codes.append(min(qos, 1))
                    resp_body = struct.pack("!H", pkt_id) + bytes(codes)
                    writer.write(b"\x90" + _encode_remaining(len(resp_body)) + resp_body)
                    await writer.drain()
                elif pkt_type == 0x30:  # PUBLISH
                    topic, pos = _read_str(body, 0)
                    qos = (kind >> 1) & 0x03
                    pkt_id = 0
                    if qos:
                        pkt_id = struct.unpack("!H", body[pos : pos + 2])[0]
                        pos += 2
                        if qos == 1:
                            writer.write(b"\x40\x02" + struct.pack("!H", pkt_id))
                            await writer.drain()
                    payload = body[pos:]
                    if self.on_message is not None:
                        await self.on_message(client.client_id, topic, payload)
                elif pkt_type == 0xC0:  # PINGREQ
                    writer.write(b"\xd0\x00")
                    await writer.drain()
                elif pkt_type == 0x40:  # PUBACK
                    continue
                elif pkt_type == 0xE0:  # DISCONNECT
                    break
        except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
            pass
        finally:
            self._clients.pop(cid, None)
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
