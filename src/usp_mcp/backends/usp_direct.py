"""Direct TR-369 USP 1.3 controller backend over embedded or external MQTT."""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
import time
from typing import Any
from urllib.parse import quote

import paho.mqtt.client as mqtt

from usp_mcp.backends.base import (
    GatewayBackend,
    GatewayInfo,
    ReplayResult,
    UspError,
    ValidationResult,
)
from usp_mcp.backends.parsers import REPLAY_CMD, VALIDATE_CMD, parse_replay_output, parse_validation_output
from usp_mcp.usp.codec import (
    ERROR,
    NOTIFY,
    UspRecord,
    encode_add,
    encode_delete,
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
)
from usp_mcp.usp.mqtt_server import EmbeddedMqttBroker


class UspDirectBackend(GatewayBackend):
    """Speaks USP 1.3 directly to gateways via MQTT 3.1.1 (server or client mode)."""

    def __init__(
        self,
        controller_id: str = "self::usp-mcp",
        mode: str = "server",
        host: str = "0.0.0.0",
        port: int = 1883,
        tls_ca: str | None = None,
        username: str | None = None,
        password: str | None = None,
        request_timeout: float = 15.0,
    ) -> None:
        if mode not in ("server", "client"):
            raise ValueError(f"unsupported mode {mode!r}; expected 'server' or 'client'")
        self.controller_id = controller_id
        self.mode = mode
        self.host = host
        self.port = port
        self.tls_ca = tls_ca
        self.username = username
        self.password = password
        self.request_timeout = request_timeout

        self._loop: asyncio.AbstractEventLoop | None = None
        self._broker: EmbeddedMqttBroker | None = None
        self._client: mqtt.Client | None = None
        self._seq = 0
        self._gateways: dict[str, GatewayInfo] = {}
        self._reply_topics: dict[str, str] = {}
        self._pending: dict[str, asyncio.Future[UspRecord]] = {}
        self._op_subs: dict[tuple[str, str], str] = {}
        self._op_waiters: dict[tuple[str, str, str], asyncio.Future[dict[str, Any]]] = {}

    @property
    def bound_port(self) -> int:
        if self._broker is not None:
            return self._broker.bound_port
        return self.port

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        if self.mode == "server":
            self._broker = EmbeddedMqttBroker(
                host=self.host,
                port=self.port,
                username=self.username or None,
                password=self.password or None,
                on_message=self._handle_mqtt_message,
            )
            await self._broker.start()
            return

        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=self.controller_id)
        if self.username:
            client.username_pw_set(self.username, self.password or None)
        if self.tls_ca:
            client.tls_set(ca_certs=self.tls_ca, tls_version=ssl.PROTOCOL_TLS_CLIENT)
        loop = self._loop

        def on_connect(cli: mqtt.Client, _userdata: Any, _flags: Any, reason_code: Any, _props: Any) -> None:
            if reason_code == 0:
                cli.subscribe("usp/v1/controller/#", qos=1)

        def on_message(_cli: mqtt.Client, _userdata: Any, msg: mqtt.MQTTMessage) -> None:
            asyncio.run_coroutine_threadsafe(
                self._handle_mqtt_message("", msg.topic, bytes(msg.payload)),
                loop,
            )

        client.on_connect = on_connect
        client.on_message = on_message
        client.connect(self.host, self.port, keepalive=30)
        client.loop_start()
        self._client = client

    async def stop(self) -> None:
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("backend stopped"))
        self._pending.clear()
        for fut in self._op_waiters.values():
            if not fut.done():
                fut.set_exception(ConnectionError("backend stopped"))
        self._op_waiters.clear()
        if self._broker is not None:
            await self._broker.stop()
            self._broker = None
        if self._client is not None:
            self._client.loop_stop()
            self._client.disconnect()
            self._client = None

    def _next_id(self, prefix: str = "mcp") -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def _agent_topic(self, endpoint: str) -> str:
        reply_to = self._reply_topics.get(endpoint) or f"usp/v1/controller/{endpoint}"
        return f"usp/v1/agent/{endpoint}/reply-to={quote(reply_to, safe='')}"

    async def _publish(self, topic: str, payload: bytes) -> None:
        if self._broker is not None:
            await self._broker.publish(topic, payload)
        elif self._client is not None:
            self._client.publish(topic, payload, qos=1)
        else:
            raise ConnectionError("backend is not started")

    def _remember_gateway(self, endpoint: str, topic: str) -> GatewayInfo:
        info = self._gateways.get(endpoint)
        if info is None:
            info = GatewayInfo(endpoint=endpoint)
            self._gateways[endpoint] = info
        info.connected = True
        info.last_seen = time.time()
        if "/reply-to=" in topic:
            from urllib.parse import unquote

            encoded = topic.split("/reply-to=", 1)[1]
            self._reply_topics[endpoint] = unquote(encoded)
        return info

    async def _handle_mqtt_message(self, _client_id: str, topic: str, payload: bytes) -> None:
        try:
            rec = parse_record(payload)
        except ValueError:
            return
        if not rec.from_id:
            return
        info = self._remember_gateway(rec.from_id, topic)

        if rec.msg_type == NOTIFY:
            try:
                note = parse_notify(rec.body)
            except ValueError:
                return
            if note.send_resp:
                resp = encode_notify_resp(self.controller_id, rec.from_id, rec.msg_id, note.subscription_id)
                await self._publish(self._agent_topic(rec.from_id), resp)
            if note.kind == "on_board_request":
                info.oui = note.payload.get("oui", info.oui)
                info.product_class = note.payload.get("product_class", info.product_class)
                info.serial_number = note.payload.get("serial_number", info.serial_number)
                info.protocol_versions = note.payload.get("agent_supported_protocol_versions", info.protocol_versions)
            elif note.kind == "oper_complete":
                cmd_key = note.payload.get("command_key", "")
                waiter = self._op_waiters.pop((rec.from_id, note.subscription_id, cmd_key), None)
                if waiter is not None and not waiter.done():
                    waiter.set_result(note.payload)
            return

        fut = self._pending.pop(rec.msg_id, None)
        if fut is not None and not fut.done():
            fut.set_result(rec)

    async def _request(self, endpoint: str, msg_id: str, record: bytes, timeout: float | None = None) -> UspRecord:
        assert self._loop is not None
        fut: asyncio.Future[UspRecord] = self._loop.create_future()
        self._pending[msg_id] = fut
        try:
            await self._publish(self._agent_topic(endpoint), record)
            return await asyncio.wait_for(fut, timeout=timeout or self.request_timeout)
        finally:
            self._pending.pop(msg_id, None)

    async def list_gateways(self) -> list[GatewayInfo]:
        return list(self._gateways.values())

    async def get(self, endpoint: str, paths: list[str]) -> dict[str, dict[str, str]]:
        mid = self._next_id("get")
        rec = await self._request(endpoint, mid, encode_get(self.controller_id, endpoint, mid, paths))
        if rec.msg_type == ERROR:
            parse_get_resp(rec.body)
        return parse_get_resp(rec.body)

    async def get_instances(self, endpoint: str, paths: list[str], first_level: bool = True) -> dict[str, list[dict]]:
        mid = self._next_id("gi")
        rec = await self._request(
            endpoint, mid, encode_get_instances(self.controller_id, endpoint, mid, paths, first_level)
        )
        return parse_get_instances_resp(rec.body)

    async def get_supported_dm(self, endpoint: str, paths: list[str], first_level: bool = True) -> dict[str, Any]:
        mid = self._next_id("dm")
        rec = await self._request(
            endpoint, mid, encode_get_supported_dm(self.controller_id, endpoint, mid, paths, first_level)
        )
        return parse_get_supported_dm_resp(rec.body)

    async def set(
        self, endpoint: str, objects: dict[str, dict[str, str]], allow_partial: bool = False
    ) -> dict[str, Any]:
        mid = self._next_id("set")
        rec = await self._request(
            endpoint, mid, encode_set(self.controller_id, endpoint, mid, objects, allow_partial=allow_partial)
        )
        return parse_set_resp(rec.body)

    async def add(self, endpoint: str, table: str, params: dict[str, str]) -> dict[str, Any]:
        mid = self._next_id("add")
        rec = await self._request(endpoint, mid, encode_add(self.controller_id, endpoint, mid, table, params))
        return parse_add_resp(rec.body)

    async def delete(self, endpoint: str, paths: list[str]) -> dict[str, list[str]]:
        mid = self._next_id("del")
        rec = await self._request(endpoint, mid, encode_delete(self.controller_id, endpoint, mid, paths))
        return parse_delete_resp(rec.body)

    async def _ensure_op_subscription(self, endpoint: str, command: str) -> str:
        key = (endpoint, command)
        if key in self._op_subs:
            return self._op_subs[key]
        digest = hashlib.sha256(command.encode("utf-8")).hexdigest()[:10]
        sub_id = f"usp-mcp-op-{digest}"
        try:
            existing = await self.get(endpoint, ["Device.LocalAgent.Subscription."])
            for params in existing.values():
                if params.get("ID") == sub_id:
                    self._op_subs[key] = sub_id
                    return sub_id
        except UspError:
            pass
        try:
            await self.add(
                endpoint,
                "Device.LocalAgent.Subscription.",
                {
                    "ID": sub_id,
                    "NotifType": "OperationComplete",
                    "ReferenceList": command,
                    "Enable": "true",
                },
            )
        except UspError as exc:
            # 7025 means the subscription alias/key already exists on the gateway.
            if exc.code != 7025:
                raise
        self._op_subs[key] = sub_id
        return sub_id

    async def operate(
        self,
        endpoint: str,
        command: str,
        args: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> dict[str, str]:
        assert self._loop is not None
        sub_id = await self._ensure_op_subscription(endpoint, command)
        cmd_key = self._next_id("key")
        waiter: asyncio.Future[dict[str, Any]] = self._loop.create_future()
        wait_key = (endpoint, sub_id, cmd_key)
        self._op_waiters[wait_key] = waiter
        try:
            mid = self._next_id("op")
            rec = await self._request(
                endpoint,
                mid,
                encode_operate(self.controller_id, endpoint, mid, command, cmd_key, args=args, send_resp=True),
            )
            results = parse_operate_resp(rec.body)
            if results and results[0].get("output_args"):
                return results[0]["output_args"]
            payload = await asyncio.wait_for(waiter, timeout=timeout)
            if "error_code" in payload:
                raise UspError(int(payload["error_code"]), str(payload.get("error_msg", "")))
            return dict(payload.get("output_args", {}))
        finally:
            self._op_waiters.pop(wait_key, None)

    async def validate_commit(self, endpoint: str, operations: list[dict[str, Any]]) -> ValidationResult:
        out = await self.operate(endpoint, VALIDATE_CMD, {"Operations": json.dumps(operations)})
        return parse_validation_output(out)

    async def replay_events(
        self,
        endpoint: str,
        since: str | None = None,
        until: str | None = None,
        reference_list: list[str] | None = None,
    ) -> ReplayResult:
        args: dict[str, str] = {}
        if since:
            args["Since"] = since
        if until:
            args["Until"] = until
        if reference_list:
            args["ReferenceList"] = ",".join(reference_list)
        out = await self.operate(endpoint, REPLAY_CMD, args)
        return parse_replay_output(out)
