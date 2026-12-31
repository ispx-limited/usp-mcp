"""Herder HTTP ACS backend implementing GatewayBackend."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any

import httpx

from usp_mcp.backends.base import (
    GatewayBackend,
    GatewayInfo,
    ReplayedEvent,
    ReplayResult,
    UspError,
    ValidationResult,
)
from usp_mcp.backends.parsers import REPLAY_CMD, VALIDATE_CMD, parse_replay_output, parse_validation_output


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False


def _group_params(flat: dict[str, str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for full_path, value in flat.items():
        if "." in full_path:
            obj_path, leaf = full_path.rsplit(".", 1)
            out.setdefault(f"{obj_path}.", {})[leaf] = str(value)
    return out


class HerderBackend(GatewayBackend):
    """Relays USP operations through Herder's REST API (/v1/devices, /v1/tasks)."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        poll_interval: float = 0.25,
        request_timeout: float = 30.0,
        cached_fallback: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.poll_interval = poll_interval
        self.request_timeout = request_timeout
        self.cached_fallback = cached_fallback
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._device_ids: dict[str, str] = {}

    async def start(self) -> None:
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers=headers,
            timeout=httpx.Timeout(self.request_timeout),
            transport=self._transport,
        )

    async def stop(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            raise ConnectionError("HerderBackend is not started")
        return self._client

    async def list_gateways(self) -> list[GatewayInfo]:
        resp = await self._http().get("/v1/devices", params={"limit": 100})
        resp.raise_for_status()
        rows = resp.json().get("data", [])
        gateways: list[GatewayInfo] = []
        for row in rows:
            dev_id = str(row.get("id", ""))
            endpoint = str(row.get("usp_endpoint_id") or "")
            if not endpoint:
                oui = str(row.get("oui", ""))
                serial = str(row.get("serial_number") or row.get("serial", ""))
                endpoint = f"os::{oui}-{serial}" if (oui or serial) else dev_id
            if dev_id:
                self._device_ids[endpoint] = dev_id
                self._device_ids[dev_id] = dev_id
            meta = row.get("metadata") or {}
            gateways.append(
                GatewayInfo(
                    endpoint=endpoint,
                    oui=str(row.get("oui", "")),
                    product_class=str(row.get("product_class") or row.get("model") or meta.get("model", "")),
                    serial_number=str(row.get("serial_number") or row.get("serial", "")),
                    connected=bool(row.get("online", row.get("connected", True))),
                )
            )
        return gateways

    async def _resolve_device_id(self, endpoint: str) -> str:
        if endpoint in self._device_ids:
            return self._device_ids[endpoint]
        if _is_uuid(endpoint):
            self._device_ids[endpoint] = endpoint
            return endpoint
        await self.list_gateways()
        if endpoint in self._device_ids:
            return self._device_ids[endpoint]
        raise UspError(7010, f"gateway not found in Herder: {endpoint}")

    async def _poll_task(self, task_id: str, timeout: float | None = None) -> dict[str, Any]:
        deadline = time.monotonic() + (timeout or self.request_timeout)
        while True:
            resp = await self._http().get(f"/v1/tasks/{task_id}")
            resp.raise_for_status()
            task = resp.json()
            status = task.get("status", "")
            if status == "completed":
                return task
            if status in ("failed", "cancelled"):
                msg = str(task.get("error_message") or f"task {status}")
                err_code = int((task.get("result") or {}).get("fault_code", 7003))
                raise UspError(err_code, msg)
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Herder task {task_id} timed out in status {status}")
            await asyncio.sleep(self.poll_interval)

    async def _run_task(
        self,
        device_id: str,
        task_type: str,
        payload: dict[str, Any],
        timeout: float | None = None,
    ) -> dict[str, Any]:
        body = {
            "device_id": device_id,
            "task_type": task_type,
            "payload": payload,
            "idempotency_key": str(uuid.uuid4()),
            "max_retries": 0,
        }
        resp = await self._http().post("/v1/tasks", json=body)
        resp.raise_for_status()
        task_id = str(resp.json()["id"])
        return await self._poll_task(task_id, timeout=timeout)

    async def _get_cached_parameters(self, device_id: str, paths: list[str]) -> dict[str, dict[str, str]]:
        flat: dict[str, str] = {}
        for prefix in paths:
            resp = await self._http().get(
                f"/v1/devices/{device_id}/parameters",
                params={"path": prefix, "path_kind": "raw", "limit": 5000},
            )
            resp.raise_for_status()
            for item in resp.json().get("data", []):
                p = str(item.get("path", ""))
                if p:
                    flat[p] = str(item.get("value", ""))
        return _group_params(flat)

    async def get(self, endpoint: str, paths: list[str]) -> dict[str, dict[str, str]]:
        device_id = await self._resolve_device_id(endpoint)
        try:
            task = await self._run_task(device_id, "GetParameterValues", {"parameter_names": paths})
            result = task.get("result") or {}
            if isinstance(result.get("parameters"), dict):
                grouped = _group_params({str(k): str(v) for k, v in result["parameters"].items()})
            elif isinstance(result, dict) and all(isinstance(v, str) for v in result.values()):
                grouped = _group_params(result)
            else:
                grouped = {
                    str(k): {str(sk): str(sv) for sk, sv in v.items()} for k, v in result.items() if isinstance(v, dict)
                }
            if grouped or not self.cached_fallback:
                return grouped
        except (UspError, TimeoutError):
            if not self.cached_fallback:
                raise
        return await self._get_cached_parameters(device_id, paths)

    async def get_instances(self, endpoint: str, paths: list[str], first_level: bool = True) -> dict[str, list[dict]]:
        device_id = await self._resolve_device_id(endpoint)
        task = await self._run_task(
            device_id,
            "GetInstances",
            {"obj_paths": paths, "first_level_only": first_level},
        )
        result = task.get("result") or {}
        if isinstance(result, dict):
            return result
        return {}

    async def get_supported_dm(self, endpoint: str, paths: list[str], first_level: bool = True) -> dict[str, Any]:
        device_id = await self._resolve_device_id(endpoint)
        task = await self._run_task(
            device_id,
            "GetSupportedDM",
            {
                "obj_paths": paths,
                "first_level_only": first_level,
                "return_commands": True,
                "return_events": True,
                "return_params": True,
            },
        )
        return dict(task.get("result") or {})

    async def set(
        self, endpoint: str, objects: dict[str, dict[str, str]], allow_partial: bool = False
    ) -> dict[str, Any]:
        del allow_partial
        device_id = await self._resolve_device_id(endpoint)
        parameters = [{"path": f"{obj}{leaf}", "value": val} for obj, kv in objects.items() for leaf, val in kv.items()]
        resp = await self._http().patch(f"/v1/devices/{device_id}/parameters", json={"parameters": parameters})
        resp.raise_for_status()
        task_id = str(resp.json()["task_id"])
        settled = await self._poll_task(task_id)
        return dict(settled.get("result") or {"applied": parameters})

    async def add(self, endpoint: str, table: str, params: dict[str, str]) -> dict[str, Any]:
        device_id = await self._resolve_device_id(endpoint)
        resp = await self._http().post(
            f"/v1/devices/{device_id}/objects",
            json={"obj_path": table, "param_settings": params},
        )
        resp.raise_for_status()
        task_id = str(resp.json()["task_id"])
        settled = await self._poll_task(task_id)
        return dict(settled.get("result") or {})

    async def delete(self, endpoint: str, paths: list[str]) -> dict[str, list[str]]:
        device_id = await self._resolve_device_id(endpoint)
        resp = await self._http().post(f"/v1/devices/{device_id}/objects/delete", json={"obj_paths": paths})
        resp.raise_for_status()
        task_id = str(resp.json()["task_id"])
        settled = await self._poll_task(task_id)
        res = settled.get("result") or {}
        if isinstance(res, dict) and isinstance(res.get("deleted_paths"), list):
            return {paths[0]: res["deleted_paths"]} if paths else {}
        return {p: [p] for p in paths}

    async def operate(
        self,
        endpoint: str,
        command: str,
        args: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> dict[str, str]:
        device_id = await self._resolve_device_id(endpoint)
        task = await self._run_task(
            device_id,
            "Operate",
            {"command": command, "input_args": args or {}, "send_resp": True},
            timeout=timeout,
        )
        result = task.get("result") or {}
        if isinstance(result.get("output_args"), dict):
            return {str(k): str(v) for k, v in result["output_args"].items()}
        if isinstance(result, dict):
            return {str(k): str(v) for k, v in result.items()}
        return {}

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
        try:
            out = await self.operate(endpoint, REPLAY_CMD, args)
            return parse_replay_output(out)
        except UspError as exc:
            if exc.code not in (7022, 7026):
                raise
        device_id = await self._resolve_device_id(endpoint)
        params: dict[str, Any] = {"limit": 200}
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        resp = await self._http().get(f"/v1/devices/{device_id}/events", params=params)
        resp.raise_for_status()
        rows = resp.json().get("data", [])
        events = [
            ReplayedEvent(
                seq=idx + 1,
                first_time=str(row.get("at", "")),
                last_time=str(row.get("at", "")),
                count=1,
                path=f"Device.Events.{row.get('kind', 'unknown')}!",
                values={str(k): str(v) for k, v in dict(row.get("detail") or {}).items()},
            )
            for idx, row in enumerate(rows)
        ]
        if reference_list:
            events = [ev for ev in events if any(ev.path.startswith(prefix) for prefix in reference_list)]
        buffer_start = events[-1].first_time if events else ""
        return ReplayResult(buffer_start=buffer_start, event_count=len(events), truncated=False, events=events)
