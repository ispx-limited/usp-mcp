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


def _normalize_api_base(base_url: str) -> str:
    """Normalize a Herder base URL so it always ends with /api/v1."""
    clean = base_url.rstrip("/")
    if clean.endswith("/api/v1"):
        return clean
    if clean.endswith("/api"):
        return f"{clean}/v1"
    return f"{clean}/api/v1"


def _group_params(flat: dict[str, str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for full_path, value in flat.items():
        if "." in full_path:
            obj_path, leaf = full_path.rsplit(".", 1)
            out.setdefault(f"{obj_path}.", {})[leaf] = str(value)
    return out


def _check_usp_error(result: dict[str, Any]) -> None:
    err = result.get("error")
    if isinstance(err, dict):
        code = int(err.get("errCode") or err.get("err_code") or 7003)
        msg = str(err.get("errMsg") or err.get("err_msg") or "USP error")
        raise UspError(code, msg)


def _extract_fault_code(result: dict[str, Any], error_message: str) -> int:
    for key in ("fault_code", "err_code", "errCode"):
        val = result.get(key)
        if val is not None:
            try:
                return int(val)
            except (TypeError, ValueError):
                pass
    op_resp = result.get("operateResp")
    if isinstance(op_resp, dict):
        for item in op_resp.get("operationResults") or []:
            failure = item.get("cmdFailure") if isinstance(item, dict) else None
            if isinstance(failure, dict) and failure.get("errCode") is not None:
                return int(failure["errCode"])
    err = result.get("error")
    if isinstance(err, dict) and err.get("errCode") is not None:
        return int(err["errCode"])
    if "7022" in error_message:
        return 7022
    if "7026" in error_message:
        return 7026
    return 7003


def _parse_get_result(result: dict[str, Any]) -> dict[str, dict[str, str]]:
    _check_usp_error(result)
    get_resp = result.get("getResp")
    if isinstance(get_resp, dict):
        grouped: dict[str, dict[str, str]] = {}
        first_err: tuple[int, str] | None = None
        for req_res in get_resp.get("reqPathResults") or []:
            if not isinstance(req_res, dict):
                continue
            err_code = int(req_res.get("errCode") or 0)
            if err_code and first_err is None:
                first_err = (err_code, str(req_res.get("errMsg") or f"Get failed with {err_code}"))
            for resolved in req_res.get("resolvedPathResults") or []:
                if not isinstance(resolved, dict):
                    continue
                obj_path = str(resolved.get("resolvedPath") or "")
                params = resolved.get("resultParams") or {}
                if obj_path and isinstance(params, dict):
                    grouped.setdefault(obj_path, {}).update({str(k): str(v) for k, v in params.items()})
        if not grouped and first_err is not None:
            raise UspError(first_err[0], first_err[1])
        return grouped
    if isinstance(result.get("parameters"), dict):
        return _group_params({str(k): str(v) for k, v in result["parameters"].items()})
    if isinstance(result.get("parameters"), list):
        flat = {
            str(item["name"]): str(item.get("value", ""))
            for item in result["parameters"]
            if isinstance(item, dict) and item.get("name")
        }
        return _group_params(flat)
    if all(isinstance(v, str) for v in result.values()):
        return _group_params(result)
    return {str(k): {str(sk): str(sv) for sk, sv in v.items()} for k, v in result.items() if isinstance(v, dict)}


def _parse_instances_result(result: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    _check_usp_error(result)
    gi_resp = result.get("getInstancesResp")
    if isinstance(gi_resp, dict):
        out: dict[str, list[dict[str, Any]]] = {}
        for req_res in gi_resp.get("reqPathResults") or []:
            if not isinstance(req_res, dict):
                continue
            req_path = str(req_res.get("requestedPath") or "")
            items = []
            for inst in req_res.get("currInsts") or []:
                if isinstance(inst, dict):
                    items.append(
                        {
                            "path": str(inst.get("instantiatedObjPath") or inst.get("instantiatedPath") or ""),
                            "unique_keys": {str(k): str(v) for k, v in dict(inst.get("uniqueKeys") or {}).items()},
                        }
                    )
            if req_path:
                out[req_path] = items
        return out
    return result


def _parse_operate_result(result: dict[str, Any]) -> dict[str, str]:
    _check_usp_error(result)
    op_resp = result.get("operateResp")
    if isinstance(op_resp, dict):
        for item in op_resp.get("operationResults") or []:
            if not isinstance(item, dict):
                continue
            failure = item.get("cmdFailure")
            if isinstance(failure, dict):
                raise UspError(
                    int(failure.get("errCode") or 7022),
                    str(failure.get("errMsg") or "command failed"),
                )
            req_out = item.get("reqOutputArgs")
            if isinstance(req_out, dict):
                args = req_out.get("outputArgs") or {}
                if isinstance(args, dict):
                    return {str(k): str(v) for k, v in args.items()}
            if "reqObjPath" in item:
                return {"req_obj_path": str(item["reqObjPath"])}
        return {}
    if isinstance(result.get("output_args"), dict):
        return {str(k): str(v) for k, v in result["output_args"].items()}
    return {str(k): str(v) for k, v in result.items()}


def _parse_add_result(result: dict[str, Any]) -> dict[str, Any]:
    _check_usp_error(result)
    add_resp = result.get("addResp")
    if isinstance(add_resp, dict):
        for item in add_resp.get("createdObjResults") or []:
            if not isinstance(item, dict):
                continue
            status = item.get("operStatus") or {}
            failure = status.get("operFailure")
            if isinstance(failure, dict):
                raise UspError(
                    int(failure.get("errCode") or 7004),
                    str(failure.get("errMsg") or "add object failed"),
                )
            success = status.get("operSuccess")
            if isinstance(success, dict):
                return {
                    "created_path": str(success.get("instantiatedPath") or ""),
                    "unique_keys": {str(k): str(v) for k, v in dict(success.get("uniqueKeys") or {}).items()},
                }
        return {"created_path": ""}
    return dict(result)


def _parse_delete_result(result: dict[str, Any], paths: list[str]) -> dict[str, list[str]]:
    _check_usp_error(result)
    del_resp = result.get("deleteResp")
    if isinstance(del_resp, dict):
        out: dict[str, list[str]] = {}
        for item in del_resp.get("deletedObjResults") or []:
            if not isinstance(item, dict):
                continue
            req_path = str(item.get("requestedPath") or "")
            status = item.get("operStatus") or {}
            failure = status.get("operFailure")
            if isinstance(failure, dict):
                raise UspError(
                    int(failure.get("errCode") or 7004),
                    str(failure.get("errMsg") or "delete object failed"),
                )
            success = status.get("operSuccess") or {}
            affected = [str(p) for p in success.get("affectedPaths") or []]
            if req_path:
                out[req_path] = affected or [req_path]
        return out
    if isinstance(result.get("deleted_paths"), list):
        return {paths[0]: [str(p) for p in result["deleted_paths"]]} if paths else {}
    return {p: [p] for p in paths}


def _parse_set_result(result: dict[str, Any]) -> dict[str, Any]:
    _check_usp_error(result)
    set_resp = result.get("setResp")
    if isinstance(set_resp, dict):
        for item in set_resp.get("updatedObjResults") or []:
            if not isinstance(item, dict):
                continue
            status = item.get("operStatus") or {}
            failure = status.get("operFailure")
            if isinstance(failure, dict):
                raise UspError(
                    int(failure.get("errCode") or 7004),
                    str(failure.get("errMsg") or "set parameter failed"),
                )
    return dict(result)


class HerderBackend(GatewayBackend):
    """Relays USP operations through Herder's REST API (/api/v1/devices, /api/v1/tasks)."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        poll_interval: float = 0.25,
        request_timeout: float = 30.0,
        cached_fallback: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = _normalize_api_base(base_url)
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
        resp = await self._http().get("/devices", params={"limit": 100})
        resp.raise_for_status()
        payload = resp.json()
        rows = payload.get("data") or payload.get("items") or payload.get("devices") or []
        gateways: list[GatewayInfo] = []
        for row in rows:
            dev_id = str(row.get("id", ""))
            oui = str(row.get("oui") or "")
            serial = str(row.get("serial_number") or row.get("serial") or "")
            endpoint = str(row.get("usp_endpoint_id") or row.get("endpoint_id") or "")
            if not endpoint:
                endpoint = f"os::{oui}-{serial}" if (oui or serial) else dev_id
            if dev_id:
                self._device_ids[endpoint] = dev_id
                self._device_ids[dev_id] = dev_id
                if serial:
                    self._device_ids[serial] = dev_id
            meta = row.get("metadata") or {}
            gateways.append(
                GatewayInfo(
                    endpoint=endpoint,
                    oui=oui,
                    product_class=str(row.get("product_class") or row.get("model") or meta.get("model", "")),
                    serial_number=serial,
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
            resp = await self._http().get(f"/tasks/{task_id}")
            resp.raise_for_status()
            task = resp.json()
            status = task.get("status", "")
            if status == "completed":
                return task
            if status in ("failed", "cancelled"):
                msg = str(task.get("error_message") or f"task {status}")
                result = task.get("result") or {}
                err_code = _extract_fault_code(result if isinstance(result, dict) else {}, msg)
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
        resp = await self._http().post("/tasks", json=body)
        resp.raise_for_status()
        task_id = str(resp.json()["id"])
        return await self._poll_task(task_id, timeout=timeout)

    async def _get_cached_parameters(self, device_id: str, paths: list[str]) -> dict[str, dict[str, str]]:
        flat: dict[str, str] = {}
        for prefix in paths:
            resp = await self._http().get(
                f"/devices/{device_id}/parameters",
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
            grouped = _parse_get_result(result if isinstance(result, dict) else {})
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
            return _parse_instances_result(result)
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
        result = dict(task.get("result") or {})
        _check_usp_error(result)
        return result.get("getSupportedDmResp", result)

    async def set(
        self, endpoint: str, objects: dict[str, dict[str, str]], allow_partial: bool = False
    ) -> dict[str, Any]:
        del allow_partial
        device_id = await self._resolve_device_id(endpoint)
        parameters = [
            {"name": f"{obj}{leaf}", "value": str(val)} for obj, kv in objects.items() for leaf, val in kv.items()
        ]
        task = await self._run_task(device_id, "SetParameterValues", {"parameters": parameters})
        result = task.get("result") or {}
        return _parse_set_result(result if isinstance(result, dict) else {})

    async def add(self, endpoint: str, table: str, params: dict[str, str]) -> dict[str, Any]:
        device_id = await self._resolve_device_id(endpoint)
        task = await self._run_task(
            device_id,
            "AddObject",
            {"obj_path": table, "param_settings": {str(k): str(v) for k, v in params.items()}},
        )
        result = task.get("result") or {}
        return _parse_add_result(result if isinstance(result, dict) else {})

    async def delete(self, endpoint: str, paths: list[str]) -> dict[str, list[str]]:
        device_id = await self._resolve_device_id(endpoint)
        task = await self._run_task(device_id, "DeleteObject", {"obj_paths": paths})
        result = task.get("result") or {}
        return _parse_delete_result(result if isinstance(result, dict) else {}, paths)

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
        if isinstance(result, dict):
            return _parse_operate_result(result)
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
        resp = await self._http().get(f"/devices/{device_id}/events", params=params)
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
