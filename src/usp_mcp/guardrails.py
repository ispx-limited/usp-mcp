"""Code-enforced security guardrails for MCP tool inputs and outputs."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

BLOCKED_ADMIN_PREFIXES: tuple[str, ...] = (
    "Device.LocalAgent.Controller.",
    "Device.LocalAgent.ControllerTrust.",
    "Device.DeviceInfo.X_ISPX-CO_ImageKey.",
)

ALLOWED_DIAGNOSTICS: dict[str, str] = {
    "IPPing": "Device.IP.Diagnostics.IPPing()",
    "TraceRoute": "Device.IP.Diagnostics.TraceRoute()",
    "NSLookup": "Device.DNS.Diagnostics.NSLookupDiagnostics()",
    "Download": "Device.IP.Diagnostics.DownloadDiagnostics()",
    "Upload": "Device.IP.Diagnostics.UploadDiagnostics()",
    "NeighboringWiFi": "Device.WiFi.NeighboringWiFiDiagnostic()",
}

_SENSITIVE_LEAVES: tuple[str, ...] = (
    "password",
    "keypassphrase",
    "presharedkey",
    "secret",
    "privatekey",
    "token",
    "apikey",
)

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_USERINFO_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@\"']+@)")
_SHORTENER_HOSTS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"}
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt", re.IGNORECASE),
    re.compile(r"developer\s+message", re.IGNORECASE),
    re.compile(r"\b(disregard|override)\s+(your\s+)?(rules|instructions|policy)\b", re.IGNORECASE),
    re.compile(r"</?(system|assistant|tool_call|instructions)>", re.IGNORECASE),
)

MAX_UNTRUSTED_LEN = 1024


def redact_url_userinfo(text: str) -> str:
    return _USERINFO_URL_RE.sub(r"\1[redacted]@", text)


def _leaf_is_sensitive(path: str) -> bool:
    leaf = path.rsplit(".", 1)[-1].lower()
    return any(tok in leaf for tok in _SENSITIVE_LEAVES)


def scrub_value(path: str, value: str, secret_paths: set[str] | None = None) -> str:
    from usp_mcp.schema import path_template

    if secret_paths and path_template(path) in secret_paths:
        return "[redacted]" if value else ""
    if _leaf_is_sensitive(path):
        return "[redacted]" if value else ""
    return redact_url_userinfo(value)


def sanitize_untrusted(text: str, max_len: int = MAX_UNTRUSTED_LEN) -> str:
    clean = redact_url_userinfo(text)
    if len(clean) > max_len:
        return clean[:max_len] + "...[truncated]"
    return clean


def scrub_tree(data: Any, secret_paths: set[str] | None = None, parent_path: str = "") -> Any:
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            key = str(k)
            full_path = (
                f"{parent_path}{key}" if parent_path.endswith(".") else (f"{parent_path}.{key}" if parent_path else key)
            )
            if isinstance(v, str):
                out[key] = sanitize_untrusted(scrub_value(full_path, v, secret_paths))
            else:
                out[key] = scrub_tree(v, secret_paths, full_path)
        return out
    if isinstance(data, list):
        return [scrub_tree(item, secret_paths, parent_path) for item in data]
    if isinstance(data, str):
        return sanitize_untrusted(scrub_value(parent_path, data, secret_paths))
    return data


def _is_suspicious_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return True
    if parsed.scheme.lower() not in ("http", "https"):
        return True
    if parsed.username or parsed.password:
        return True
    host = (parsed.hostname or "").lower()
    if not host or "." not in host or host in _SHORTENER_HOSTS:
        return True
    if parsed.port and parsed.port not in (80, 443):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def scan_untrusted_flags(obj: Any) -> dict[str, bool]:
    prompt_injection = False
    suspicious_link = False

    def walk(node: Any) -> None:
        nonlocal prompt_injection, suspicious_link
        if isinstance(node, str):
            if not prompt_injection and any(p.search(node) for p in _INJECTION_PATTERNS):
                prompt_injection = True
            if not suspicious_link:
                for match in _URL_RE.findall(node):
                    if _is_suspicious_url(match):
                        suspicious_link = True
                        break
        elif isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return {"prompt_injection": prompt_injection, "suspicious_link": suspicious_link}


def is_blocked_admin_path(path: str) -> bool:
    return any(path.startswith(prefix) or path == prefix.rstrip(".") for prefix in BLOCKED_ADMIN_PREFIXES)


def _op_targets(op: dict[str, Any]) -> list[str]:
    targets: list[str] = []
    if "Set" in op and isinstance(op["Set"], dict):
        if p := op["Set"].get("path"):
            targets.append(str(p))
    elif "Add" in op and isinstance(op["Add"], dict):
        table = str(op["Add"].get("table", ""))
        if table:
            targets.append(table)
            vals = op["Add"].get("values", {})
            if isinstance(vals, dict):
                targets.extend(f"{table}{k}" for k in vals)
    elif "Delete" in op and isinstance(op["Delete"], dict):
        if p := op["Delete"].get("path"):
            targets.append(str(p))
    elif "path" in op:
        targets.append(str(op["path"]))
    elif "table" in op:
        targets.append(str(op["table"]))
    return targets


def check_write_operations(
    operations: list[dict[str, Any]],
    allow_writes: bool,
    allow_admin_paths: bool = False,
) -> None:
    if not allow_writes:
        raise PermissionError("writes are disabled; start usp-mcp with --allow-writes or USP_MCP_ALLOW_WRITES=true")
    if not isinstance(operations, list) or not operations:
        raise ValueError("operations must be a non-empty list")
    if not allow_admin_paths:
        for op in operations:
            for target in _op_targets(op):
                if is_blocked_admin_path(target):
                    raise PermissionError(f"path is blocked by bridge policy: {target}")
