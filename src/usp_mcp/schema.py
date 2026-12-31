"""Compact lookup over a gateway TR-181 JSON schema export."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_INSTANCE_RE = re.compile(r"\.\d+\.")


def default_schema_path() -> Path:
    return Path(__file__).resolve().parents[2] / "schemas" / "dot1os-schema.json"


def path_template(path: str) -> str:
    return _INSTANCE_RE.sub(".{i}.", path)


def _iter_named(section: Any) -> list[tuple[str, dict[str, Any]]]:
    if isinstance(section, dict):
        return [(str(name), val if isinstance(val, dict) else {}) for name, val in section.items()]
    if isinstance(section, list):
        return [(str(item.get("name", "")), item) for item in section if isinstance(item, dict)]
    return []


class SchemaIndex:
    """Indexes dot1os docs/schema.json for compact lookup and secret detection."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.raw = data
        self.objects: dict[str, dict[str, Any]] = {}
        self.secret_paths: set[str] = set()
        self._load(data)

    @classmethod
    def from_file(cls, path: Path | str | None = None) -> SchemaIndex:
        target = Path(path) if path else default_schema_path()
        if not target.exists():
            return cls({"objects": {}})
        return cls(json.loads(target.read_text(encoding="utf-8")))

    def _load(self, data: dict[str, Any]) -> None:
        raw_objects = data.get("objects", {})
        if isinstance(raw_objects, dict):
            items = [(k, v) for k, v in raw_objects.items() if isinstance(v, dict)]
        else:
            items = [(obj.get("path", ""), obj) for obj in raw_objects if isinstance(obj, dict)]
        for obj_path, obj in items:
            if not obj_path:
                continue
            self.objects[obj_path] = obj
            for p_name, param in _iter_named(obj.get("parameters")):
                p_path = param.get("path") or f"{obj_path}{p_name}"
                p_type = str(param.get("type", param.get("kind", ""))).lower()
                if p_type == "secret" or (isinstance(param.get("kind"), dict) and "Secret" in param["kind"]):
                    self.secret_paths.add(path_template(p_path))

    def is_secret(self, path: str) -> bool:
        return path_template(path) in self.secret_paths

    def lookup(self, prefix: str, query: str | None = None, limit: int = 40) -> dict[str, Any]:
        needle = query.lower() if query else None
        limit = max(1, min(limit, 100))
        matched_objects: list[dict[str, Any]] = []
        for obj_path, obj in sorted(self.objects.items()):
            if not obj_path.startswith(prefix):
                continue
            params = []
            for name, p in sorted(_iter_named(obj.get("parameters"))):
                if needle and needle not in name.lower() and needle not in obj_path.lower():
                    continue
                entry: dict[str, Any] = {
                    "name": name,
                    "type": p.get("type", p.get("kind")),
                    "writable": bool(p.get("writable", False)),
                }
                for opt in ("default", "min", "max", "choices", "key"):
                    if opt in p:
                        entry[opt] = p[opt]
                params.append(entry)
            commands = [
                {"name": name, **c}
                for name, c in sorted(_iter_named(obj.get("commands")))
                if not needle or needle in name.lower() or needle in obj_path.lower()
            ]
            events = [
                {"name": name, **e}
                for name, e in sorted(_iter_named(obj.get("events")))
                if not needle or needle in name.lower() or needle in obj_path.lower()
            ]
            if needle and not params and not commands and not events and needle not in obj_path.lower():
                continue
            matched_objects.append(
                {
                    "path": obj_path,
                    "parameters": params[:limit],
                    "commands": commands[:limit],
                    "events": events[:limit],
                }
            )
            if len(matched_objects) >= limit:
                break
        return {"prefix": prefix, "query": query, "count": len(matched_objects), "objects": matched_objects}
