"""Shared parsers for dot1os custom USP command outputs."""

from __future__ import annotations

import json

from usp_mcp.backends.base import ReplayedEvent, ReplayResult, ValidationRefusal, ValidationResult

VALIDATE_CMD = "Device.LocalAgent.X_ISPX-CO_Validate()"
REPLAY_CMD = "Device.LocalAgent.X_ISPX-CO_ReplayEvents()"


def parse_validation_output(out: dict[str, str]) -> ValidationResult:
    valid = out.get("Valid", "false").lower() in ("true", "1")
    managers = [m.strip() for m in out.get("Managers", "").split(",") if m.strip()]
    reachability_trial = out.get("ReachabilityTrial", "false").lower() in ("true", "1")
    refusal_map: dict[int, dict[str, str]] = {}
    for key, value in out.items():
        if key.startswith("Refusals."):
            rest = key[len("Refusals.") :]
            if "." in rest:
                idx_s, field_name = rest.split(".", 1)
                if idx_s.isdigit():
                    refusal_map.setdefault(int(idx_s), {})[field_name] = value
    refusals = [
        ValidationRefusal(
            op=int(fields.get("Op", "0")),
            path=fields.get("Path", ""),
            reason=fields.get("Reason", ""),
            why=fields.get("Why", ""),
        )
        for _, fields in sorted(refusal_map.items())
    ]
    return ValidationResult(
        valid=valid,
        managers=managers,
        reachability_trial=reachability_trial,
        refusals=refusals,
    )


def parse_replay_output(out: dict[str, str]) -> ReplayResult:
    raw_events = json.loads(out.get("Events", "[]"))
    events = [
        ReplayedEvent(
            seq=int(ev.get("seq", 0)),
            first_time=str(ev.get("first_time", "")),
            last_time=str(ev.get("last_time", "")),
            count=int(ev.get("count", 1)),
            path=str(ev.get("path", "")),
            values={str(k): str(v) for k, v in dict(ev.get("values", {})).items()},
        )
        for ev in raw_events
    ]
    return ReplayResult(
        buffer_start=out.get("BufferStart", ""),
        event_count=int(out.get("EventCount", str(len(events)))),
        truncated=out.get("Truncated", "false").lower() in ("true", "1"),
        events=events,
    )
