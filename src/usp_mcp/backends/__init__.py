"""Backend interface shared by direct USP and ACS backends."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from usp_mcp.usp.codec import UspError

__all__ = [
    "GatewayBackend",
    "GatewayInfo",
    "ReplayResult",
    "ReplayedEvent",
    "UspError",
    "ValidationRefusal",
    "ValidationResult",
]


@dataclass
class GatewayInfo:
    endpoint: str
    oui: str = ""
    product_class: str = ""
    serial_number: str = ""
    connected: bool = True
    last_seen: float = 0.0
    protocol_versions: str = ""


@dataclass
class ValidationRefusal:
    op: int
    path: str
    reason: str
    why: str


@dataclass
class ValidationResult:
    valid: bool
    managers: list[str] = field(default_factory=list)
    reachability_trial: bool = False
    refusals: list[ValidationRefusal] = field(default_factory=list)


@dataclass
class ReplayedEvent:
    seq: int
    first_time: str
    last_time: str
    count: int
    path: str
    values: dict[str, str] = field(default_factory=dict)


@dataclass
class ReplayResult:
    buffer_start: str
    event_count: int
    truncated: bool
    events: list[ReplayedEvent] = field(default_factory=list)


class GatewayBackend(ABC):
    @abstractmethod
    async def start(self) -> None: ...

    @abstractmethod
    async def stop(self) -> None: ...

    @abstractmethod
    async def list_gateways(self) -> list[GatewayInfo]: ...

    @abstractmethod
    async def get(self, endpoint: str, paths: list[str]) -> dict[str, dict[str, str]]: ...

    @abstractmethod
    async def get_instances(
        self, endpoint: str, paths: list[str], first_level: bool = True
    ) -> dict[str, list[dict]]: ...

    @abstractmethod
    async def get_supported_dm(self, endpoint: str, paths: list[str], first_level: bool = True) -> dict[str, Any]: ...

    @abstractmethod
    async def set(
        self, endpoint: str, objects: dict[str, dict[str, str]], allow_partial: bool = False
    ) -> dict[str, Any]: ...

    @abstractmethod
    async def add(self, endpoint: str, table: str, params: dict[str, str]) -> dict[str, Any]: ...

    @abstractmethod
    async def delete(self, endpoint: str, paths: list[str]) -> dict[str, list[str]]: ...

    @abstractmethod
    async def operate(
        self,
        endpoint: str,
        command: str,
        args: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> dict[str, str]: ...

    @abstractmethod
    async def validate_commit(self, endpoint: str, operations: list[dict[str, Any]]) -> ValidationResult: ...

    @abstractmethod
    async def replay_events(
        self,
        endpoint: str,
        since: str | None = None,
        until: str | None = None,
        reference_list: list[str] | None = None,
    ) -> ReplayResult: ...
