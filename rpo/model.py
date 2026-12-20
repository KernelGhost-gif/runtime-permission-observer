"""Normalized event model and safe resource handling."""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping

MAX_RESOURCE = 4096
MAX_DETAILS = 16 * 1024
VALID_CONFIDENCE = {"high", "medium", "low"}


def redact_resource(resource: str, *, enabled: bool = True, home: str | None = None,
                    path_hint: bool = False) -> str:
    """Redact home paths and ambiguous relative file paths."""
    value = str(resource or "")[:MAX_RESOURCE]
    if not enabled or not value:
        return value
    if path_hint and not os.path.isabs(value):
        return "[relative-path-redacted]"
    if not os.path.isabs(value):
        return value
    home_dir = os.path.realpath(home or os.path.expanduser("~"))
    try:
        candidate = os.path.realpath(value)
        if os.path.commonpath((home_dir, candidate)) == home_dir:
            return "~/[redacted]"
    except (OSError, ValueError):
        pass
    return value


@dataclass(slots=True)
class Event:
    """A normalized observation. `result` is descriptive, never an enforcement decision."""

    timestamp_ns: int
    pid: int
    ppid: int = 0
    start_time_ticks: int = 0
    uid: int = -1
    gid: int = -1
    executable: str = ""
    executable_sha256: str = ""
    pid_namespace: str = ""
    operation: str = "unknown"
    resource: str = ""
    result: str = "observed"
    collector: str = "unknown"
    confidence: str = "low"
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.timestamp_ns, bool) or not isinstance(self.timestamp_ns, int) or self.timestamp_ns <= 0:
            raise ValueError("timestamp_ns must be a positive integer")
        if isinstance(self.pid, bool) or not isinstance(self.pid, int) or self.pid < 0:
            raise ValueError("pid must be a non-negative integer")
        if isinstance(self.ppid, bool) or not isinstance(self.ppid, int) or self.ppid < 0:
            raise ValueError("ppid must be a non-negative integer")
        if (isinstance(self.start_time_ticks, bool) or not isinstance(self.start_time_ticks, int)
                or self.start_time_ticks < 0):
            raise ValueError("start_time_ticks must be a non-negative integer")
        for name in ("uid", "gid"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < -1:
                raise ValueError(f"{name} must be an integer >= -1")
        for name in ("operation", "collector"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or len(value) > 128:
                raise ValueError(f"{name} must be a non-empty string up to 128 characters")
        if not isinstance(self.confidence, str) or self.confidence not in VALID_CONFIDENCE:
            raise ValueError(f"confidence must be one of {sorted(VALID_CONFIDENCE)}")
        if not isinstance(self.details, dict):
            raise ValueError("details must be an object")
        try:
            encoded = json.dumps(self.details, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError(f"details must be finite JSON-compatible data: {exc}") from exc
        if len(encoded.encode("utf-8")) > MAX_DETAILS:
            raise ValueError("details exceeds the 16 KiB limit")
        for name in ("resource", "executable", "executable_sha256", "pid_namespace", "result"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be a string")
        self.resource = self.resource[:MAX_RESOURCE]
        self.executable = self.executable[:MAX_RESOURCE]
        self.executable_sha256 = self.executable_sha256[:128]
        self.pid_namespace = self.pid_namespace[:128]
        self.result = self.result[:128]

    @classmethod
    def now(cls, **kwargs: Any) -> "Event":
        return cls(timestamp_ns=time.time_ns(), **kwargs)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "Event":
        allowed = {field_name for field_name in cls.__dataclass_fields__}
        clean = {key: value[key] for key in allowed if key in value}
        return cls(**clean)

    def to_record(self) -> dict[str, Any]:
        record = asdict(self)
        record["details_json"] = json.dumps(self.details, sort_keys=True, separators=(",", ":"), allow_nan=False)
        del record["details"]
        return record

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def timestamp(self) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.timestamp_ns / 1e9))
