"""Behavioral summaries and declared-permission comparisons."""

from __future__ import annotations

import fnmatch
from collections import Counter, defaultdict
from typing import Any, Iterable

from .model import Event

_CAPABILITY_NAMES = ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE"]


def summarize(events: Iterable[Event]) -> dict[str, Any]:
    items = list(events)
    operations = Counter(event.operation for event in items)
    destinations = Counter(event.resource for event in items if event.operation == "network.connect")
    applications: dict[str, dict[str, Any]] = {}
    for event in items:
        key = event.executable_sha256 or event.executable or f"pid:{event.pid}"
        app = applications.setdefault(key, {
            "executable": event.executable, "sha256": event.executable_sha256,
            "pids": set(), "operations": Counter(), "network_destinations": Counter(),
            "capability_changes": 0, "first_seen_ns": event.timestamp_ns,
            "last_seen_ns": event.timestamp_ns,
        })
        app["pids"].add(event.pid)
        app["operations"][event.operation] += 1
        app["first_seen_ns"] = min(app["first_seen_ns"], event.timestamp_ns)
        app["last_seen_ns"] = max(app["last_seen_ns"], event.timestamp_ns)
        if event.operation == "network.connect":
            app["network_destinations"][event.resource] += 1
        if event.operation == "capability.change":
            app["capability_changes"] += 1
    rendered = {}
    for key, app in applications.items():
        rendered[key] = {
            **{k: v for k, v in app.items() if k not in {"pids", "operations", "network_destinations"}},
            "pids": sorted(app["pids"]), "operations": dict(app["operations"]),
            "network_destinations": dict(app["network_destinations"]),
        }
    return {"event_count": len(items), "operations": dict(operations),
            "network_destinations": dict(destinations), "applications": rendered}


def compare_manifest(events: Iterable[Event], manifest: dict[str, Any]) -> dict[str, Any]:
    application = manifest.get("application", {})
    expected_hash = application.get("sha256")
    expected_executable = application.get("executable")
    items = list(events)
    if expected_hash:
        items = [event for event in items if event.executable_sha256 == expected_hash]
    elif expected_executable:
        items = [event for event in items if event.executable == expected_executable]
    permissions = manifest.get("declared_permissions", {})
    files = permissions.get("files", {})
    declared_read = files.get("read", [])
    declared_write = files.get("write", [])
    declared_network = permissions.get("network", [])
    declared_caps = set(permissions.get("capabilities", []))
    declared_syscalls = set(permissions.get("syscalls", []))
    findings: list[dict[str, str]] = []
    for event in items:
        if event.operation == "network.connect" and declared_network:
            remote = event.resource
            if not any(fnmatch.fnmatch(remote, pattern) for pattern in declared_network):
                findings.append({"kind": "undeclared_network_destination", "operation": event.operation,
                                 "resource": remote, "evidence": event.collector})
        elif event.operation == "file.open":
            flags = int(event.details.get("flags", 0))
            import os
            write = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            patterns = declared_write if write else declared_read
            if patterns and not any(fnmatch.fnmatch(event.resource, pattern) for pattern in patterns):
                findings.append({"kind": "undeclared_file_write" if write else "undeclared_file_read",
                                 "operation": event.operation, "resource": event.resource,
                                 "evidence": event.collector})
        elif event.operation == "capability.change":
            gained = event.details.get("gained_bits", "0x0")
            if gained != "0x0" and declared_caps:
                try:
                    mask = int(str(gained), 16)
                except ValueError:
                    mask = 0
                names = [name for bit, name in enumerate(_CAPABILITY_NAMES) if mask & (1 << bit)]
                unlisted = [name for name in names if name not in declared_caps]
                if unlisted or not names:
                    findings.append({"kind": "new_effective_capability", "operation": event.operation,
                                     "resource": "",.join(unlisted or [str(gained)]), "evidence": event.collector})
        elif event.operation == "capability.check":
            capability = str(event.details.get("capability", event.resource))
            if declared_caps and capability not in declared_caps:
                findings.append({"kind": "undeclared_capability_check", "operation": event.operation,
                                 "resource": capability, "evidence": event.collector,
                                 "result": event.result})
        elif event.operation == "capability.set" and declared_caps:
            findings.append({"kind": "capability_set_attempt_unmapped", "operation": event.operation,
                             "resource": event.resource or "capset", "evidence": event.collector,
                             "limitations": "the capset payload is not decoded by this collector"})
        elif event.operation in {"file.chmod", "file.chown"}:
            declared_metadata = files.get("metadata", [])
            if declared_metadata and not any(fnmatch.fnmatch(event.resource, pattern) for pattern in declared_metadata):
                findings.append({"kind": "undeclared_file_metadata_change", "operation": event.operation,
                                 "resource": event.resource, "evidence": event.collector})
        syscall = event.details.get("syscall")
        if syscall and declared_syscalls and syscall not in declared_syscalls:
            findings.append({"kind": "undeclared_syscall", "operation": str(syscall),
                             "resource": event.resource, "evidence": event.collector})
    return {"manifest_version": manifest.get("version"), "findings": findings,
            "finding_count": len(findings),
            "compared_categories": [name for name, values in (("file_read", declared_read), ("file_write", declared_write), ("file_metadata", files.get("metadata", [])), ("network", declared_network), ("capabilities", declared_caps), ("syscalls", declared_syscalls)) if values],
            "limitations": ["Comparison is only as complete as the observation window and collectors.",
                            "Absence of an event is not evidence that an application never performs it."]}
