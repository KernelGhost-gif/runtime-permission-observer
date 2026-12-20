"""Behavior summaries and comparison with declared application permissions."""
from __future__ import annotations

import fnmatch
from collections import Counter
from typing import Any, Iterable

from .model import Event

CAP_NAMES = ["CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID",
             "SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW",
             "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT",
             "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD",
             "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG",
             "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE"]


SIGNAL_SEVERITY = {
    "kernel.module": "critical",
    "kernel.bpf": "high",
    "process.ptracing": "high",
    "mount.change": "high",
    "capability.set": "high",
    "identity.set": "high",
    "security.seccomp": "high",
    "security.landlock": "medium",
    "process.root.change": "high",
    "namespace.change": "medium",
    "file.chown": "medium",
    "file.chmod": "medium",
    "file.xattr": "medium",
}


def security_signals(events: Iterable[Event]) -> list[dict[str, Any]]:
    """Summarize high-impact successful operations without deciding maliciousness."""
    signals = []
    for event in events:
        if event.result not in {"success", "observed"}:
            continue
        severity = SIGNAL_SEVERITY.get(event.operation)
        if event.operation == "capability.change":
            try:
                gained = int(str(event.details.get("gained_bits", "0x0")), 16)
            except ValueError:
                gained = 0
            if gained:
                severity = "high"
            else:
                continue
        if not severity:
            continue
        signals.append({
            "severity": severity, "operation": event.operation, "pid": event.pid,
            "timestamp_ns": event.timestamp_ns, "resource": event.resource,
            "syscall": event.details.get("syscall"), "collector": event.collector,
            "confidence": event.confidence,
            "interpretation": "high-impact operation observed; investigate in workload context",
        })
    return sorted(signals, key=lambda item: (item["timestamp_ns"], item["pid"], item["operation"]))


def summarize(events: Iterable[Event]) -> dict[str, Any]:
    items = list(events)
    apps: dict[str, dict[str, Any]] = {}
    operations = Counter(e.operation for e in items)
    destinations = Counter(e.resource for e in items if e.operation == "network.connect")
    for event in items:
        identity = event.executable_sha256 or event.executable or f"pid:{event.pid}"
        app = apps.setdefault(identity, {"executable": event.executable, "sha256": event.executable_sha256,
            "pids": set(), "operations": Counter(), "network_destinations": Counter(),
            "collectors": set(), "first_seen_ns": event.timestamp_ns, "last_seen_ns": event.timestamp_ns})
        app["pids"].add(event.pid)
        app["operations"][event.operation] += 1
        app["collectors"].add(event.collector)
        app["first_seen_ns"] = min(app["first_seen_ns"], event.timestamp_ns)
        app["last_seen_ns"] = max(app["last_seen_ns"], event.timestamp_ns)
        if event.operation == "network.connect":
            app["network_destinations"][event.resource] += 1
    rendered = {}
    for key, app in apps.items():
        rendered[key] = {**{k: v for k, v in app.items() if k not in {"pids", "operations", "network_destinations", "collectors"}},
            "pids": sorted(app["pids"]), "operations": dict(app["operations"]),
            "network_destinations": dict(app["network_destinations"]), "collectors": sorted(app["collectors"])}
    signals = security_signals(items)
    severity_counts = Counter(item["severity"] for item in signals)
    return {"event_count": len(items), "operations": dict(operations),
        "network_destinations": dict(destinations), "applications": rendered,
        "security_signals": signals, "security_signal_counts": dict(severity_counts)}


def compare_manifest(events: Iterable[Event], manifest: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    app = manifest.get("application", {})
    if not isinstance(app, dict):
        raise ValueError("application must be an object")
    selected = list(events)
    digest, exe = app.get("sha256"), app.get("executable")
    if digest:
        selected = [e for e in selected if e.executable_sha256 == digest]
    elif exe:
        selected = [e for e in selected if e.executable == exe]
    declared = manifest.get("declared_permissions", {})
    if not isinstance(declared, dict):
        raise ValueError("declared_permissions must be an object")
    files = declared.get("files", {})
    if not isinstance(files, dict):
        raise ValueError("files permissions must be an object")
    read_patterns = _patterns(files.get("read", []))
    write_patterns = _patterns(files.get("write", []))
    meta_patterns = _patterns(files.get("metadata", []))
    net_patterns = _patterns(declared.get("network", []))
    caps = set(_patterns(declared.get("capabilities", [])))
    syscalls = set(_patterns(declared.get("syscalls", [])))
    mounts = _patterns(declared.get("mounts", []))
    write_operations = {"file.unlink", "file.rmdir", "file.rename", "file.mkdir", "file.link",
                        "file.symlink", "file.truncate", "file.mknod"}
    metadata_operations = {"file.chmod", "file.chown", "file.xattr"}
    findings: list[dict[str, Any]] = []
    for event in selected:
        if event.operation == "network.connect" and net_patterns and not _matches(event.resource, net_patterns):
            findings.append(_finding("undeclared_network_destination", event, event.resource))
        elif event.operation == "file.open" and event.result in {"success", "observed"}:
            flags_value = event.details.get("flags")
            if flags_value is not None:
                try:
                    flags = int(flags_value)
                except (TypeError, ValueError):
                    flags = None
                if flags is not None:
                    import os
                    if not (getattr(os, "O_PATH", 0) and flags & os.O_PATH):
                        access_mode = flags & os.O_ACCMODE
                        write_intent = bool(flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND |
                                                     getattr(os, "O_TMPFILE", 0)))
                        required = []
                        if access_mode in (os.O_RDONLY, os.O_RDWR):
                            required.append(("undeclared_file_read", read_patterns))
                        if access_mode in (os.O_WRONLY, os.O_RDWR) or write_intent:
                            required.append(("undeclared_file_write", write_patterns))
                        for finding_kind, patterns in required:
                            if patterns and not _matches(event.resource, patterns):
                                findings.append(_finding(finding_kind, event, event.resource))
        elif event.operation in write_operations and event.result in {"success", "observed"} and write_patterns:
            candidates = [event.resource]
            secondary = event.details.get("secondary_path")
            if isinstance(secondary, str) and secondary:
                candidates.append(secondary)
            for candidate in candidates:
                if candidate.startswith("fd:"):
                    findings.append(_finding("unresolved_file_write_target", event, candidate))
                elif candidate and not _matches(candidate, write_patterns):
                    findings.append(_finding("undeclared_file_write", event, candidate))
        elif event.operation in metadata_operations and event.result in {"success", "observed"} and meta_patterns:
            candidates = [event.resource]
            secondary = event.details.get("secondary_path")
            if isinstance(secondary, str) and secondary:
                candidates.append(secondary)
            for candidate in candidates:
                if candidate.startswith("fd:"):
                    findings.append(_finding("unresolved_file_metadata_target", event, candidate))
                elif candidate and not _matches(candidate, meta_patterns):
                    findings.append(_finding("undeclared_file_metadata_change", event, candidate))
        elif event.operation == "mount.change" and event.result in {"success", "observed"} and mounts and not _matches(event.resource, mounts):
            findings.append(_finding("undeclared_mount_target", event, event.resource))
        elif event.operation == "capability.change":
            try:
                mask = int(str(event.details.get("gained_bits", "0x0")), 16)
            except ValueError:
                mask = 0
            names = [f"CAP_{CAP_NAMES[b]}" if b < len(CAP_NAMES) else f"CAP_UNKNOWN_BIT_{b}"
                     for b in range(64) if mask & (1 << b)]
            unexpected = [name for name in names if not _matches(name, list(caps))] if caps else []
            if unexpected:
                findings.append(_finding("new_effective_capability", event, ",".join(unexpected)))
        elif event.operation == "capability.check":
            cap = str(event.details.get("capability", event.resource))
            if caps and not _matches(cap, list(caps)):
                findings.append(_finding("undeclared_capability_check", event, cap))
        syscall = event.details.get("syscall")
        if syscall and syscalls and not _matches(str(syscall), list(syscalls)):
            findings.append(_finding("undeclared_syscall", event, str(syscall)))
    categories = [name for name, value in (("file_read", read_patterns), ("file_write", write_patterns),
        ("file_metadata", meta_patterns), ("network", net_patterns), ("capabilities", caps), ("syscalls", syscalls)) if value]
    return {"manifest_version": manifest.get("version"), "finding_count": len(findings), "findings": findings,
        "compared_event_count": len(selected), "compared_categories": categories,
        "limitations": ["Comparison is limited to the observation window and collector coverage.",
            "An absent event is not evidence that an application never performs an operation."]}


def _patterns(value: Any) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(x, str) or not x or len(x) > 4096 for x in value):
        raise ValueError("permission declarations must be arrays of non-empty strings up to 4096 chars")
    return value


def _matches(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, p) for p in patterns)


def _finding(kind: str, event: Event, resource: str) -> dict[str, Any]:
    return {"kind": kind, "operation": event.operation, "resource": resource, "pid": event.pid,
        "timestamp_ns": event.timestamp_ns, "evidence": event.collector, "confidence": event.confidence}
