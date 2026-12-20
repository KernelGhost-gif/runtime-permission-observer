"""Review-only policy suggestions. Nothing in this module enforces policy."""
from __future__ import annotations
import platform
from collections import defaultdict
from typing import Iterable
from .model import Event

ARCH = {"x86_64": "SCMP_ARCH_X86_64", "amd64": "SCMP_ARCH_X86_64", "aarch64": "SCMP_ARCH_AARCH64",
        "arm64": "SCMP_ARCH_AARCH64", "i386": "SCMP_ARCH_X86", "i686": "SCMP_ARCH_X86", "riscv64": "SCMP_ARCH_RISCV64"}


def manifest_template(executable: str, sha256: str = "") -> dict:
    return {"schema": "https://kernelghost-gif.github.io/runtime-permission-observer/manifest-v1.json",
            "version": 1, "application": {"executable": executable, "sha256": sha256},
            "declared_permissions": {"files": {"read": [], "write": [], "metadata": []},
                                     "network": [], "capabilities": [], "mounts": [], "syscalls": []},
            "notes": ["Populate only from an application-owner-reviewed permission declaration.",
                      "Empty arrays are unspecified declarations, not a claim of no permission required."]}


def generate_policy(events: Iterable[Event], *, pid: int) -> dict:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")
    items = list(events)
    if any(not isinstance(event, Event) for event in items):
        raise TypeError("policy input must contain Event objects")
    syscall_names = sorted({str(e.details["syscall"]) for e in items if e.details.get("syscall")})
    successful_syscall_names = sorted({str(e.details["syscall"]) for e in items
                                       if e.details.get("syscall") and e.result == "success"})
    paths: dict[str, set[str]] = defaultdict(set)
    for event in items:
        if event.operation == "file.open" and event.result == "success":
            if event.resource.startswith("/") and "[redacted]" not in event.resource:
                flags_value = event.details.get("flags")
                if flags_value is None:
                    continue
                try:
                    flags = int(flags_value)
                except (TypeError, ValueError):
                    continue
                import os
                if getattr(os, "O_PATH", 0) and flags & os.O_PATH:
                    continue
                access_mode = flags & os.O_ACCMODE
                write_intent = bool(flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND |
                                             getattr(os, "O_TMPFILE", 0)))
                if access_mode in (os.O_RDONLY, os.O_RDWR):
                    paths[event.resource].add("read_file")
                if access_mode in (os.O_WRONLY, os.O_RDWR) or write_intent:
                    paths[event.resource].add("write_file")
    machine = platform.machine().lower()
    arch = ARCH.get(machine)
    manifest = manifest_template(items[0].executable if items else "", items[0].executable_sha256 if items else "")
    manifest["observed_permissions"] = {"syscalls": syscall_names,
        "successful_syscalls": successful_syscall_names,
        "file_access": [{"path": path, "access": sorted(access)} for path, access in sorted(paths.items())],
        "network_destinations": sorted({e.resource for e in items if e.operation == "network.connect"}),
        "capability_changes": [e.details for e in items if e.operation == "capability.change"]}
    return {"schema_version": 1, "target": {"pid": pid, "executable": manifest["application"]["executable"],
            "sha256": manifest["application"]["sha256"]},
        "observation": {"event_count": len(items), "collectors": sorted({e.collector for e in items}),
                        "complete": False, "enforcement": "disabled"},
        "seccomp_suggestion": {"defaultAction": "SCMP_ACT_ERRNO", "architectures": [arch] if arch else [],
            "syscalls": [{"names": successful_syscall_names, "action": "SCMP_ACT_ALLOW"}] if successful_syscall_names else []},
        "landlock_suggestion": {"type": "landlock-observation-suggestion-v1", "rules": manifest["observed_permissions"]["file_access"]},
        "manifest_template": manifest,
        "explanations": ["Syscalls are only those observed through the selected eBPF tracepoints.",
            "The Seccomp allow suggestion includes only syscalls that returned success; failed attempts remain recorded but are not allowlisted.",
            "openat2 path events do not expose decoded open_how flags, so they are omitted from inferred file access modes.",
            "SCMP_ACT_ERRNO as a default would deny every syscall not explicitly allowlisted; do not deploy without full workload testing.",
            "Landlock paths are exact observed paths, not recursively safe directory grants. Review path stability and access rights.",
            "RPO never loads, attaches, or enforces generated policies.",
            "An observation window is incomplete; absence of an event does not prove that it is unnecessary."]}
