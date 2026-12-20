"""Review-oriented policy suggestions; generated output is never enforced."""

from __future__ import annotations

import os
import platform
from collections import defaultdict
from typing import Iterable

from .model import Event

_ARCH = {"x86_64": "SCMP_ARCH_X86_64", "aarch64": "SCMP_ARCH_AARCH64",
         "i386": "SCMP_ARCH_X86", "i686": "SCMP_ARCH_X86", "riscv64": "SCMP_ARCH_RISCV64"}


def manifest_template(executable: str, sha256: str = "") -> dict:
    return {
        "schema": "https://kernelghost-gif.github.io/runtime-permission-observer/manifest-v1.json",
        "version": 1,
        "application": {"executable": executable, "sha256": sha256},
        "declared_permissions": {
            "files": {"read": [], "write": [], "metadata": []}, "network": [],
            "capabilities": [], "syscalls": [],
        },
        "notes": ["Fill this from an application owner-reviewed permission declaration.",
                  "Empty arrays mean unspecified, not an assertion that access is unnecessary."],
    }


def generate_policy(events: Iterable[Event], *, pid: int) -> dict:
    items = list(events)
    syscalls = sorted({str(event.details["syscall"]) for event in items if event.details.get("syscall")})
    file_rules: dict[str, set[str]] = defaultdict(set)
    for event in items: 
        if event.operation != "file.open" or event.result not in {"success", "observed"}:
            continue
        if not event.resource.startswith("/") or event.resource.startswith("~/"):
            continue
        flags = int(event.details.get("flags", 0))
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        file_rules[event.resource].add("write_file" if flags & write_flags else "read_file")
    architecture = _ARCH.get(platform.machine().lower())
    seccomp = {
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": [architecture] if architecture else [],
        "syscalls": [{"names": syscalls, "action": "SCMP_ACT_ALLOW"}] if syscalls else [],
    }
    landlock = {
        "type": "landlock-observation-suggestion-v1",
        "rules": [{"path": path, "access": sorted(access)} for path, access in sorted(file_rules.items())}],
    }
    manifest = manifest_template(items[0].executable if items else "", items[0].executable_sha256 if items else "")
    manifest["observed_permissions"] = {
        "syscalls": syscalls,
        "file_access": landlock["rules"],
        "network_destinations": sorted({e.resource for e in items if e.operation == "network.connect"}),
        "capability_changes": [e.details for e in items if e.operation == "capability.change"],
    }
    return {
        "schema_version": 1,
        "target": {"pid": pid, "executable": manifest["application"]["executable"],
                   "sha256": manifest["application"]["sha256"]},
        "observation": {"event_count": len(items), "collectors": sorted({.collector for e in items}),
                       "complete": False, "enforcement": "disabled"},
        "seccomp_suggestion": seccomp,
        "landlock_suggestion": landlock,
        "manifest_template": manifest,
        "explanations": [
            "Seccomp entries are syscall names observed during this incomplete observation window.",
            "SCMP_ACT_ERRNO as a default would deny every syscall not explicitly listed; do not deploy this generated file without a complete workload profile and review.",
            "Landlock paths are exact observed open targets, not recursively safe directory grants. Review path stability and required access rights.",
            "Runtime Permission Observer never loads, attaches, or enforces the suggested policy.",
            "Procfs-only collection does not observe file syscalls; an empty syscall or file list is not evidence of no use.",
        ],
    }
