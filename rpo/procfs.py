"""Race-tolerant, unprivileged Linux /proc observation."""

from __future__ import annotations

import hashlib
import os
import re
import socket
import sys
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from .model import Event

_SOCKET_LINK = re.compile(r"^socket:\[(\d+)\]$")


@dataclass(slots=True)
class ProcessInfo:
    pid: int
    ppid: int
    state: str
    start_time_ticks: int
    uid: int
    euid: int
    gid: int
    egid: int
    executable: str
    executable_sha256: str
    pid_namespace: str
    net_namespace: str
    cap_eff: int
    no_new_privs: bool

    def to_dict(self) -> dict:
        return asdict(self)


def parse_stat(raw: str) -> dict[str, int | str]:
    """Parse /proc/PID/stat without assuming comm contains no spaces or ')' characters."""
    close = raw.rfind(")")
    if close < 0 or "(" not in raw:
        raise ValueError("malformed /proc stat: missing comm delimiters")
    prefix = raw[: raw.find("(")].strip()
    try:
        pid = int(prefix)
    except ValueError as exc:
        raise ValueError("malformed /proc stat: invalid pid") from exc
    fields = raw[close + 1 :].split()
    if len(fields) < 20:
        raise ValueError("malformed /proc stat: too few fields")
    try:
        ppid, start_time_ticks = int(fields[1]), int(fields[19])
        if pid <= 0 or ppid < 0 or start_time_ticks < 0 or len(fields[0]) != 1:
            raise ValueError("malformed /proc stat: invalid identity or state")
        return {"pid": pid, "state": fields[0], "ppid": ppid, "start_time_ticks": start_time_ticks}
    except (ValueError, IndexError) as exc:
        raise ValueError("malformed /proc stat: invalid numeric field") from exc


def parse_status(raw: str) -> dict[str, int | bool]:
    values: dict[str, int | bool] = {"uid": -1, "euid": -1, "gid": -1, "egid": -1, "cap_eff": 0, "no_new_privs": False}
    for line in raw.splitlines():
        key, _, value = line.partition(":")
        parts = value.split()
        if key in {"Uid", "Gid"} and len(parts) >= 2:
            try:
                values[key.lower()] = int(parts[0])
                values["e" + key.lower()] = int(parts[1])
            except ValueError:
                continue
        elif key == "CapEff" and parts:
            try:
                values["cap_eff"] = int(parts[0], 16)
            except ValueError:
                pass
        elif key == "NoNewPrivs" and parts:
            values["no_new_privs"] = parts[0] == "1"
    return values


def _read_start_time(pid: int, proc_root: str = "/proc") -> int | None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return None
    try:
        raw = Path(proc_root, str(pid), "stat").read_text(encoding="utf-8", errors="replace")
        parsed = parse_stat(raw)
        if parsed["pid"] != pid:
            return None
        return int(parsed["start_time_ticks"])
    except (OSError, ValueError, KeyError):
        return None


def process_identity_matches(info: ProcessInfo, proc_root: str = "/proc") -> bool:
    """Return false when a PID vanished or was reused since the snapshot."""
    return _read_start_time(info.pid, proc_root) == info.start_time_ticks


def sha256_executable(pid: int, proc_root: str = "/proc", max_bytes: int = 128 * 1024 * 1024,
                      *, expected_start_time_ticks: int | None = None) -> str:
    """Hash /proc/PID/exe only while the PID's kernel start-time identity remains stable."""
    if (isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0
            or isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0):
        return ""
    path = os.path.join(proc_root, str(pid), "exe")
    digest = hashlib.sha256()
    start_before = _read_start_time(pid, proc_root)
    if start_before is None or (expected_start_time_ticks is not None
                                and start_before != expected_start_time_ticks):
        return ""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        with os.fdopen(fd, "rb", closefd=True) as stream:
            size = os.fstat(stream.fileno()).st_size
            if size < 0 or size > max_bytes:
                return ""
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        if _read_start_time(pid, proc_root) != start_before:
            return ""
        return digest.hexdigest()
    except (OSError, PermissionError, ProcessLookupError):
        return ""


def snapshot_process(pid: int, proc_root: str = "/proc", *, hash_executable: bool = True) -> ProcessInfo | None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return None
    base = os.path.join(proc_root, str(pid))
    try:
        stat = parse_stat(Path(base, "stat").read_text(encoding="utf-8", errors="replace"))
        status = parse_status(Path(base, "status").read_text(encoding="utf-8", errors="replace"))
        executable = os.readlink(os.path.join(base, "exe"))
        namespace = os.readlink(os.path.join(base, "ns", "pid"))
        net_namespace = os.readlink(os.path.join(base, "ns", "net"))
        if not executable or executable.endswith(" (deleted)"):
            executable = executable.removesuffix(" (deleted)")
        # Re-read stat to reject a PID reused while its metadata was being collected.
        verify = parse_stat(Path(base, "stat").read_text(encoding="utf-8", errors="replace"))
        if (stat["pid"] != pid or verify["pid"] != pid
                or stat["start_time_ticks"] != verify["start_time_ticks"]):
            return None
        digest = sha256_executable(pid, proc_root,
                                    expected_start_time_ticks=int(stat["start_time_ticks"])) if hash_executable else ""
        return ProcessInfo(
            pid=pid,
            ppid=int(stat["ppid"]),
            state=str(stat["state"]),
            start_time_ticks=int(stat["start_time_ticks"]),
            uid=int(status["uid"]), euid=int(status["euid"]),
            gid=int(status["gid"]), egid=int(status["egid"]),
            executable=executable,
            executable_sha256=digest,
            pid_namespace=namespace,
         net_namespace=net_namespace,
            cap_eff=int(status["cap_eff"]),
            no_new_privs=bool(status["no_new_privs"]),
        )
    except (OSError, ValueError, KeyError, ProcessLookupError, PermissionError):
        return None


def list_processes(proc_root: str = "/proc", *, hash_executables: bool = False) -> list[ProcessInfo]:
    try:
        entries = os.scandir(proc_root)
    except OSError:
        return []
    processes: list[ProcessInfo] = []
    with entries:
        for entry in entries:
            if not entry.name.isdecimal():
                continue
            process = snapshot_process(int(entry.name), proc_root, hash_executable=hash_executables)
            if process is not None:
                processes.append(process)
    return sorted(processes, key=lambda item: item.pid)


def _event_for_process(info: ProcessInfo, operation: str, resource: str, details: dict) -> Event:
    return Event.now(
        pid=info.pid, ppid=info.ppid, start_time_ticks=info.start_time_ticks,
        uid=info.euid, gid=info.egid, executable=info.executable,
        executable_sha256=info.executable_sha256, pid_namespace=info.pid_namespace,
        operation=operation, resource=resource, result="observed",
        collector="procfs-poll", confidence="medium", details=details,
    )


class ProcessObserver:
    """Detect process starts/exits and identity/capability changes between scans."""

    def __init__(self, proc_root: str = "/proc") -> None:
        self.proc_root = proc_root
        self.known: dict[int, ProcessInfo] = {}
        self.first_seen_ns: dict[tuple[int, int], int] = {}

    def poll(self) -> tuple[list[Event], list[ProcessInfo]]:
        try:
            with os.scandir(self.proc_root) as entries:
                candidate_pids = {int(entry.name) for entry in entries if entry.name.isdecimal()}
        except OSError:
            # An unavailable procfs root is an observation outage, not evidence of exit.
            return [], list(self.known.values())
        if not candidate_pids and self.known:
            # An empty/unpopulated procfs view is not enough evidence to declare every process dead.
            return [], list(self.known.values())
        current: dict[int, ProcessInfo] = {}
        unreadable: set[int] = set()
        for pid in sorted(candidate_pids):
            info = snapshot_process(pid, self.proc_root, hash_executable=False)
            if info is None:
                unreadable.add(pid)
            else:
                current[pid] = info
        # hidepid, ptrace restrictions and per-process races can hide metadata while
        # the numeric PID directory still exists. Retain its prior identity, not an exit.
        for pid in unreadable:
            if pid in self.known:
                current[pid] = self.known[pid]
        events: list[Event] = []
        now = time.time_ns()
        for pid, info in current.items():
            previous = self.known.get(pid)
            if previous is None or previous.start_time_ticks != info.start_time_ticks:
                info.executable_sha256 = sha256_executable(
                    pid, self.proc_root, expected_start_time_ticks=info.start_time_ticks)
                events.append(_event_for_process(info, "process.start", info.executable, {
                    "observation": "first_seen_by_polling", "state": info.state,
                    "parent_pid": info.ppid, "pid_namespace": info.pid_namespace,
                    "net_namespace": info.net_namespace, "limitations": "short-lived processes may be missed",
                }))
                self.first_seen_ns[(pid, info.start_time_ticks)] = now
            elif previous.state != info.state:
                events.append(_event_for_process(info, "process.state", info.executable, {
                    "before": previous.state, "after": info.state,
                    "observation": "state_changed_between_proc_scans",
                }))
            if previous is not None and previous.start_time_ticks == info.start_time_ticks and (previous.uid, previous.euid, previous.gid, previous.egid) != (info.uid, info.euid, info.gid, info.egid):
                events.append(_event_for_process(info, "identity.change", info.executable, {
                    "before": {"uid": previous.uid, "euid": previous.euid, "gid": previous.gid, "egid": previous.egid},
                    "after": {"uid": info.uid, "euid": info.euid, "gid": info.gid, "egid": info.egid},
                }))
            if previous is not None and previous.start_time_ticks == info.start_time_ticks and (previous.cap_eff != info.cap_eff or previous.no_new_privs != info.no_new_privs):
                gained = info.cap_eff & ~previous.cap_eff
                lost = previous.cap_eff & ~info.cap_eff
                events.append(_event_for_process(info, "capability.change", info.executable, {
                    "effective_capabilities_before": f"0x{previous.cap_eff:x}",
                    "effective_capabilities_after": f"0x{info.cap_eff:x}",
                    "gained_bits": f"0x{gained:x}", "lost_bits": f"0x{lost:x}",
                    "no_new_privs_before": previous.no_new_privs,
                    "no_new_privs_after": info.no_new_privs,
                }))
            if previous is not None and previous.start_time_ticks == info.start_time_ticks and not info.executable_sha256:
                info.executable_sha256 = previous.executable_sha256
        for pid, previous in self.known.items():
            current_info = current.get(pid)
            if current_info is None or current_info.start_time_ticks != previous.start_time_ticks:
                first = self.first_seen_ns.pop((pid, previous.start_time_ticks), now)
                events.append(_event_for_process(previous, "process.exit", previous.executable, {
                    "observation": "process_absent_from_proc_scan", "observed_lifetime_seconds": max(0.0, (now-first)/1e9),
                    "limitations": "exit time is bounded by polling interval",
                }))
        self.known = current
        return events, list(current.values())


def decode_proc_address(encoded: str, family: int, *, byteorder: str | None = None) -> str:
    expected = 8 if family == socket.AF_INET else 32 if family == socket.AF_INET6 else 0
    order = byteorder or sys.byteorder
    if order not in {"little", "big"}:
        raise ValueError("byteorder must be 'little' or 'big'")
    if not expected or not isinstance(encoded, str) or len(encoded) != expected:
        raise ValueError("invalid procfs address encoding")
    try:
        raw = bytes.fromhex(encoded)
    except ValueError as exc:
        raise ValueError("invalid procfs address encoding") from exc
    if family == socket.AF_INET:
        if len(raw) != 4:
            raise ValueError("invalid IPv4 address width")
        return socket.inet_ntop(socket.AF_INET, raw[::-1] if order == "little" else raw)
    if family == socket.AF_INET6:
        if len(raw) != 16:
            raise ValueError("invalid IPv6 address width")
        # /proc/net/tcp6 stores four native-endian 32-bit words.
        if order == "little":
            raw = b"".join(raw[i:i+4][::-1] for i in range(0, 16, 4))
        return socket.inet_ntop(socket.AF_INET6, raw)
    raise ValueError("unsupported address family")


def parse_proc_net(raw: str, family: int, transport: str) -> dict[int, dict[str, str | int]]:
    """Map socket inode to remote endpoint, keeping only established/connected peers."""
    if family not in {socket.AF_INET, socket.AF_INET6} or transport not in {"tcp", "udp"}:
        raise ValueError("unsupported procfs socket family or transport")
    sockets: dict[int, dict[str, str | int]] = {}
    for line in raw.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        try:
            remote_hex, state, inode_raw = fields[2], fields[3], fields[9]
            address_hex, port_hex = remote_hex.split(":", 1)
            inode = int(inode_raw)
            remote_address = decode_proc_address(address_hex, family)
            remote_port = int(port_hex, 16)
            if inode <= 0 or not 1 <= remote_port <= 65535:
                continue
            if transport == "tcp" and state != "01":
                continue
            if remote_address in {"0.0.0.0", "::"}:
                continue
        except (ValueError, IndexError):
            continue
        sockets[inode] = {"remote_address": remote_address, "remote_port": remote_port, "transport": transport}
    return sockets


class NetworkObserver:
    """Associate visible socket inodes with processes; transient sockets can be missed."""

    def __init__(self, proc_root: str = "/proc", *, max_seen: int = 100_000) -> None:
        if isinstance(max_seen, bool) or not isinstance(max_seen, int) or max_seen < 1:
            raise ValueError("max_seen must be a positive integer")
        self.proc_root = proc_root
        self.max_seen = max_seen
        self.seen: OrderedDict[tuple[int, int, int, str, int], None] = OrderedDict()

    def poll(self, processes: Iterable[ProcessInfo]) -> list[Event]:
        by_namespace: dict[str, tuple[int, dict[int, dict[str, str | int]]]] = {}
        process_sockets: list[tuple[ProcessInfo, set[int]]] = []
        for process in processes:
            if not process_identity_matches(process, self.proc_root):
                continue
            fd_dir = os.path.join(self.proc_root, str(process.pid), "fd")
            inodes: set[int] = set()
            try:
                with os.scandir(fd_dir) as entries:
                    for entry in entries:
                        try:
                            match = _SOCKET_LINK.match(os.readlink(entry.path))
                            if match:
                                inodes.add(int(match.group(1)))
                        except OSError:
                            continue
            except OSError:
                continue
            process_sockets.append((process, inodes))
            if process.net_namespace not in by_namespace or not by_namespace[process.net_namespace][1]:
                endpoints: dict[int, dict[str, str | int]] = {}
                net_dir = os.path.join(self.proc_root, str(process.pid), "net")
                for filename, family, protocol in (
                    ("tcp", socket.AF_INET, "tcp"), ("tcp6", socket.AF_INET6, "tcp"),
                    ("udp", socket.AF_INET, "udp"), ("udp6", socket.AF_INET6, "udp"),
                ):
                    try:
                        raw = Path(net_dir, filename).read_text(encoding="ascii", errors="replace")
                        endpoints.update(parse_proc_net(raw, family, protocol))
                    except OSError:
                        continue
                current = by_namespace.get(process.net_namespace)
                if current is None or endpoints:
                    by_namespace[process.net_namespace] = (process.pid, endpoints)
        events: list[Event] = []
        for process, inodes in process_sockets:
            if not process_identity_matches(process, self.proc_root):
                continue
            endpoints = by_namespace.get(process.net_namespace, (0, {}))[1]
            for inode in inodes:
                endpoint = endpoints.get(inode)
                if not endpoint:
                    continue
                address, port = str(endpoint["remote_address"]), int(endpoint["remote_port"])
                key = (process.pid, process.start_time_ticks, inode, address, port)
                if key in self.seen:
                    self.seen.move_to_end(key)
                    continue
                self.seen[key] = None
                remote = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
                events.append(Event.now(
                    pid=process.pid, ppid=process.ppid, start_time_ticks=process.start_time_ticks,
                    uid=process.euid, gid=process.egid, executable=process.executable,
                    executable_sha256=process.executable_sha256, pid_namespace=process.pid_namespace,
                    operation="network.connect", resource=remote, result="established_or_connected",
                    collector="procfs-net", confidence="medium",
                    details={"transport": endpoint["transport"], "socket_inode": inode,
                             "net_namespace": process.net_namespace,
                             "observation": "socket_table_and_process_fd_correlation",
                             "limitations": "short-lived and failed connection attempts are not visible here"},
                ))
        if len(self.seen) > self.max_seen:
            # Evict the oldest observations deterministically; old peers may be reported again.
            target = max(1, self.max_seen // 2)
            for _ in range(len(self.seen) - target):
                self.seen.popitem(last=False)
        return events
