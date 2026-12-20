"""Command line interface for RPO."""
from __future__ import annotations
import argparse
import json
import math
import os
import platform
import sqlite3
import stat
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from . import __version__
from .analysis import summarize, compare_manifest
from .collector import Monitor
from .model import redact_resource
from .policy import generate_policy, manifest_template
from .lineage import build_process_tree, render_process_tree
from .procfs import list_processes, parse_status, snapshot_process
from .store import EventStore, default_db_path


def _duration(value):
    if not isinstance(value, str) or not value.strip():
        raise argparse.ArgumentTypeError("duration or timestamp must be a non-empty string")
    value = value.strip()
    try:
        unit = value[-1].lower()
        amount = float(value[:-1])
        seconds = amount * {"s":1, "m":60, "h":3600, "d":86400}[unit]
        if not math.isfinite(seconds) or seconds <= 0 or seconds > 10 * 365 * 86400: raise ValueError
        return int(seconds * 1e9)
    except (ValueError, KeyError):
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if stamp.tzinfo is None: stamp = stamp.replace(tzinfo=timezone.utc)
            return int(stamp.timestamp() * 1e9)
        except (ValueError, OverflowError, OSError) as exc:
            raise argparse.ArgumentTypeError("use 30m, 6h, 7d, or an ISO timestamp") from exc


def _since(value):
    if not value: return None
    normalized = value.strip()
    parsed = _duration(normalized)
    return time.time_ns() - parsed if normalized[-1:].lower() in {"s","m","h","d"} else parsed


def _json(value):
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


def _tracepoint_available():
    paths = (
        "/sys/kernel/tracing/events/raw_syscalls/sys_enter/format",
        "/sys/kernel/debug/tracing/events/raw_syscalls/sys_enter/format",
    )
    for candidate in paths:
        try:
            with open(candidate, "rb"):
                return True
        except OSError:
            continue
    return False


def _write_private(path, content):
    """Atomically replace an owner-only output without following destination links."""
    target = Path(path).expanduser()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if target.is_symlink():
        raise ValueError("refusing to write through a symlink")
    if target.exists():
        info = target.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise PermissionError("output must be a regular, singly linked file owned by the current user")
    fd, temporary = tempfile.mkstemp(prefix=".rpo-", suffix=".tmp", dir=target.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", closefd=True) as stream:
            fd = -1
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _add_db(parser):
    parser.add_argument("--db", help=f"SQLite event database (default: {default_db_path()})")


def build_parser():
    p = argparse.ArgumentParser(prog="rpo", description="Linux runtime permission observer (observation only)")
    p.add_argument("--version", action="version", version=f"rpo {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    status = sub.add_parser("status"); status.add_argument("--json", action="store_true"); _add_db(status)
    verify = sub.add_parser("verify", help="check the active database and retained archives")
    verify.add_argument("--json", action="store_true"); _add_db(verify)
    backup = sub.add_parser("backup", help="create a private consistent backup of all event databases")
    backup.add_argument("output"); _add_db(backup)
    doctor = sub.add_parser("doctor", help="inspect local collector and kernel prerequisites")
    doctor.add_argument("--json", action="store_true")
    mon = sub.add_parser("monitor"); mon.add_argument("--interval", type=float, default=1.0)
    mon.add_argument("--network-interval", type=float, default=5.0); mon.add_argument("--duration", type=float)
    mon.add_argument("--no-network", action="store_true"); mon.add_argument("--no-ebpf", action="store_true")
    mon.add_argument("--no-redact", action="store_true"); mon.add_argument("--max-db-mb", type=int, default=128)
    mon.add_argument("--retention-days", type=int, default=30); _add_db(mon)
    procs = sub.add_parser("processes"); procs.add_argument("--json", action="store_true"); procs.add_argument("--hash", action="store_true")
    procs.add_argument("--no-redact", action="store_true")
    tree = sub.add_parser("tree", help="display a bounded process parent/child tree")
    tree.add_argument("pid", nargs="?", type=int); tree.add_argument("--max-depth", type=int, default=64)
    tree.add_argument("--json", action="store_true"); tree.add_argument("--no-redact", action="store_true")
    inspect = sub.add_parser("inspect"); inspect.add_argument("pid", type=int); inspect.add_argument("--json", action="store_true")
    inspect.add_argument("--no-redact", action="store_true"); _add_db(inspect)
    timeline = sub.add_parser("timeline"); timeline.add_argument("pid", type=int); timeline.add_argument("--limit", type=int, default=100)
    timeline.add_argument("--json", action="store_true"); _add_db(timeline)
    report = sub.add_parser("report"); report.add_argument("--since"); report.add_argument("--manifest")
    report.add_argument("--limit", type=int, default=10000); report.add_argument("--json", action="store_true"); _add_db(report)
    policy = sub.add_parser("policy"); psub=policy.add_subparsers(dest="policy_command", required=True)
    gen=psub.add_parser("generate"); gen.add_argument("pid",type=int); gen.add_argument("--output"); _add_db(gen)
    manifest=sub.add_parser("manifest"); manifest.add_argument("pid",type=int); manifest.add_argument("--output",required=True); _add_db(manifest)
    export=sub.add_parser("export"); export.add_argument("--format",choices=["json","jsonl"],default="json")
    export.add_argument("--pid",type=int); export.add_argument("--operation"); export.add_argument("--since"); export.add_argument("--output")
    _add_db(export)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "processes":
            items = [p.to_dict() for p in list_processes(hash_executables=args.hash)]
            if not args.no_redact:
                for p in items: p["executable"] = redact_resource(p["executable"], path_hint=True)
            if args.json: _json(items)
            else:
                print(f"{'PID':>7} {'PPID':>7} {'UID':>6} {'EUID':>6} {'CAP_EFF':>18} EXECUTABLE")
                for p in items:
                    print(f"{p['pid']:>7} {p['ppid']:>7} {p['uid']:>6} {p['euid']:>6} {p['cap_eff']:#018x} {p['executable']}")
            return 0
        if args.command == "tree":
            processes = list_processes(hash_executables=False)
            result = build_process_tree(processes, root_pid=args.pid, max_depth=args.max_depth, redact=not args.no_redact)
            forest = [result] if args.pid is not None else result
            if args.json: _json(forest)
            else: print(render_process_tree(forest))
            return 0
        if args.command == "monitor":
            if args.duration is not None and args.duration <= 0: raise ValueError("duration must be positive")
            with EventStore(args.db, max_db_mb=args.max_db_mb, retention_days=args.retention_days) as store:
                monitor = Monitor(store, interval=args.interval, network_interval=args.network_interval,
                    use_ebpf=not args.no_ebpf, redact=not args.no_redact, use_network=not args.no_network)
                print(f"RPO {__version__}: monitoring locally; database={store.path}; Ctrl-C to stop", flush=True)
                try: summary = monitor.run(duration=args.duration)
                except KeyboardInterrupt:
                    monitor.stop(); summary = {"collector":"stopped", "ebpf_status":monitor.ebpf_error}
                summary["stored_events"] = store.count(); summary["database"] = store.status()
                _json(summary)
            return 0
        if args.command == "inspect":
            if args.pid <= 0: raise ValueError("PID must be positive")
            info = snapshot_process(args.pid, hash_executable=True)
            if not info: print(f"PID {args.pid} is unavailable or not visible", file=sys.stderr); return 1
            value = info.to_dict()
            if not args.no_redact: value["executable"] = redact_resource(value["executable"], path_hint=True)
            with EventStore(args.db) as store:
                value["recent_events"] = [e.to_dict() for e in reversed(store.query(pid=args.pid, limit=25))]
            if args.json: _json(value)
            else:
                for key,val in value.items(): print(f"{key}: {val}")
            return 0
        if args.command == "status":
            with EventStore(args.db) as store:
                value = {"version":__version__,"platform":sys.platform,
                    "ebpf":"optional; attempted when monitor starts",**store.status()}
            if args.json: _json(value)
            else:
                for key,val in value.items(): print(f"{key}: {val}")
            return 0
        if args.command == "verify":
            with EventStore(args.db) as store:
                value = store.verify()
            if args.json: _json(value)
            else:
                for database in value["databases"]:
                    state = "OK" if database["ok"] else "FAILED"
                    print(f"{state}: {database['path']}")
                    for detail in database["details"]:
                        if detail != "ok": print(f"  {detail}")
            return 0 if value["ok"] else 1
        if args.command == "backup":
            with EventStore(args.db) as store:
                value = store.backup(args.output)
            _json(value)
            return 0
        if args.command == "doctor":
            cap_eff = 0
            try:
                status = parse_status(Path("/proc/self/status").read_text(encoding="utf-8", errors="replace"))
                cap_eff = int(status["cap_eff"])
            except (OSError, ValueError, KeyError, TypeError):
                pass
            checks = {
                "linux": sys.platform.startswith("linux"),
                "procfs_present": Path("/proc").is_dir(),
                "procfs_readable": os.access("/proc/self/status", os.R_OK),
                "raw_syscalls_tracepoint": _tracepoint_available(),
                "bcc_python": False,
                "bcc_import_error": None,
                "kernel_release": platform.release(),
                "machine": platform.machine(),
                "python_version": platform.python_version(),
                "effective_uid": os.geteuid() if hasattr(os, "geteuid") else None,
                "cap_eff_mask": f"0x{cap_eff:x}",
                "cap_bpf_effective": bool(cap_eff & (1 << 39)),
                "cap_perfmon_effective": bool(cap_eff & (1 << 38)),
                "cap_sys_admin_effective": bool(cap_eff & (1 << 21)),
            }
            try:
                import bcc  # noqa: F401
                checks["bcc_python"] = True
            except Exception as exc:
                checks["bcc_import_error"] = f"{type(exc).__name__}: {exc}"
            checks["ebpf_prerequisites_present"] = all(checks[k] for k in
                ("linux", "procfs_present", "procfs_readable", "raw_syscalls_tracepoint", "bcc_python"))
            checks["ebpf_ready"] = checks["ebpf_prerequisites_present"]
            if args.json: _json(checks)
            else:
                for key, value in checks.items(): print(f"{key}: {value}")
            return 0 if checks["linux"] and checks["procfs_present"] and checks["procfs_readable"] else 1
        with EventStore(args.db) as store:
            if args.command == "timeline":
                if args.pid <= 0: raise ValueError("PID must be positive")
                events = list(reversed(store.query(pid=args.pid, limit=args.limit)))
                if args.json: _json([e.to_dict() for e in events])
                else:
                    for e in events:
                        print(f"{e.timestamp} pid={e.pid} {e.operation} {e.resource} -> {e.result} [{e.collector}/{e.confidence}]")
            elif args.command == "report":
                events = store.query(since_ns=_since(args.since), limit=args.limit)
                value = summarize(events)
                if args.manifest:
                    manifest_data = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
                    value["manifest_comparison"] = compare_manifest(events, manifest_data)
                if args.json: _json(value)
                else:
                    print(f"Events: {value['event_count']}")
                    for operation,count in sorted(value["operations"].items()): print(f"  {operation:<28} {count}")
                    print("Network destinations:")
                    for dst,count in sorted(value["network_destinations"].items(),key=lambda x:(-x[1],x[0])):
                        print(f"  {dst:<40} {count}")
                    if "manifest_comparison" in value:
                        print(f"Manifest findings: {value['manifest_comparison']['finding_count']}")
                    print(f"Security signals: {len(value['security_signals'])}")
                    for signal in value["security_signals"][:20]:
                        print(f"  [{signal['severity']}] pid={signal['pid']} {signal['operation']} {signal['resource']}")
            elif args.command == "policy" and args.policy_command == "generate":
                if args.pid <= 0: raise ValueError("PID must be positive")
                events = list(reversed(store.query(pid=args.pid, limit=100000)))
                value = generate_policy(events, pid=args.pid)
                rendered = json.dumps(value,indent=2,sort_keys=True)
                if args.output:
                    _write_private(args.output, rendered+"\n")
                    print(f"Wrote review-only policy suggestion to {args.output}")
                else: print(rendered)
            elif args.command == "manifest":
                if args.pid <= 0: raise ValueError("PID must be positive")
                events = store.query(pid=args.pid, limit=100000)
                info = snapshot_process(args.pid)
                executable = info.executable if info else (events[0].executable if events else "")
                if executable:
                    executable = redact_resource(executable, path_hint=True)
                template = manifest_template(executable,
                    info.executable_sha256 if info else (events[0].executable_sha256 if events else ""))
                _write_private(args.output,json.dumps(template,indent=2)+"\n")
                print(f"Wrote permission manifest template to {args.output}")
            elif args.command == "export":
                events = store.query(pid=args.pid,operation=args.operation,since_ns=_since(args.since),limit=1_000_000)
                if args.format == "jsonl":
                    rendered = "".join(json.dumps(e.to_dict(),sort_keys=True)+"\n" for e in events)
                else: rendered = json.dumps([e.to_dict() for e in events],indent=2)+"\n"
                if args.output:
                    _write_private(args.output,rendered)
                    print(f"Exported {len(events)} events to {args.output}")
                else: sys.stdout.write(rendered)
        return 0
    except (OSError, ValueError, PermissionError, json.JSONDecodeError, sqlite3.Error) as exc:
        print(f"rpo: error: {exc}",file=sys.stderr)
        return 2
