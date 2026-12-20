import ctypes
import hashlib
import io
import json
import socket
import sqlite3
import tempfile
import zipfile
import unittest
from pathlib import Path

from rpo.analysis import compare_manifest, summarize
from rpo.cli import _duration, _since, _tracepoint_available, _write_private, main
from rpo.collector import Monitor
from rpo.ebpf import BPF_SOURCE, SYSCALLS, BCCCollector, _Data
from rpo.model import Event, redact_resource
from rpo.policy import generate_policy
from rpo.procfs import (NetworkObserver, ProcessObserver, decode_proc_address, parse_proc_net,
                         parse_stat, parse_status, process_identity_matches, sha256_executable,
                         snapshot_process)
from rpo.store import EventStore


def stat_line(pid=120, ppid=1, ticks=900):
    fields = ["S", str(ppid)] + ["0"] * 17 + [str(ticks)]
    return f"{pid} (process ) with spaces) " + " ".join(fields)


def fake_proc(root):
    base = root / "120"
    (base / "ns").mkdir(parents=True)
    (base / "fd").mkdir()
    (base / "stat").write_text(stat_line())
    (base / "status").write_text("Uid:\t1000\t1000\nGid:\t1000\t1000\nCapEff:\t0\nNoNewPrivs:\t0\n")
    exe = root / "demo"
    exe.write_text("demo executable")
    (base / "exe").symlink_to(exe)
    (base / "ns" / "pid").symlink_to(root / "pidns")
    (base / "ns" / "net").symlink_to(root / "netns")
    return base


class CoreTests(unittest.TestCase):
    def test_event_model_and_redaction(self):
        event = Event.now(pid=4, operation="process.start", details={"ok": True})
        self.assertEqual(Event.from_mapping(event.to_dict()).pid, 4)
        with self.assertRaises(ValueError):
            Event(timestamp_ns=0, pid=1)
        self.assertEqual(redact_resource("/home/alice/.ssh/id", home="/home/alice"), "~/[redacted]")
        with self.assertRaises(ValueError):
            Event(timestamp_ns=1, pid=True)
        with self.assertRaises(ValueError):
            Event(timestamp_ns=1, pid=1, start_time_ticks=-1)
        with self.assertRaises(ValueError):
            Event(timestamp_ns=1, pid=1, details={"n": float("nan")})
        with self.assertRaises(ValueError):
            Event(timestamp_ns=1, pid=1, confidence=None)
        with self.assertRaises(ValueError):
            Event(timestamp_ns=1, pid=1, details={"not_json": object()})
        for name in ("resource", "executable", "executable_sha256", "pid_namespace", "result"):
            with self.subTest(field=name), self.assertRaises(ValueError):
                Event(timestamp_ns=1, pid=1, **{name: None})

    def test_proc_parsers_and_namespaces(self):
        parsed = parse_stat(stat_line())
        self.assertEqual((parsed["pid"], parsed["ppid"], parsed["start_time_ticks"]), (120, 1, 900))
        status = parse_status("Uid:\t100\t101\nGid:\t200\t201\nCapEff:\t5\nNoNewPrivs:\t1\n")
        self.assertEqual(status["euid"], 101)
        self.assertEqual(status["cap_eff"], 5)
        self.assertTrue(status["no_new_privs"])
        self.assertEqual(decode_proc_address("0100007F", socket.AF_INET), "127.0.0.1")
        self.assertEqual(decode_proc_address("7F000001", socket.AF_INET, byteorder="big"), "127.0.0.1")
        self.assertEqual(decode_proc_address("00000000000000000000000000000001",
                                             socket.AF_INET6, byteorder="big"), "::1")
        with self.assertRaises(ValueError):
            decode_proc_address("0100007F", socket.AF_INET, byteorder="invalid")
        for invalid in ("", "abc", "zz00007F", "0000000000000000"):
            with self.assertRaises(ValueError):
                decode_proc_address(invalid, socket.AF_INET)
        with self.assertRaises(ValueError):
            decode_proc_address("0100007F", 999)
        with self.assertRaises(ValueError):
            parse_stat("not-a-proc-stat")
        self.assertIsNone(snapshot_process(0))
        self.assertIsNone(snapshot_process(-2))
        self.assertEqual(sha256_executable(120, "/proc", max_bytes=0), "")
        with self.assertRaises(ValueError):
            parse_proc_net("", 999, "tcp")

    def test_process_observer_does_not_infer_exits_when_procfs_disappears(self):
        with tempfile.TemporaryDirectory() as td:
            fake_proc(Path(td))
            observer = ProcessObserver(td)
            events, processes = observer.poll()
            self.assertIn("process.start", [item.operation for item in events])
            observer.proc_root = str(Path(td) / "unavailable")
            events, retained = observer.poll()
            self.assertEqual(events, [])
            self.assertEqual([item.pid for item in retained], [processes[0].pid])

    def test_process_observer_preserves_known_process_when_metadata_is_unreadable(self):
        with tempfile.TemporaryDirectory() as td:
            base = fake_proc(Path(td))
            observer = ProcessObserver(td)
            events, processes = observer.poll()
            self.assertIn("process.start", [item.operation for item in events])
            (base / "status").rename(base / "status.hidden")
            events, retained = observer.poll()
            self.assertEqual(events, [])
            self.assertEqual(retained[0].start_time_ticks, processes[0].start_time_ticks)

    def test_process_observer_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = fake_proc(root)
            observer = ProcessObserver(td)
            events, processes = observer.poll()
            self.assertEqual([e.operation for e in events], ["process.start"])
            self.assertEqual(processes[0].pid, 120)
            self.assertTrue(sha256_executable(120, td, expected_start_time_ticks=900))
            self.assertEqual(sha256_executable(120, td, expected_start_time_ticks=901), "")
            self.assertTrue(process_identity_matches(processes[0], td))
            (base / "stat").write_text(stat_line(ticks=901))
            self.assertFalse(process_identity_matches(processes[0], td))
            # Restore the original identity before exercising credential-change detection.
            (base / "stat").write_text(stat_line(ticks=900))
            (base / "status").write_text("Uid:\t1000\t1001\nGid:\t1000\t1000\nCapEff:\t3\nNoNewPrivs:\t0\n")
            events, _ = observer.poll()
            self.assertIn("identity.change", [e.operation for e in events])
            self.assertIn("capability.change", [e.operation for e in events])
            (base / "stat").write_text(stat_line().replace(" S ", " T "))
            events, _ = observer.poll()
            self.assertIn("process.state", [e.operation for e in events])

    def test_store_query_and_safe_mode(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "events.sqlite3"
            with EventStore(db) as store:
                store.add_many([Event.now(pid=8, operation="process.start")])
                self.assertEqual(store.count(), 1)
                self.assertEqual(store.query(pid=8)[0].operation, "process.start")
                with self.assertRaises(ValueError):
                    store.query(pid=True)
                with self.assertRaises(ValueError):
                    store.query(limit=True)
                with self.assertRaises(ValueError):
                    store.query(operation="")
                self.assertEqual(store.status()["database_mode"], "0o600")
                with self.assertRaises(ValueError):
                    store.query(limit=0)

    def test_rotated_events_remain_queryable(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "events.sqlite3"
            payload = "x" * 12_000
            with EventStore(db, max_db_mb=1) as store:
                batch = [Event.now(pid=i + 1, operation="file.open",
                                   details={"payload": payload}) for i in range(100)]
                store.add_many(batch)
                self.assertTrue(list(Path(td).glob("events-*.sqlite3")))
                self.assertEqual(store.count(), 100)
                self.assertEqual(len(store.query(limit=100)), 100)
                self.assertEqual(len(store.query(pid=42)), 1)
                self.assertEqual(len(store.query(operation="file.open")), 100)
                self.assertTrue(store.verify()["ok"])
                self.assertGreaterEqual(store.status()["archive_count"], 1)
                backup_path = Path(td) / "events-backup.zip"
                backup = store.backup(backup_path)
                self.assertEqual(backup["event_count"], 100)
                self.assertEqual(backup["database_count"], 2)
                self.assertEqual(backup_path.stat().st_mode & 0o777, 0o600)
                with zipfile.ZipFile(backup_path) as archive:
                    manifest = json.loads(archive.read("manifest.json"))
                    self.assertEqual(manifest["format"], "rpo-sqlite-backup")
                    self.assertEqual(len(manifest["files"]), 2)
                    restored_events = 0
                    for item in manifest["files"]:
                        payload = archive.read(item["path"])
                        self.assertEqual(len(payload), item["size"])
                        self.assertEqual(hashlib.sha256(payload).hexdigest(), item["sha256"])
                        restored = Path(td) / Path(item["path"]).name
                        restored.write_bytes(payload)
                        connection = sqlite3.connect(restored)
                        try:
                            self.assertEqual(connection.execute("PRAGMA quick_check").fetchone()[0], "ok")
                            count = connection.execute("SELECT count(*) FROM events").fetchone()[0]
                            self.assertEqual(count, item["event_count"])
                            restored_events += count
                        finally:
                            connection.close()
                    self.assertEqual(restored_events, manifest["event_count"])
                store.close()
                store.close()
                with self.assertRaises(RuntimeError):
                    store.__enter__()
                with self.assertRaises(RuntimeError):
                    store.count()

    def test_network_observer_validates_cache_limit(self):
        with self.assertRaises(ValueError):
            NetworkObserver(max_seen=0)
        with self.assertRaises(ValueError):
            NetworkObserver(max_seen=True)

    def test_proc_net_parser_filters_bad_ports_and_states(self):
        header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
        good = "0: 0100007F:1234 08080808:0050 01 0:0 00:0 0 1000 0 12345"
        bad_state = "1: 0100007F:1234 08080808:0050 02 0:0 00:0 0 1000 0 12346"
        bad_port = "2: 0100007F:1234 08080808:0000 01 0:0 00:0 0 1000 0 12347"
        parsed = parse_proc_net("\n".join([header, good, bad_state, bad_port]), socket.AF_INET, "tcp")
        self.assertEqual(list(parsed), [12345])
        self.assertEqual(parsed[12345]["remote_port"], 80)

    def test_monitor_rejects_non_finite_timing(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                Monitor(None, interval=value, use_ebpf=False)
            with self.assertRaises(ValueError):
                Monitor(None, network_interval=value, use_ebpf=False)
        monitor = Monitor(None, use_ebpf=False)
        with self.assertRaises(ValueError):
            monitor.run(duration=float("nan"))

    def test_openat2_fchown_and_fchmodat2_are_traced(self):
        self.assertIn("if (id == __NR_openat2) bpf_probe_read_user_str", BPF_SOURCE)
        self.assertIn("if (id == __NR_fchown) return 1", BPF_SOURCE)
        self.assertIn("if (id == __NR_fchmodat2) return 1", BPF_SOURCE)
        self.assertEqual(SYSCALLS["x86_64"][93], "fchown")
        self.assertEqual(SYSCALLS["x86_64"][452], "fchmodat2")
        self.assertEqual(SYSCALLS["aarch64"][452], "fchmodat2")

    def test_open_identity_and_sandbox_syscall_coverage(self):
        required = {
            "open", "creat", "setuid", "setgid", "setreuid", "setregid", "setresuid",
            "setresgid", "setfsuid", "setfsgid", "setgroups", "prctl", "seccomp",
            "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",
            "chdir", "fchdir", "chroot",
        }
        self.assertTrue(required.issubset(set(SYSCALLS["x86_64"].values())))
        self.assertTrue((required - {"open", "creat"}).issubset(set(SYSCALLS["aarch64"].values())))
        self.assertIn("if (id == __NR_open)", BPF_SOURCE)
        self.assertIn("if (id == __NR_creat)", BPF_SOURCE)
        self.assertIn("if (id == __NR_landlock_restrict_self)", BPF_SOURCE)

    def test_open_and_creat_syscalls_produce_correct_flags(self):
        import os
        for syscall_id, syscall_name, expected in (
            (2, "open", os.O_RDWR | os.O_CLOEXEC),
            (85, "creat", os.O_WRONLY | os.O_CREAT | os.O_TRUNC),
        ):
            with self.subTest(name=syscall_name):
                captured = []
                collector = BCCCollector.__new__(BCCCollector)
                collector.names = SYSCALLS["x86_64"]
                collector.callback = lambda batch: captured.extend(batch)
                item = _Data()
                item.pid_tgid = 789 << 32
                item.ret = 0
                item.id = syscall_id
                item.path = b"/tmp/example"
                item.arg1 = expected
                collector._on_event(0, ctypes.pointer(item), ctypes.sizeof(_Data))
                self.assertEqual(captured[0].operation, "file.open")
                self.assertEqual(captured[0].details["flags"], expected)

    def test_process_tree_cli_json_output(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        output = io.StringIO()
        process = SimpleNamespace(pid=444, ppid=1, state="S", uid=1000, euid=1000,
            gid=1000, egid=1000, cap_eff=0, no_new_privs=False,
            executable="/usr/bin/demo", executable_sha256="", start_time_ticks=1)
        with patch("rpo.cli.list_processes", return_value=[process]), patch("sys.stdout", output):
            code = main(["tree", "444", "--json"])
        self.assertEqual(code, 0)
        tree = json.loads(output.getvalue())
        self.assertEqual(tree[0]["pid"], 444)
        self.assertEqual(tree[0]["children"], [])

    def test_ebpf_pointer_path_reads_use_pointer_member_syntax(self):
        self.assertNotIn("sizeof(e.path)", BPF_SOURCE)
        self.assertNotIn("sizeof(e.path2)", BPF_SOURCE)
        self.assertIn("sizeof(e->path)", BPF_SOURCE)
        self.assertIn("sizeof(e->path2)", BPF_SOURCE)

    def test_ebpf_large_record_uses_map_backed_scratch_not_stack_local(self):
        self.assertIn("BPF_PERCPU_ARRAY(scratch, struct entry_t, 1)", BPF_SOURCE)
        self.assertIn("struct entry_t *e = scratch.lookup(&zero)", BPF_SOURCE)
        self.assertIn("__builtin_memset(e, 0, sizeof(*e))", BPF_SOURCE)
        self.assertIn("inflight.update(&key, e)", BPF_SOURCE)
        self.assertNotIn("struct entry_t e = {}", BPF_SOURCE)
        self.assertIn("events.perf_submit(args, found, sizeof(*found))", BPF_SOURCE)

    def test_expanded_syscall_maps_and_perf_struct_layout(self):
        expected = {
            "unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat",
            "rmdir", "link", "linkat", "symlink", "symlinkat", "truncate", "ftruncate",
            "mknod", "mknodat", "setxattr", "mount", "umount2", "pivot_root", "setns",
            "unshare", "ptrace", "bpf", "init_module", "finit_module", "delete_module",
        }
        self.assertTrue(expected.issubset(set(SYSCALLS["x86_64"].values())))
        self.assertTrue(expected.intersection(set(SYSCALLS["aarch64"].values())))
        self.assertIn("char path2[256]", BPF_SOURCE)
        self.assertIn("if (id == __NR_renameat2)", BPF_SOURCE)
        self.assertIn("if (id == __NR_mount)", BPF_SOURCE)
        self.assertEqual(ctypes.sizeof(_Data), 576)

    def test_perf_event_decodes_two_path_rename(self):
        events = []
        collector = BCCCollector.__new__(BCCCollector)
        collector.names = SYSCALLS["x86_64"]
        collector.callback = lambda batch: events.extend(batch)
        item = _Data()
        item.pid_tgid = 123 << 32
        item.uid = 1000
        item.ret = 0
        item.id = 82
        item.path = b"/var/lib/source"
        item.path2 = b"/var/lib/destination"
        collector._on_event(0, ctypes.pointer(item), ctypes.sizeof(_Data))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].operation, "file.rename")
        self.assertEqual(events[0].resource, "/var/lib/source")
        self.assertEqual(events[0].details["secondary_path"], "/var/lib/destination")

    def test_perf_event_mount_uses_target_as_resource(self):
        events = []
        collector = BCCCollector.__new__(BCCCollector)
        collector.names = SYSCALLS["x86_64"]
        collector.callback = lambda batch: events.extend(batch)
        item = _Data()
        item.pid_tgid = 456 << 32
        item.ret = 0
        item.id = 165
        item.path = b"/dev/loop0"
        item.path2 = b"/mnt/data"
        collector._on_event(0, ctypes.pointer(item), ctypes.sizeof(_Data))
        self.assertEqual(events[0].operation, "mount.change")
        self.assertEqual(events[0].resource, "/mnt/data")

    def test_runtime_ebpf_failure_keeps_procfs_running(self):
        class BrokenCollector:
            def run(self):
                raise RuntimeError("simulated perf buffer failure")
            def stop(self):
                pass
        monitor = Monitor(None, use_ebpf=False)
        monitor.ebpf = BrokenCollector()
        monitor._run_ebpf()
        self.assertTrue(monitor._ebpf_runtime_failed)
        self.assertFalse(monitor.stop_event.is_set())
        self.assertIn("runtime failure", monitor.ebpf_error)


    def test_since_accepts_trailing_whitespace(self):
        import time
        before = time.time_ns()
        parsed = _since("1h ")
        after = time.time_ns()
        self.assertGreaterEqual(parsed, before - 3_600_000_000_000)
        self.assertLessEqual(parsed, after - 3_600_000_000_000 + 2_000_000)

    def test_tracepoint_probe_tolerates_permission_errors(self):
        from unittest.mock import patch
        with patch("builtins.open", side_effect=PermissionError("restricted sysfs")):
            self.assertFalse(_tracepoint_available())

    def test_doctor_reports_prerequisites_and_capability_bits(self):
        import sys
        from unittest.mock import patch
        output = io.StringIO()
        with patch("sys.stdout", output):
            code = main(["doctor", "--json"])
        self.assertIn(code, (0, 1))
        report = json.loads(output.getvalue())
        self.assertIn("bcc_import_error", report)
        self.assertIn("cap_bpf_effective", report)
        self.assertIn("cap_perfmon_effective", report)
        self.assertIn("ebpf_prerequisites_present", report)

    def test_duration_rejects_nan_infinity_and_empty(self):
        for value in ("nans", "infs", "", "   ", "1e999s"):
            with self.assertRaises(Exception):
                _duration(value)

    def test_process_path_resources_are_redacted_before_storage(self):
        import os
        from unittest.mock import patch

        class CaptureStore:
            def __init__(self):
                self.events = []
            def add_many(self, events):
                self.events.extend(events)

        with tempfile.TemporaryDirectory() as home:
            store = CaptureStore()
            monitor = Monitor(store, use_ebpf=False, use_network=False)
            events = [
                Event.now(pid=2, operation="process.exec",
                          executable=f"{home}/bin/demo", resource=f"{home}/bin/demo"),
                Event.now(pid=2, operation="identity.change",
                          executable=f"{home}/bin/demo", resource=f"{home}/bin/demo"),
                Event.now(pid=2, operation="capability.change",
                          executable=f"{home}/bin/demo", resource=f"{home}/bin/demo"),
                Event.now(pid=2, operation="file.rename", executable=f"{home}/bin/demo",
                          resource=f"{home}/old", details={"secondary_path":f"{home}/new"}),
            ]
            with patch.dict(os.environ, {"HOME": home}):
                monitor._write_events(events)
            self.assertEqual(len(store.events), 4)
            for stored in store.events:
                self.assertEqual(stored.resource, "~/[redacted]")
                self.assertEqual(stored.executable, "~/[redacted]")

    def test_private_writer_refuses_hardlinks(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "source.txt"
            source.write_text("preserve")
            target = Path(td) / "linked.txt"
            target.hardlink_to(source)
            with self.assertRaises(PermissionError):
                _write_private(target, "replace")
            self.assertEqual(source.read_text(), "preserve")

    def test_private_writer_atomically_replaces_owner_file(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "output.json"
            target.write_text("old")
            _write_private(target, "new")
            self.assertEqual(target.read_text(), "new")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_private_writer_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "source"
            target = Path(td) / "link"
            source.write_text("keep")
            target.symlink_to(source)
            with self.assertRaises(ValueError):
                _write_private(target, "replace")
            self.assertEqual(source.read_text(), "keep")

    def test_private_writer_refuses_directory(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "directory"
            target.mkdir()
            with self.assertRaises(PermissionError):
                _write_private(target, "replace")

    def test_failed_file_open_is_not_reported_as_access(self):
        event = Event.now(pid=9, operation="file.open", resource="/etc/shadow",
                          result="error:-13", details={"flags":0})
        manifest = {"version":1, "application":{},
                    "declared_permissions":{"files":{"read":["/usr/share/*"]}}}
        self.assertEqual(compare_manifest([event], manifest)["finding_count"], 0)

    def test_policy_only_allowlists_successful_syscalls_and_skips_unknown_openat2_modes(self):
        events = [
            Event.now(pid=18, operation="syscall", result="success",
                      details={"syscall":"openat"}),
            Event.now(pid=18, operation="syscall", result="error:-1",
                      details={"syscall":"mount"}),
            Event.now(pid=18, operation="file.open", result="success", resource="/opt/demo",
                      details={"syscall":"openat2", "flags":None}),
        ]
        policy = generate_policy(events, pid=18)
        allow = policy["seccomp_suggestion"]["syscalls"][0]["names"]
        self.assertEqual(allow, ["openat", "openat2"])
        self.assertEqual(policy["manifest_template"]["observed_permissions"]["syscalls"],
                         ["mount", "openat", "openat2"])
        self.assertEqual(policy["manifest_template"]["observed_permissions"]["file_access"], [])

    def test_fd_only_mutations_are_marked_unresolved_not_path_violations(self):
        events = [
            Event.now(pid=1, operation="file.truncate", resource="fd:7", result="success"),
            Event.now(pid=1, operation="file.chmod", resource="fd:8", result="success"),
        ]
        manifest = {"version":1,"application":{},
                    "declared_permissions":{"files":{
                        "write":["/var/lib/*"], "metadata":["/etc/*"]}}}
        report = compare_manifest(events, manifest)
        self.assertEqual([item["kind"] for item in report["findings"]],
                         ["unresolved_file_write_target", "unresolved_file_metadata_target"])
        self.assertNotIn("undeclared_file_write", [item["kind"] for item in report["findings"]])
        self.assertNotIn("undeclared_file_metadata_change", [item["kind"] for item in report["findings"]])

    def test_open_read_write_modes_require_both_manifest_permissions(self):
        import os
        item = Event.now(pid=34, operation="file.open", resource="/shared/state.db",
                         result="success", details={"flags": os.O_RDWR})
        manifest = {"version":1,"application":{},
                    "declared_permissions":{"files":{
                        "read":["/shared/*"], "write":["/other/*"]}}}
        report = compare_manifest([item], manifest)
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(report["findings"][0]["kind"], "undeclared_file_write")

    def test_open_create_flag_requires_write_permission_even_with_read_only_mode(self):
        import os
        item = Event.now(pid=35, operation="file.open", resource="/tmp/new.db",
                         result="success", details={"flags": os.O_RDONLY | os.O_CREAT})
        manifest = {"version":1,"application":{},
                    "declared_permissions":{"files":{
                        "read":["/tmp/*"], "write":["/var/lib/*"]}}}
        report = compare_manifest([item], manifest)
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(report["findings"][0]["kind"], "undeclared_file_write")

    def test_landlock_suggestion_preserves_read_write_open_modes(self):
        import os
        item = Event.now(pid=36, operation="file.open", resource="/shared/state.db",
                         result="success", details={"flags": os.O_RDWR})
        result = generate_policy([item], pid=36)
        self.assertEqual(result["landlock_suggestion"]["rules"],
                         [{"path":"/shared/state.db","access":["read_file","write_file"]}])

    def test_security_signals_require_successful_high_impact_operations(self):
        events = [
            Event.now(pid=1, operation="kernel.module", result="success", details={"syscall":"init_module"}),
            Event.now(pid=2, operation="kernel.bpf", result="success", details={"syscall":"bpf"}),
            Event.now(pid=3, operation="process.ptracing", result="success", details={"syscall":"ptrace"}),
            Event.now(pid=4, operation="mount.change", result="success", details={"syscall":"mount"}),
            Event.now(pid=5, operation="namespace.change", result="success", details={"syscall":"unshare"}),
            Event.now(pid=6, operation="capability.change", result="observed", details={"gained_bits":"0x2"}),
            Event.now(pid=7, operation="capability.change", result="observed", details={"gained_bits":"0x0"}),
            Event.now(pid=8, operation="kernel.module", result="error:-1", details={"syscall":"init_module"}),
            Event.now(pid=9, operation="file.xattr", result="success", details={"syscall":"setxattr"}),
            Event.now(pid=10, operation="identity.set", result="success", details={"syscall":"setresuid"}),
            Event.now(pid=11, operation="security.seccomp", result="success", details={"syscall":"seccomp"}),
            Event.now(pid=12, operation="security.landlock", result="success", details={"syscall":"landlock_restrict_self"}),
            Event.now(pid=13, operation="process.root.change", result="success", details={"syscall":"chroot"}),
        ]
        summary = summarize(events)
        self.assertEqual(len(summary["security_signals"]), 11)
        self.assertEqual(summary["security_signal_counts"]["critical"], 1)
        self.assertEqual(summary["security_signal_counts"]["high"], 7)
        self.assertEqual(summary["security_signal_counts"]["medium"], 3)
        timestamps = [item["timestamp_ns"] for item in summary["security_signals"]]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_analysis_and_review_policy(self):
        events = [
            Event.now(pid=8, executable="/usr/bin/demo", executable_sha256="digest",
                      operation="network.connect", resource="203.0.113.8:443",
                      collector="procfs-net", confidence="medium"),
            Event.now(pid=8, executable="/usr/bin/demo", executable_sha256="digest",
                      operation="syscall", collector="bcc-ebpf", confidence="high",
                      details={"syscall":"openat"}),
        ]
        summary = summarize(events)
        self.assertEqual(summary["event_count"], 2)
        manifest = {"version":1, "application":{"sha256":"digest"},
                    "declared_permissions":{"network":["127.0.0.1:*"],"syscalls":["read"],"capabilities":[]}}
        report = compare_manifest(events, manifest)
        self.assertGreater(report["finding_count"], 0)
        policy = generate_policy(events, pid=8)
        self.assertFalse(policy["observation"]["complete"])
        self.assertEqual(policy["observation"]["enforcement"], "disabled")


if __name__ == "__main__":
    unittest.main()
