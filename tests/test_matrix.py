"""Deterministic boundary and regression matrix for RPO's public primitives."""

import os
import socket
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from rpo.analysis import compare_manifest
from rpo.cli import _duration
from rpo.model import Event
from rpo.policy import generate_policy
from rpo.procfs import NetworkObserver, decode_proc_address, parse_proc_net, parse_stat


def stat_line(pid=42, comm="sample", ppid=1, ticks=900):
    fields = ["S", str(ppid)] + ["0"] * 17 + [str(ticks)]
    return f"{pid} ({comm}) " + " ".join(fields)


def event(**kwargs):
    return Event.now(pid=42, **kwargs)


def manifest(**permissions):
    defaults = {
        "files": {"read": [], "write": [], "metadata": []},
        "network": [],
        "capabilities": [],
        "syscalls": [],
    }
    defaults.update(permissions)
    return {"version": 1, "application": {}, "declared_permissions": defaults}


class EventBoundaryMatrix(unittest.TestCase):
    def test_invalid_event_field_matrix(self):
        cases = [
            ("timestamp_zero", {"timestamp_ns": 0}),
            ("timestamp_negative", {"timestamp_ns": -1}),
            ("timestamp_bool", {"timestamp_ns": True}),
            ("timestamp_float", {"timestamp_ns": 1.0}),
            ("timestamp_string", {"timestamp_ns": "1"}),
            ("timestamp_none", {"timestamp_ns": None}),
            ("pid_negative", {"pid": -1}),
            ("pid_bool", {"pid": True}),
            ("pid_float", {"pid": 1.5}),
            ("pid_string", {"pid": "42"}),
            ("pid_none", {"pid": None}),
            ("ppid_negative", {"ppid": -1}),
            ("ppid_bool", {"ppid": True}),
            ("ppid_float", {"ppid": 1.5}),
            ("ppid_string", {"ppid": "1"}),
            ("start_negative", {"start_time_ticks": -1}),
            ("start_bool", {"start_time_ticks": True}),
            ("start_float", {"start_time_ticks": 1.5}),
            ("start_string", {"start_time_ticks": "10"}),
            ("uid_negative", {"uid": -2}),
            ("uid_bool", {"uid": True}),
            ("uid_string", {"uid": "1000"}),
            ("uid_float", {"uid": 1000.5}),
            ("gid_negative", {"gid": -2}),
            ("gid_bool", {"gid": True}),
            ("gid_string", {"gid": "1000"}),
            ("gid_float", {"gid": 1000.5}),
            ("operation_empty", {"operation": ""}),
            ("operation_none", {"operation": None}),
            ("operation_number", {"operation": 7}),
            ("operation_too_long", {"operation": "x" * 129}),
            ("collector_empty", {"collector": ""}),
            ("collector_none", {"collector": None}),
            ("collector_list", {"collector": []}),
            ("collector_too_long", {"collector": "c" * 129}),
            ("confidence_unknown", {"confidence": "certain"}),
            ("confidence_none", {"confidence": None}),
            ("confidence_bool", {"confidence": True}),
            ("confidence_list", {"confidence": []}),
            ("details_none", {"details": None}),
            ("details_list", {"details": []}),
            ("details_string", {"details": "not-an-object"}),
            ("details_nan", {"details": {"n": float("nan")}}),
            ("details_positive_infinity", {"details": {"n": float("inf")}}),
            ("details_negative_infinity", {"details": {"n": float("-inf")}}),
            ("details_too_large", {"details": {"large": "x" * 17_000}}),
        ]
        for label, override in cases:
            values = {"timestamp_ns": 1, "pid": 42}
            values.update(override)
            with self.subTest(case=label), self.assertRaises(ValueError):
                Event(**values)

    def test_valid_event_roundtrip_matrix(self):
        cases = [
            {"pid": 0, "ppid": 0},
            {"pid": 1, "uid": 0, "gid": 0},
            {"pid": 2, "start_time_ticks": 1},
            {"pid": 3, "operation": "process.start"},
            {"pid": 4, "collector": "procfs-poll"},
            {"pid": 5, "confidence": "high"},
            {"pid": 6, "confidence": "medium"},
            {"pid": 7, "confidence": "low"},
            {"pid": 8, "details": {"nested": {"ok": True, "values": [1, 2, 3]}}},
            {"pid": 9, "resource": "/usr/bin/example"},
        ]
        for values in cases:
            created = Event.now(**values)
            restored = Event.from_mapping(created.to_dict())
            with self.subTest(pid=created.pid):
                self.assertEqual(restored.to_dict(), created.to_dict())

    def test_event_string_caps_are_enforced(self):
        created = Event.now(pid=10, executable="x" * 5000, resource="y" * 5000,
                            executable_sha256="z" * 200, pid_namespace="n" * 200,
                            result="r" * 200)
        self.assertEqual(len(created.executable), 4096)
        self.assertEqual(len(created.resource), 4096)
        self.assertEqual(len(created.executable_sha256), 128)
        self.assertEqual(len(created.pid_namespace), 128)
        self.assertEqual(len(created.result), 128)


class DurationBoundaryMatrix(unittest.TestCase):
    def test_valid_duration_units_and_decimals(self):
        cases = [
            ("1s", 1_000_000_000),
            ("2s", 2_000_000_000),
            ("0.5s", 500_000_000),
            ("1m", 60_000_000_000),
            ("1.5m", 90_000_000_000),
            ("1h", 3_600_000_000_000),
            ("2h", 7_200_000_000_000),
            ("1d", 86_400_000_000_000),
            ("0.25d", 21_600_000_000_000),
            ("30m", 1_800_000_000_000),
        ]
        for text, expected in cases:
            with self.subTest(duration=text):
                self.assertEqual(_duration(text), expected)

    def test_valid_iso_timestamp_matrix(self):
        expected = int(datetime(2026, 12, 20, 12, tzinfo=timezone.utc).timestamp() * 1e9)
        cases = [
            "2026-12-20T12:00:00Z",
            "2026-12-20T12:00:00+00:00",
            "2026-12-20T17:30:00+05:30",
            "2026-12-20T04:00:00-08:00",
            " 2026-12-20T12:00:00Z ",
        ]
        for value in cases:
            with self.subTest(timestamp=value):
                self.assertEqual(_duration(value), expected)

    def test_invalid_duration_matrix(self):
        cases = ["", " ", "0s", "-1s", "nan", "infs", "3w", "forever",
                 "1e999s", "99999d", "1ms", "s", "2026-99-99"]
        for value in cases:
            with self.subTest(duration=value), self.assertRaises(Exception):
                _duration(value)


class ProcfsParserMatrix(unittest.TestCase):
    def test_proc_stat_comm_and_identity_matrix(self):
        cases = [
            (42, "simple", 1, 900),
            (43, "comm with spaces", 2, 901),
            (44, "closing ) inside", 3, 902),
            (45, "many )) brackets ))", 4, 903),
            (46, "dots.dashes_underscores", 5, 904),
        ]
        for pid, comm, ppid, ticks in cases:
            parsed = parse_stat(stat_line(pid, comm, ppid, ticks))
            with self.subTest(pid=pid, comm=comm):
                self.assertEqual(parsed["pid"], pid)
                self.assertEqual(parsed["ppid"], ppid)
                self.assertEqual(parsed["start_time_ticks"], ticks)

    def test_malformed_proc_stat_matrix(self):
        cases = ["", "42", "42 sample S 1", "abc (bad) S 1", "42 (bad",
                 "42 (bad) X", "42 (bad) S -1 " + "0 " * 18]
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_stat(raw)

    def test_ipv4_address_matrix(self):
        self.assertEqual(decode_proc_address("7F000001", socket.AF_INET, byteorder="big"), "127.0.0.1")
        cases = [
            ("0100007F", "127.0.0.1"),
            ("08080808", "8.8.8.8"),
            ("0101A8C0", "192.168.1.1"),
            ("0100000A", "10.0.0.1"),
        ]
        for encoded, expected in cases:
            with self.subTest(encoded=encoded):
                self.assertEqual(decode_proc_address(encoded, socket.AF_INET), expected)

    def test_ipv6_address_matrix(self):
        self.assertEqual(decode_proc_address("00000000000000000000000000000001",
                                             socket.AF_INET6, byteorder="big"), "::1")
        cases = [
            ("00000000000000000000000001000000", "::1"),
            ("00000000000000000000000000000000", "::"),
            ("00000000000000000000000002000000", "::2"),
        ]
        for encoded, expected in cases:
            with self.subTest(encoded=encoded):
                self.assertEqual(decode_proc_address(encoded, socket.AF_INET6), expected)

    def test_invalid_address_encoding_matrix(self):
        cases = ["", "0", "abc", "0" * 30, "0" * 34, "z" * 32,
                 "0000000g", "0000000 ", None]
        for encoded in cases:
            with self.subTest(encoded=encoded), self.assertRaises(ValueError):
                decode_proc_address(encoded, socket.AF_INET)
        with self.assertRaises(ValueError):
            decode_proc_address("0" * 32, 9999)

    def test_proc_net_tcp_state_and_endpoint_matrix(self):
        header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
        lines = [
            "0: 0100007F:1234 08080808:0050 01 0:0 00:0 0 1000 0 111",
            "1: 0100007F:1234 01010101:0035 02 0:0 00:0 0 1000 0 222",
            "2: 0100007F:1234 01010101:01BB 06 0:0 00:0 0 1000 0 333",
            "3: 0100007F:1234 00000000:0000 01 0:0 00:0 0 1000 0 444",
        ]
        parsed = parse_proc_net("\n".join([header] + lines), socket.AF_INET, "tcp")
        self.assertEqual(set(parsed), {111})
        self.assertEqual(parsed[111]["remote_address"], "8.8.8.8")
        self.assertEqual(parsed[111]["remote_port"], 80)

    def test_proc_net_udp_and_invalid_transport_matrix(self):
        header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
        connected = "0: 0100007F:1234 08080808:0035 07 0:0 00:0 0 1000 0 555"
        wildcard = "1: 0100007F:1234 00000000:0000 07 0:0 00:0 0 1000 0 556"
        parsed = parse_proc_net("\n".join([header, connected, wildcard]), socket.AF_INET, "udp")
        self.assertEqual(set(parsed), {555})
        self.assertEqual(parsed[555]["transport"], "udp")
        for family, transport in ((socket.AF_INET, "icmp"), (999, "tcp"), (999, "udp")):
            with self.subTest(family=family, transport=transport), self.assertRaises(ValueError):
                parse_proc_net("", family, transport)


class ManifestComparisonMatrix(unittest.TestCase):
    def test_network_declaration_matrix(self):
        declarations = [
            (["127.0.0.1:*"], "127.0.0.1:443", 0),
            (["127.*:443"], "127.0.0.1:443", 0),
            (["127.0.0.1:80"], "127.0.0.1:443", 1),
            (["8.8.8.8:53"], "1.1.1.1:53", 1),
            ([], "1.1.1.1:53", 0),
        ]
        for patterns, resource, expected in declarations:
            item = event(operation="network.connect", resource=resource)
            result = compare_manifest([item], manifest(network=patterns))
            with self.subTest(patterns=patterns, resource=resource):
                self.assertEqual(result["finding_count"], expected)

    def test_file_access_declaration_matrix(self):
        read_flags = os.O_RDONLY
        write_flags = os.O_WRONLY
        cases = [
            ({"read": ["/etc/*"], "write": []}, "/etc/hosts", read_flags, 0),
            ({"read": ["/usr/share/*"], "write": []}, "/etc/hosts", read_flags, 1),
            ({"read": [], "write": ["/var/lib/*"]}, "/var/lib/app.db", write_flags, 0),
            ({"read": [], "write": ["/var/lib/*"]}, "/etc/config", write_flags, 1),
            ({"read": [], "write": []}, "/tmp/file", read_flags, 0),
        ]
        for files, resource, flags, expected in cases:
            item = event(operation="file.open", resource=resource, result="success",
                         details={"flags": flags})
            result = compare_manifest([item], manifest(files=files))
            with self.subTest(files=files, resource=resource):
                self.assertEqual(result["finding_count"], expected)

    def test_empty_capability_array_is_unspecified(self):
        item = event(operation="capability.change", details={"gained_bits": "0x1"})
        self.assertEqual(compare_manifest([item], manifest())["finding_count"], 0)

    def test_capability_declaration_glob_matrix(self):
        item = event(operation="capability.change", details={"gained_bits": "0x1"})
        cases = [(["CAP_CHOWN"], 0), (["CAP_*"], 0), (["CAP_NET_ADMIN"], 1)]
        for declared, expected in cases:
            with self.subTest(declared=declared):
                result = compare_manifest([item], manifest(capabilities=declared))
                self.assertEqual(result["finding_count"], expected)

    def test_open_path_flag_skips_file_check_but_keeps_syscall_check(self):
        flags = getattr(os, "O_PATH", 0)
        if not flags:
            self.skipTest("O_PATH is unavailable on this platform")
        item = event(operation="file.open", resource="/secret/path", result="success",
                     details={"flags": flags, "syscall": "openat"})
        result = compare_manifest([item], manifest(
            files={"read": ["/safe/*"], "write": []}, syscalls=["read"]))
        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(result["findings"][0]["kind"], "undeclared_syscall")

    def test_syscall_declaration_matrix(self):
        items = [
            event(operation="syscall", details={"syscall": "read"}),
            event(operation="syscall", details={"syscall": "mount"}),
        ]
        cases = [([], 0), (["read"], 1), (["*"], 0), (["read", "mount"], 0)]
        for declared, expected in cases:
            with self.subTest(declared=declared):
                result = compare_manifest(items, manifest(syscalls=declared))
                self.assertEqual(result["finding_count"], expected)

    def test_manifest_shape_rejection_matrix(self):
        cases = [
            None,
            [],
            {"application": []},
            {"application": {}, "declared_permissions": []},
            {"application": {}, "declared_permissions": {"files": []}},
            {"application": {}, "declared_permissions": {"network": "not-a-list"}},
            {"application": {}, "declared_permissions": {"capabilities": [1]}},
        ]
        for value in cases:
            with self.subTest(manifest=value), self.assertRaises(ValueError):
                compare_manifest([], value)


class PolicyMatrix(unittest.TestCase):
    def test_policy_allowlist_and_landlock_matrix(self):
        cases = [
            ("openat", "success", "/var/lib/app.db", os.O_WRONLY, "write_file"),
            ("openat", "success", "/etc/app.conf", os.O_RDONLY, "read_file"),
            ("openat", "error:-13", "/etc/secret", os.O_RDONLY, None),
            ("openat2", "success", "/opt/app", None, None),
            ("openat", "success", "[relative-path-redacted]", os.O_RDONLY, None),
        ]
        events = []
        for syscall, result, path, flags, _ in cases:
            events.append(event(operation="file.open", result=result, resource=path,
                                details={"syscall": syscall, "flags": flags}))
        policy = generate_policy(events, pid=42)
        rules = {item["path"]: item["access"] for item in policy["landlock_suggestion"]["rules"]}
        for syscall, result, path, flags, access in cases:
            with self.subTest(syscall=syscall, result=result, path=path):
                if access is None:
                    self.assertNotIn(path, rules)
                else:
                    self.assertIn(access, rules[path])

    def test_policy_successful_syscall_matrix(self):
        cases = [
            ("read", "success", True),
            ("write", "success", True),
            ("mount", "error:-1", False),
            ("openat", "error:-13", False),
            ("connect", "success", True),
        ]
        events = [event(operation="syscall", result=result, details={"syscall": name})
                  for name, result, _ in cases]
        allow = generate_policy(events, pid=42)["seccomp_suggestion"]["syscalls"][0]["names"]
        for name, result, should_allow in cases:
            with self.subTest(syscall=name, result=result):
                self.assertEqual(name in allow, should_allow)

    def test_policy_rejects_invalid_target_and_event_types(self):
        for pid in (0, -1, True, 1.5, "42"):
            with self.subTest(pid=pid), self.assertRaises(ValueError):
                generate_policy([], pid=pid)
        with self.assertRaises(TypeError):
            generate_policy([object()], pid=42)

    def test_policy_architecture_matrix(self):
        cases = [
            ("x86_64", "SCMP_ARCH_X86_64"),
            ("amd64", "SCMP_ARCH_X86_64"),
            ("aarch64", "SCMP_ARCH_AARCH64"),
            ("arm64", "SCMP_ARCH_AARCH64"),
            ("i386", "SCMP_ARCH_X86"),
            ("i686", "SCMP_ARCH_X86"),
            ("riscv64", "SCMP_ARCH_RISCV64"),
        ]
        for machine, expected in cases:
            with patch("rpo.policy.platform.machine", return_value=machine):
                policy = generate_policy([], pid=42)
            with self.subTest(machine=machine):
                self.assertEqual(policy["seccomp_suggestion"]["architectures"], [expected])

    def test_policy_unknown_architecture_is_not_guessed(self):
        with patch("rpo.policy.platform.machine", return_value="mystery-arch"):
            policy = generate_policy([], pid=42)
        self.assertEqual(policy["seccomp_suggestion"]["architectures"], [])
        self.assertFalse(policy["observation"]["complete"])
        self.assertEqual(policy["observation"]["enforcement"], "disabled")


class CacheBoundaryMatrix(unittest.TestCase):
    def test_network_cache_trims_oldest_entries_to_half_limit(self):
        observer = NetworkObserver(max_seen=10)
        for index in range(15):
            observer.seen[(index, 1, index, "127.0.0.1", 80)] = None
        observer.poll([])
        self.assertEqual(len(observer.seen), 5)
        self.assertEqual(list(observer.seen)[0][0], 10)

    def test_network_cache_validation_matrix(self):
        for value in (0, -1, True, 1.5, "10", None):
            with self.subTest(max_seen=value), self.assertRaises(ValueError):
                NetworkObserver(max_seen=value)


if __name__ == "__main__":
    unittest.main()
