"""Large deterministic regression suites for process lineage and permission matching."""
import unittest
from types import SimpleNamespace
from rpo.analysis import compare_manifest
from rpo.lineage import build_process_tree, render_process_tree
from rpo.model import Event

def proc(pid, ppid, **overrides):
    values = dict(pid=pid, ppid=ppid, state="S", start_time_ticks=1, uid=1000, euid=1000,
                  gid=1000, egid=1000, cap_eff=0, no_new_privs=False,
                  executable="/usr/bin/demo", executable_sha256="")
    values.update(overrides)
    return SimpleNamespace(**values)

class ProcessLineageTests(unittest.TestCase):
    def test_orphans_are_roots_and_children_are_sorted(self):
        processes = [proc(4, 2), proc(3, 2), proc(2, 9000), proc(1, 1)]
        forest = build_process_tree(processes)
        indexed = {node["pid"]: node for node in forest}
        self.assertEqual([node["pid"] for node in indexed[2]["children"]], [3, 4])
        self.assertIn(2, indexed)
        self.assertTrue(indexed[1]["cycle"])

    def test_parent_cycle_is_represented_without_recursion(self):
        forest = build_process_tree([proc(10, 11), proc(11, 10)])
        self.assertEqual(len(forest), 1)
        self.assertTrue(forest[0]["cycle"])
        self.assertTrue(forest[0]["children"][0]["cycle"])

    def test_self_parent_cycle_is_marked(self):
        forest = build_process_tree([proc(12, 12)])
        self.assertTrue(forest[0]["cycle"])

    def test_maximum_depth_marks_truncation(self):
        chain = [proc(100 + i, 99 + i) for i in range(8)]
        node = build_process_tree(chain, root_pid=100, max_depth=3)
        self.assertTrue(node["children"][0]["children"][0]["truncated"])

    def test_root_pid_selection_excludes_unrelated_roots(self):
        forest = build_process_tree([proc(1, 0), proc(2, 1), proc(20, 0), proc(21, 20)], root_pid=20)
        self.assertEqual(forest["pid"], 20)
        self.assertEqual(forest["children"][0]["pid"], 21)

    def test_missing_root_and_invalid_depth_rejected(self):
        with self.assertRaises(ValueError):
            build_process_tree([proc(1, 0)], root_pid=2)
        for depth in (0, -1, True, 1.5, 257):
            with self.subTest(depth=depth), self.assertRaises(ValueError):
                build_process_tree([], max_depth=depth)

    def test_duplicate_pid_keeps_newest_start_time(self):
        first = proc(50, 0, start_time_ticks=10, executable="/old")
        second = proc(50, 0, start_time_ticks=20, executable="/new")
        node = build_process_tree([first, second])[0]
        self.assertEqual(node["executable"], "/new")

    def test_text_renderer_shows_cycles_and_depth_marker(self):
        cycle = build_process_tree([proc(70, 71), proc(71, 70)])
        text = render_process_tree(cycle)
        self.assertIn("cycle", text)
        deep = build_process_tree([proc(80, 0), proc(81, 80)], max_depth=1)
        self.assertIn("depth limit", render_process_tree(deep))

    def test_redaction_is_applied_to_executables(self):
        node = build_process_tree([proc(90, 0, executable="relative/demo")])[0]
        self.assertEqual(node["executable"], "[relative-path-redacted]")
        raw = build_process_tree([proc(90, 0, executable="relative/demo")], redact=False)[0]
        self.assertEqual(raw["executable"], "relative/demo")

    def test_1000_independent_process_graphs(self):
        for index in range(1000):
            root = 100000 + index * 3
            graph = [proc(root, 1), proc(root + 1, root), proc(root + 2, root + 1)]
            tree = build_process_tree(graph, root_pid=root, max_depth=4)
            with self.subTest(index=index):
                self.assertEqual(tree["pid"], root)
                self.assertEqual(tree["children"][0]["pid"], root + 1)
                self.assertEqual(tree["children"][0]["children"][0]["pid"], root + 2)
                self.assertFalse(tree["truncated"])

class GeneratedPermissionScenarios(unittest.TestCase):
    def test_1000_successful_file_mutations_match_declared_write_scope(self):
        manifest = {"version": 1, "application": {}, "declared_permissions":
                    {"files": {"write": ["/var/lib/service/*"]}}}
        for index in range(1000):
            item = Event.now(pid=200000 + index, operation="file.unlink",
                             resource=f"/var/lib/service/cache-{index}.db", result="success")
            report = compare_manifest([item], manifest)
            with self.subTest(index=index):
                self.assertEqual(report["finding_count"], 0)
                self.assertEqual(report["compared_event_count"], 1)

    def test_1000_successful_file_mutations_outside_scope_are_flagged(self):
        manifest = {"version": 1, "application": {}, "declared_permissions":
                    {"files": {"write": ["/var/lib/service/*"]}}}
        for index in range(1000):
            item = Event.now(pid=300000 + index, operation="file.mkdir",
                             resource=f"/tmp/unexpected-{index}", result="success")
            report = compare_manifest([item], manifest)
            with self.subTest(index=index):
                self.assertEqual(report["finding_count"], 1)
                self.assertEqual(report["findings"][0]["kind"], "undeclared_file_write")

    def test_1000_network_destinations_match_wildcard_policy(self):
        manifest = {"version": 1, "application": {}, "declared_permissions":
                    {"network": ["192.0.2.*:*"]}}
        for index in range(1000):
            address = f"192.0.2.{index % 256}:{10000 + index}"
            item = Event.now(pid=400000 + index, operation="network.connect",
                             resource=address, result="established_or_connected")
            report = compare_manifest([item], manifest)
            with self.subTest(index=index):
                self.assertEqual(report["finding_count"], 0)

    def test_1000_syscall_names_match_wildcard_declaration(self):
        manifest = {"version": 1, "application": {}, "declared_permissions":
                    {"syscalls": ["syscall_*"]}}
        for index in range(1000):
            name = f"syscall_{index}"
            item = Event.now(pid=500000 + index, operation="syscall",
                             details={"syscall": name})
            report = compare_manifest([item], manifest)
            with self.subTest(index=index):
                self.assertEqual(report["finding_count"], 0)

if __name__ == "__main__":
    unittest.main()