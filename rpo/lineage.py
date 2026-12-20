"""Bounded, deterministic process-tree construction."""
from __future__ import annotations
from typing import Iterable
from .model import redact_resource

def build_process_tree(processes: Iterable, *, root_pid: int | None = None, max_depth: int = 64, redact: bool = True):
    """Build a stable forest; represent orphans and cycles without recursion loops."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 256:
        raise ValueError("max_depth must be an integer between 1 and 256")
    if root_pid is not None and (isinstance(root_pid, bool) or not isinstance(root_pid, int) or root_pid <= 0):
        raise ValueError("root_pid must be a positive integer")
    by_pid = {}
    for process in processes:
        pid, ppid = getattr(process, "pid", None), getattr(process, "ppid", None)
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            continue
        if isinstance(ppid, bool) or not isinstance(ppid, int) or ppid < 0:
            continue
        old = by_pid.get(pid)
        if old is None or getattr(process, "start_time_ticks", 0) >= getattr(old, "start_time_ticks", 0):
            by_pid[pid] = process
    if root_pid is not None and root_pid not in by_pid:
        raise ValueError(f"PID {root_pid} is not present in the process snapshot")
    children = {pid: [] for pid in by_pid}
    roots = []
    for pid, process in by_pid.items():
        parent = process.ppid
        if parent in by_pid and parent != pid:
            children[parent].append(pid)
        else:
            roots.append(pid)
    for values in children.values():
        values.sort()
    roots.sort()
    def make_node(pid, depth, stack, visited):
        process = by_pid[pid]
        exe = str(getattr(process, "executable", "") or "")
        if redact and exe:
            exe = redact_resource(exe, path_hint=True)
        node = {
            "pid": pid, "ppid": int(process.ppid),
            "state": str(getattr(process, "state", "?")),
            "uid": int(getattr(process, "uid", -1)), "euid": int(getattr(process, "euid", -1)),
            "gid": int(getattr(process, "gid", -1)), "egid": int(getattr(process, "egid", -1)),
            "cap_eff": "0x%x" % int(getattr(process, "cap_eff", 0)),
            "no_new_privs": bool(getattr(process, "no_new_privs", False)),
            "executable": exe, "executable_sha256": str(getattr(process, "executable_sha256", "") or ""),
            "children": [], "cycle": process.ppid == pid, "truncated": False,
        }
        visited.add(pid)
        pending = []
        for child in children.get(pid, []):
            if child in stack or child in visited:
                node["cycle"] = True
            else:
                pending.append(child)
        if pending and depth + 1 >= max_depth:
            node["truncated"] = True
        else:
            for child in pending:
                node["children"].append(make_node(child, depth + 1, stack | {pid}, visited))
        return node
    if root_pid is not None:
        return make_node(root_pid, 0, set(), set())
    forest, visited = [], set()
    for pid in roots:
        if pid not in visited:
            forest.append(make_node(pid, 0, set(), visited))
    while len(visited) < len(by_pid):
        pid = min(set(by_pid) - visited)
        root = make_node(pid, 0, set(), visited)
        root["cycle"] = True
        forest.append(root)
    return forest

def render_process_tree(forest) -> str:
    """Render a stable ASCII process forest."""
    lines = []
    def visit(node, prefix="", last=True, root=False):
        connector = "" if root else ("`-- " if last else "|-- ")
        labels = []
        if node["cycle"]:
            labels.append("cycle")
        if node["truncated"]:
            labels.append("depth limit")
        suffix = " [" + " / ".join(labels) + "]" if labels else ""
        lines.append(prefix + connector + str(node["pid"]) + " " + (node["executable"] or "[unknown executable]") + suffix)
        child_prefix = prefix if root else prefix + ("    " if last else "|   ")
        for index, child in enumerate(node["children"]):
            visit(child, child_prefix, index == len(node["children"]) - 1)
    for index, node in enumerate(forest):
        visit(node, "", index == len(forest) - 1, root=True)
    return "\n".join(lines)
