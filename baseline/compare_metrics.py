#!/usr/bin/env python3
"""Compare two metrics snapshots and flag changes/IOCs."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

KEYLOGGER_FILENAME = "sys_input_cache.dat"


def _load(path: str) -> dict[str, Any]:
    """Load a snapshot JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _proc_key(p: dict[str, Any]) -> str:
    """Stable identity for a process across snapshots (name + cmdline)."""
    return f"{p.get('name','')}|{p.get('cmdline','')}"


def diff_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compute a structured diff between two snapshots."""
    # --- processes --------------------------------------------------------
    before_procs = {_proc_key(p): p for p in before.get("processes", [])}
    after_procs = {_proc_key(p): p for p in after.get("processes", [])}
    new_procs = [after_procs[k] for k in after_procs.keys() - before_procs.keys()]
    ended_procs = [before_procs[k] for k in before_procs.keys() - after_procs.keys()]

    # --- modules ----------------------------------------------------------
    before_mods = set(before.get("loaded_modules", []))
    after_mods = set(after.get("loaded_modules", []))
    new_mods = sorted(after_mods - before_mods)

    # --- watched files ----------------------------------------------------
    bf = before.get("watched_files", {})
    af = after.get("watched_files", {})
    new_files = []
    modified_files = []
    deleted_files = []
    for path, meta in af.items():
        if path not in bf:
            new_files.append({"path": path, **meta})
        elif meta.get("sha256") != bf[path].get("sha256"):
            modified_files.append({
                "path": path,
                "old_sha256": bf[path].get("sha256"),
                "new_sha256": meta.get("sha256"),
                "old_size": bf[path].get("size"),
                "new_size": meta.get("size"),
                "hidden": meta.get("hidden"),
            })
    for path in bf.keys() - af.keys():
        deleted_files.append({"path": path, **bf[path]})

    # --- scalar deltas ----------------------------------------------------
    def _delta(key: str):
        a, b = after.get(key), before.get(key)
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return a - b
        return None

    # --- IOC highlights ---------------------------------------------------
    iocs: list[str] = []
    for f in new_files:
        if KEYLOGGER_FILENAME.lower() in f["path"].lower():
            iocs.append(f"NEW keylogger capture file: {f['path']}")
        elif f.get("hidden"):
            iocs.append(f"NEW hidden file: {f['path']}")
    for f in modified_files:
        if KEYLOGGER_FILENAME.lower() in f["path"].lower():
            iocs.append(f"MODIFIED keylogger capture file: {f['path']}")
    for p in new_procs:
        cl = (p.get("cmdline") or "").lower()
        if "keylogger" in cl or "pynput" in cl:
            iocs.append(f"NEW suspicious process: {p.get('name')} ({p.get('cmdline')})")
    for m in new_mods:
        if any(h in m.lower() for h in ("pynput", "keyboard", "pyhook")):
            iocs.append(f"NEW hook module loaded: {m}")

    return {
        "before_label": before.get("label"),
        "after_label": after.get("label"),
        "new_processes": new_procs,
        "ended_processes": ended_procs,
        "new_modules": new_mods,
        "new_files": new_files,
        "modified_files": modified_files,
        "deleted_files": deleted_files,
        "process_count_delta": _delta("process_count"),
        "handle_count_delta": _delta("open_handles_total"),
        "cpu_percent_delta": _delta("cpu_percent"),
        "memory_percent_delta": _delta("memory_percent"),
        "indicators_of_compromise": iocs,
    }


def print_diff(d: dict[str, Any]) -> None:
    """Human-readable console report of the diff."""
    print("=" * 72)
    print(f"  BEFORE/AFTER COMPARISON  ({d['before_label']} -> {d['after_label']})")
    print("=" * 72)
    print(f"  process count delta : {d['process_count_delta']}")
    print(f"  handle count delta  : {d['handle_count_delta']}")
    print(f"  cpu% delta          : {d['cpu_percent_delta']}")
    print(f"  memory% delta       : {d['memory_percent_delta']}")

    def _section(title: str, items: list, render) -> None:
        print(f"\n[{title}] ({len(items)})")
        for it in items[:50]:
            print(f"   - {render(it)}")

    _section("NEW PROCESSES", d["new_processes"],
             lambda p: f"{p.get('name')}  {p.get('cmdline')}")
    _section("NEW MODULES", d["new_modules"], lambda m: m)
    _section("NEW FILES", d["new_files"],
             lambda f: f"{f['path']}  (hidden={f.get('hidden')}, size={f.get('size')})")
    _section("MODIFIED FILES", d["modified_files"],
             lambda f: f"{f['path']}  ({f.get('old_size')}->{f.get('new_size')} bytes)")
    _section("DELETED FILES", d["deleted_files"], lambda f: f["path"])

    print("\n" + "!" * 72)
    if d["indicators_of_compromise"]:
        print("  INDICATORS OF COMPROMISE DETECTED:")
        for ioc in d["indicators_of_compromise"]:
            print(f"   [!] {ioc}")
    else:
        print("  No high-confidence indicators of compromise in this diff.")
    print("!" * 72)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="IT359 before/after metrics diff.")
    p.add_argument("before", help="Path to the 'before' snapshot JSON.")
    p.add_argument("after", help="Path to the 'after' snapshot JSON.")
    p.add_argument("--json", dest="json_out", default=None,
                   help="Optional path to also write the diff as JSON.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        before = _load(args.before)
        after = _load(args.after)
    except Exception as exc:
        print(f"[!] Could not load snapshots: {exc}", file=sys.stderr)
        return 1
    d = diff_snapshots(before, after)
    print_diff(d)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)
        print(f"\n[+] Diff written -> {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
