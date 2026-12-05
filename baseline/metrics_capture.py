#!/usr/bin/env python3
"""Capture a process/file metrics snapshot to JSON."""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import platform
import sys
from typing import Any

try:
    import psutil  # type: ignore
    _PSUTIL_AVAILABLE = True
except Exception as _exc:  # pragma: no cover
    psutil = None  # type: ignore
    _PSUTIL_AVAILABLE = False
    _PSUTIL_IMPORT_ERROR = _exc


def _sha256(path: str, chunk: int = 65536) -> str:
    """Return the SHA-256 hex digest of a file, or '' on error.

    Hashing lets compare_metrics.py detect *modified* (not just new) files,
    e.g. the keylogger capture file growing between snapshots.
    """
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(chunk), b""):
                h.update(block)
        return h.hexdigest()
    except Exception:
        return ""


def _is_hidden(path: str) -> bool:
    """True if the file is hidden (Windows HIDDEN attr or POSIX dotfile)."""
    base = os.path.basename(path)
    if base.startswith("."):
        return True
    if os.name == "nt":
        try:
            import ctypes

            FILE_ATTRIBUTE_HIDDEN = 0x02
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))  # type: ignore[attr-defined]
            return attrs != -1 and bool(attrs & FILE_ATTRIBUTE_HIDDEN)
        except Exception:
            return False
    return False


def _expand(path: str) -> str:
    """Expand environment variables and ~ in a user-supplied path."""
    return os.path.expandvars(os.path.expanduser(path))


def _capture_processes() -> tuple[list[dict[str, Any]], set[str]]:
    """Return (process_list, module_path_set).

    Each process entry is a small dict; the module set aggregates every loaded
    module path seen (used to detect newly loaded hook DLLs).
    """
    procs: list[dict[str, Any]] = []
    modules: set[str] = set()
    if not _PSUTIL_AVAILABLE:
        return procs, modules
    for p in psutil.process_iter():
        try:
            d = p.as_dict(attrs=["pid", "name", "username", "cmdline"])
            procs.append(
                {
                    "pid": d.get("pid"),
                    "name": d.get("name") or "",
                    "username": d.get("username") or "",
                    "cmdline": " ".join(d.get("cmdline") or []),
                }
            )
            # Aggregate loaded modules where the OS/permissions allow it.
            try:
                for m in p.memory_maps():
                    mp = getattr(m, "path", "") or ""
                    if mp:
                        modules.add(mp)
            except Exception:
                pass
        except Exception:
            continue
    return procs, modules


def _count_open_handles() -> int:
    """Approximate the total number of open file handles across processes."""
    if not _PSUTIL_AVAILABLE:
        return -1
    total = 0
    for p in psutil.process_iter():
        try:
            # num_handles() is Windows-only; fall back to open_files()/num_fds().
            if hasattr(p, "num_handles"):
                total += p.num_handles()
            elif hasattr(p, "num_fds"):
                total += p.num_fds()
        except Exception:
            continue
    return total


def _capture_watched_files(watch_dirs: list[str]) -> dict[str, dict[str, Any]]:
    """Walk each watched dir and record every file (incl. hidden) with a hash."""
    results: dict[str, dict[str, Any]] = {}
    for raw in watch_dirs:
        d = _expand(raw)
        if not os.path.isdir(d):
            continue
        for root, _dirs, files in os.walk(d):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    st = os.stat(fpath)
                except Exception:
                    continue
                results[fpath] = {
                    "size": st.st_size,
                    "mtime": st.st_mtime,
                    "hidden": _is_hidden(fpath),
                    "sha256": _sha256(fpath),
                }
    return results


def capture(label: str, watch_dirs: list[str]) -> dict[str, Any]:
    """Build the full metrics snapshot dictionary."""
    procs, modules = _capture_processes()
    snapshot: dict[str, Any] = {
        "label": label,
        "captured_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "host": {
            "hostname": platform.node(),
            "os": platform.system(),
            "release": platform.release(),
        },
        "cpu_percent": (psutil.cpu_percent(interval=0.5) if _PSUTIL_AVAILABLE else None),
        "memory_percent": (psutil.virtual_memory().percent if _PSUTIL_AVAILABLE else None),
        "process_count": len(procs),
        "open_handles_total": _count_open_handles(),
        "processes": procs,
        "loaded_modules": sorted(modules),
        "watched_files": _capture_watched_files(watch_dirs),
        "psutil_available": _PSUTIL_AVAILABLE,
    }
    return snapshot


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="IT359 baseline metrics capture.")
    p.add_argument("--label", required=True, choices=["before", "after"],
                   help="Snapshot label: 'before' (clean) or 'after' (infected).")
    p.add_argument("--watch", action="append", default=[],
                   help="Directory to watch for file changes (repeatable).")
    p.add_argument("--out", default=None,
                   help="Output JSON path (default: <label>.json).")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if not _PSUTIL_AVAILABLE:
        print(f"[!] psutil unavailable ({_PSUTIL_IMPORT_ERROR!r}); "
              "process/module metrics will be limited.", file=sys.stderr)
    # Default watch dirs if none supplied: LOCALAPPDATA + temp.
    watch = list(args.watch)
    if not watch:
        la = os.environ.get("LOCALAPPDATA")
        if la:
            watch.append(la)
        watch.append(os.environ.get("TEMP") or "/tmp")

    snapshot = capture(args.label, watch)
    out = args.out or f"{args.label}.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(snapshot, fh, indent=2)
    print(f"[+] {args.label} snapshot written -> {out}")
    print(f"    processes={snapshot['process_count']} "
          f"handles={snapshot['open_handles_total']} "
          f"watched_files={len(snapshot['watched_files'])} "
          f"modules={len(snapshot['loaded_modules'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
