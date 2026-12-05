#!/usr/bin/env python3
"""Score running processes for keylogger-like behavior using psutil."""

from __future__ import annotations

import argparse
import csv
import os
import sys
from dataclasses import dataclass, field

# psutil is cross-platform but some per-process calls require privileges; we
# import defensively and guard every access.
try:
    import psutil  # type: ignore
    _PSUTIL_AVAILABLE = True
except Exception as _exc:  # pragma: no cover
    psutil = None  # type: ignore
    _PSUTIL_AVAILABLE = False
    _PSUTIL_IMPORT_ERROR = _exc


# IOCs shared conceptually with log_parser.py.
KEYLOGGER_FILENAME = "sys_input_cache.dat"
HOOK_MODULE_HINTS = ("pynput", "keyboard", "pyhook", "user32.dll")
SUSPICIOUS_SCRIPT_HINTS = ("keylogger.py", "pynput")
STAGING_DIR_HINTS = ("appdata\\local", "appdata/local", "\\temp\\", "/tmp/", "localappdata")
PY_INTERPRETERS = ("python.exe", "pythonw.exe", "python3", "python")


@dataclass
class ProcFinding:
    """Scored inspection result for one process."""

    pid: int
    name: str
    username: str
    score: int
    severity: str
    cmdline: str
    reasons: list[str] = field(default_factory=list)
    suspicious_files: list[str] = field(default_factory=list)
    suspicious_modules: list[str] = field(default_factory=list)
    connections: int = 0


def _safe(call, default):
    """Invoke a psutil accessor, swallowing permission/kernel races."""
    try:
        return call()
    except Exception:
        return default


def _inspect_process(proc) -> ProcFinding:
    """Score a single psutil.Process object."""
    info = _safe(lambda: proc.as_dict(attrs=["pid", "name", "username", "cmdline"]), {})
    pid = info.get("pid", -1)
    name = (info.get("name") or "").strip()
    username = info.get("username") or ""
    cmdline_list = info.get("cmdline") or []
    cmdline = " ".join(cmdline_list)
    cmdline_l = cmdline.lower()
    name_l = name.lower()

    score = 0
    reasons: list[str] = []
    suspicious_files: list[str] = []
    suspicious_modules: list[str] = []

    # 1) Interpreter running a suspicious script.
    is_py = any(name_l == p or name_l.endswith(p) for p in PY_INTERPRETERS) or \
        any(p in cmdline_l for p in ("python", "python3"))
    if is_py:
        for hint in SUSPICIOUS_SCRIPT_HINTS:
            if hint in cmdline_l:
                score += 45
                reasons.append(f"interpreter running '{hint}'")
        # A python process with NO visible script arg can be a hidden payload.
        if not any(a.endswith(".py") for a in cmdline_list) and len(cmdline_list) <= 1 and name_l.startswith("python"):
            score += 10
            reasons.append("python process with no visible script argument")

    # 2) Loaded modules / memory maps (keyboard-hook libraries).
    maps = _safe(lambda: proc.memory_maps(), [])
    for m in maps or []:
        path = (getattr(m, "path", "") or "").lower()
        for hint in HOOK_MODULE_HINTS:
            if hint in path:
                score += 25
                suspicious_modules.append(path)
                reasons.append(f"loaded hook-related module '{hint}'")

    # 3) Open files -> hidden file / keylogger file / staging dir.
    ofiles = _safe(lambda: proc.open_files(), [])
    for f in ofiles or []:
        fpath = (getattr(f, "path", "") or "")
        fpath_l = fpath.lower()
        if KEYLOGGER_FILENAME.lower() in fpath_l:
            score += 60
            suspicious_files.append(fpath)
            reasons.append("holds the keylogger capture file")
        else:
            for hint in STAGING_DIR_HINTS:
                if hint in fpath_l:
                    score += 10
                    suspicious_files.append(fpath)
                    reasons.append(f"writes into staging dir ({hint})")
                    break
            # Hidden-file check (POSIX dotfile or Windows hidden attr).
            if _is_hidden(fpath):
                score += 15
                suspicious_files.append(fpath)
                reasons.append("holds a HIDDEN file")

    # 4) Network connections (context for possible exfiltration).
    # net_connections() is the modern API; fall back to connections() on older
    # psutil builds. Both require privileges on some platforms.
    _conn_call = getattr(proc, "net_connections", None) or proc.connections
    conns = _safe(lambda: _conn_call(kind="inet"), [])
    n_conns = len(conns or [])
    if is_py and n_conns > 0:
        score += 5
        reasons.append(f"python process with {n_conns} network connection(s)")

    severity = "LOW"
    if score >= 60:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"

    return ProcFinding(
        pid=pid,
        name=name,
        username=username,
        score=score,
        severity=severity,
        cmdline=cmdline[:200],
        reasons=sorted(set(reasons)),
        suspicious_files=sorted(set(suspicious_files)),
        suspicious_modules=sorted(set(suspicious_modules)),
        connections=n_conns,
    )


def _is_hidden(path: str) -> bool:
    """Return True if ``path`` is hidden (Windows attr or POSIX dotfile)."""
    base = os.path.basename(path)
    if base.startswith("."):
        return True
    if os.name == "nt":
        try:
            import ctypes

            FILE_ATTRIBUTE_HIDDEN = 0x02
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))  # type: ignore[attr-defined]
            if attrs != -1 and (attrs & FILE_ATTRIBUTE_HIDDEN):
                return True
        except Exception:
            return False
    return False


def scan(min_score: int = 1) -> list[ProcFinding]:
    """Scan all processes and return findings with score >= ``min_score``."""
    if not _PSUTIL_AVAILABLE:
        raise RuntimeError(
            f"psutil not installed ({_PSUTIL_IMPORT_ERROR!r}). `pip install psutil`."
        )
    findings: list[ProcFinding] = []
    for proc in psutil.process_iter():
        try:
            f = _inspect_process(proc)
        except Exception:
            continue
        if f.score >= min_score:
            findings.append(f)
    return sorted(findings, key=lambda f: f.score, reverse=True)


def print_report(findings: list[ProcFinding]) -> None:
    """Print a scored suspicion report to the console."""
    if not findings:
        print("[+] No suspicious processes found.")
        return
    rows = [
        [f.severity, f.score, f.pid, f.name, f.connections, "; ".join(f.reasons)[:80]]
        for f in findings
    ]
    headers = ["SEV", "SCORE", "PID", "NAME", "NET", "REASONS"]
    try:
        from tabulate import tabulate  # type: ignore

        print(tabulate(rows, headers=headers, tablefmt="github"))
    except Exception:
        print(" | ".join(headers))
        for r in rows:
            print(" | ".join(str(c) for c in r))

    for f in findings:
        if f.severity in ("HIGH", "MEDIUM"):
            print(f"\n[{f.severity}] PID {f.pid} ({f.name}) score={f.score}")
            print(f"    cmd: {f.cmdline}")
            for r in f.reasons:
                print(f"    - {r}")
            for sf in f.suspicious_files:
                print(f"    file: {sf}")
            for sm in f.suspicious_modules:
                print(f"    module: {sm}")


def write_csv(findings: list[ProcFinding], out_path: str) -> None:
    """Write a CSV suspicion report."""
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["severity", "score", "pid", "name", "username",
                    "connections", "reasons", "suspicious_files",
                    "suspicious_modules", "cmdline"])
        for f in findings:
            w.writerow([
                f.severity, f.score, f.pid, f.name, f.username, f.connections,
                " ; ".join(f.reasons), " ; ".join(f.suspicious_files),
                " ; ".join(f.suspicious_modules), f.cmdline,
            ])
    print(f"[+] Process report written -> {out_path}")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="IT359 live process inspector (psutil).")
    p.add_argument("--min-score", type=int, default=1,
                   help="Only report processes scoring >= this (default: 1).")
    p.add_argument("--out", default=None, help="Optional CSV output path.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        findings = scan(min_score=args.min_score)
    except RuntimeError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    print_report(findings)
    if args.out:
        write_csv(findings, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
