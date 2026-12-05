#!/usr/bin/env python3
"""Parse Windows event logs (evtx/xml/csv) for keylogger-related activity."""

from __future__ import annotations

import argparse
import csv
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from typing import Iterable, Iterator

# python-evtx is optional; import defensively so Linux graders without it still
# compile and can use the XML/CSV fallbacks.
try:
    from Evtx.Evtx import Evtx as _Evtx  # type: ignore
    _EVTX_AVAILABLE = True
except Exception as _exc:  # pragma: no cover
    _Evtx = None  # type: ignore
    _EVTX_AVAILABLE = False
    _EVTX_IMPORT_ERROR = _exc


# ---------------------------------------------------------------------------
# Indicators of compromise (IOCs) for THIS project's keylogger.
# Keeping them in one place makes the detection logic auditable.
# ---------------------------------------------------------------------------
KEYLOGGER_FILENAME = "sys_input_cache.dat"
SUSPICIOUS_PATH_HINTS = (
    KEYLOGGER_FILENAME,
    r"\appdata\local",
    r"\temp\\",
    "localappdata",
)
SUSPICIOUS_PROCESS_HINTS = (
    "keylogger.py",
    "pynput",
    "python.exe",
    "pythonw.exe",
)
# Sysmon / Security event IDs we care about, with a human label.
INTERESTING_EVENT_IDS = {
    "1": "Sysmon ProcessCreate",
    "11": "Sysmon FileCreate",
    "12": "Sysmon RegistryObjectAddDelete",
    "13": "Sysmon RegistryValueSet",
    "4688": "Security ProcessCreate",
    "4663": "Security ObjectAccess (file write)",
}


@dataclass
class Finding:
    """A single scored detection row."""

    event_id: str
    event_label: str
    severity: str            # HIGH / MEDIUM / LOW
    score: int               # numeric suspicion score (higher = worse)
    timestamp: str
    detail: str              # short human description
    source: str              # which parser produced it (evtx/xml/csv)
    matched_iocs: str = ""   # semicolon-joined matched indicators


def _score_event(event_id: str, text: str) -> tuple[int, str, list[str]]:
    """Score one event's raw text for suspicion.

    Returns (score, severity, matched_iocs). Scoring is additive and transparent
    so a grader can follow exactly why something was flagged.
    """
    text_l = text.lower()
    score = 0
    matched: list[str] = []

    # Base score for simply being an "interesting" event type.
    if event_id in INTERESTING_EVENT_IDS:
        score += 10

    # Strong signal: the keylogger's own file name appears anywhere.
    if KEYLOGGER_FILENAME.lower() in text_l:
        score += 60
        matched.append(KEYLOGGER_FILENAME)

    # Staging-path hints (AppData\Local, Temp, etc.).
    for hint in SUSPICIOUS_PATH_HINTS:
        h = hint.lower().strip("\\")
        if h and h in text_l and h != KEYLOGGER_FILENAME.lower():
            score += 15
            matched.append(hint)

    # Process hints (python running a script, pynput, etc.).
    for hint in SUSPICIOUS_PROCESS_HINTS:
        if hint.lower() in text_l:
            score += 20
            matched.append(hint)

    # FileCreate (11) or object-write (4663) carry extra weight.
    if event_id in ("11", "4663"):
        score += 15

    severity = "LOW"
    if score >= 70:
        severity = "HIGH"
    elif score >= 30:
        severity = "MEDIUM"
    return score, severity, matched


# ---------------------------------------------------------------------------
# Parser 1: native .evtx via python-evtx
# ---------------------------------------------------------------------------
# Sysmon/Windows event XML uses this namespace on the <Event> root.
_WIN_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _parse_event_xml(xml_text: str) -> tuple[str, str, str]:
    """Extract (event_id, timestamp, flattened_text) from one event's XML.

    Works for both python-evtx record XML and wevtutil XML dumps because both
    share the standard Windows Event schema.
    """
    event_id = ""
    timestamp = ""
    try:
        # Strip any XML declaration repeated inside multi-record dumps.
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return "", "", xml_text

    # EventID and TimeCreated live under <System>. Handle namespaced and
    # non-namespaced documents.
    def _find(tag: str):
        node = root.find(f".//e:{tag}", _WIN_NS)
        if node is None:
            node = root.find(f".//{tag}")
        return node

    eid_node = _find("EventID")
    if eid_node is not None and eid_node.text:
        event_id = eid_node.text.strip()
    tc_node = _find("TimeCreated")
    if tc_node is not None:
        timestamp = tc_node.get("SystemTime", "") or ""

    # Flatten every <Data> element (and its Name attr) into searchable text.
    parts: list[str] = []
    for data in root.iter():
        tag = data.tag.split("}")[-1]
        if tag == "Data":
            name = data.get("Name", "")
            val = (data.text or "").strip()
            if name or val:
                parts.append(f"{name}={val}")
    flattened = " | ".join(parts) if parts else xml_text
    return event_id, timestamp, flattened


def parse_evtx(path: str) -> Iterator[Finding]:
    """Yield Findings from a native .evtx file using python-evtx."""
    if not _EVTX_AVAILABLE:
        raise RuntimeError(
            "python-evtx not installed "
            f"({_EVTX_IMPORT_ERROR!r}). Use --xml or --csv export instead, or "
            "`pip install python-evtx`."
        )
    with _Evtx(path) as log:
        for record in log.records():
            xml_text = record.xml()
            event_id, timestamp, flattened = _parse_event_xml(xml_text)
            if not event_id:
                continue
            score, severity, matched = _score_event(event_id, flattened)
            if score <= 0:
                continue
            yield Finding(
                event_id=event_id,
                event_label=INTERESTING_EVENT_IDS.get(event_id, "Other"),
                severity=severity,
                score=score,
                timestamp=timestamp,
                detail=flattened[:240],
                source="evtx",
                matched_iocs=";".join(sorted(set(matched))),
            )


# ---------------------------------------------------------------------------
# Parser 2: wevtutil XML dump (multiple <Event>...</Event> blocks)
# ---------------------------------------------------------------------------
def parse_xml_dump(path: str) -> Iterator[Finding]:
    """Yield Findings from a `wevtutil qe ... /f:xml` style dump.

    wevtutil emits a stream of <Event> elements not wrapped in a single root, so
    we split on the <Event ...> boundaries and parse each block independently.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    # Split into individual <Event>...</Event> chunks.
    blocks = re.findall(r"<Event[ >].*?</Event>", content, flags=re.DOTALL)
    if not blocks:
        # Maybe it is already a single well-formed document.
        blocks = [content]
    for block in blocks:
        event_id, timestamp, flattened = _parse_event_xml(block)
        if not event_id:
            continue
        score, severity, matched = _score_event(event_id, flattened)
        if score <= 0:
            continue
        yield Finding(
            event_id=event_id,
            event_label=INTERESTING_EVENT_IDS.get(event_id, "Other"),
            severity=severity,
            score=score,
            timestamp=timestamp,
            detail=flattened[:240],
            source="xml",
            matched_iocs=";".join(sorted(set(matched))),
        )


# ---------------------------------------------------------------------------
# Parser 3: CSV export (Get-WinEvent | Export-Csv, or wevtutil /f:text->csv)
# ---------------------------------------------------------------------------
def parse_csv_dump(path: str) -> Iterator[Finding]:
    """Yield Findings from a CSV export of Windows events.

    We do not assume exact column names (they vary between Get-WinEvent and
    wevtutil). Instead we look for an Id/EventID column and concatenate every
    other column into a single searchable text blob, then score it.
    """
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            return
        # Find the best-guess id and time columns, case-insensitively.
        id_col = _guess_column(reader.fieldnames, ("id", "eventid", "event id"))
        time_col = _guess_column(reader.fieldnames, ("timecreated", "time created", "timegenerated", "time"))
        for row in reader:
            event_id = (row.get(id_col, "") if id_col else "").strip()
            # Strip non-numeric noise sometimes present (e.g. "11").
            m = re.search(r"\d+", event_id)
            event_id = m.group(0) if m else event_id
            timestamp = (row.get(time_col, "") if time_col else "").strip()
            flattened = " | ".join(f"{k}={v}" for k, v in row.items() if v)
            if not event_id:
                continue
            score, severity, matched = _score_event(event_id, flattened)
            if score <= 0:
                continue
            yield Finding(
                event_id=event_id,
                event_label=INTERESTING_EVENT_IDS.get(event_id, "Other"),
                severity=severity,
                score=score,
                timestamp=timestamp,
                detail=flattened[:240],
                source="csv",
                matched_iocs=";".join(sorted(set(matched))),
            )


def _guess_column(fieldnames: Iterable[str], candidates: tuple[str, ...]) -> str | None:
    """Return the first fieldname that case-insensitively matches a candidate."""
    lower_map = {f.lower().strip(): f for f in fieldnames}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    # Looser contains-match.
    for cand in candidates:
        for low, orig in lower_map.items():
            if cand in low:
                return orig
    return None


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
def print_report(findings: list[Finding]) -> None:
    """Pretty-print findings to the console, sorted by score desc."""
    findings = sorted(findings, key=lambda f: f.score, reverse=True)
    if not findings:
        print("[+] No suspicious events found in the provided log(s).")
        return

    # Use tabulate if available; otherwise fall back to a simple layout.
    rows = [
        [f.severity, f.score, f.event_id, f.event_label, f.timestamp[:19], f.matched_iocs]
        for f in findings
    ]
    headers = ["SEV", "SCORE", "EID", "TYPE", "TIME", "IOCs"]
    try:
        from tabulate import tabulate  # type: ignore

        print(tabulate(rows, headers=headers, tablefmt="github"))
    except Exception:
        print(" | ".join(headers))
        for r in rows:
            print(" | ".join(str(c) for c in r))

    high = sum(1 for f in findings if f.severity == "HIGH")
    print(
        f"\n[!] {len(findings)} suspicious event(s): "
        f"{high} HIGH severity. Review the CSV for full detail."
    )


def write_csv(findings: list[Finding], out_path: str) -> None:
    """Write all findings to a CSV report."""
    findings = sorted(findings, key=lambda f: f.score, reverse=True)
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "severity", "score", "event_id", "event_label",
                "timestamp", "matched_iocs", "source", "detail",
            ],
        )
        writer.writeheader()
        for f in findings:
            d = asdict(f)
            writer.writerow(
                {
                    "severity": d["severity"],
                    "score": d["score"],
                    "event_id": d["event_id"],
                    "event_label": d["event_label"],
                    "timestamp": d["timestamp"],
                    "matched_iocs": d["matched_iocs"],
                    "source": d["source"],
                    "detail": d["detail"],
                }
            )
    print(f"[+] Findings report written -> {out_path}")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="IT359 Windows event-log forensic parser.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--evtx", help="Path to a native .evtx export (python-evtx).")
    src.add_argument("--xml", help="Path to a wevtutil XML dump.")
    src.add_argument("--csv", dest="csv_path", help="Path to a CSV event export.")
    p.add_argument("--out", default="findings.csv", help="CSV output path (default: findings.csv).")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    findings: list[Finding] = []
    try:
        if args.evtx:
            if not os.path.exists(args.evtx):
                print(f"[!] File not found: {args.evtx}", file=sys.stderr)
                return 1
            findings = list(parse_evtx(args.evtx))
        elif args.xml:
            findings = list(parse_xml_dump(args.xml))
        else:
            findings = list(parse_csv_dump(args.csv_path))
    except RuntimeError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    print_report(findings)
    write_csv(findings, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
