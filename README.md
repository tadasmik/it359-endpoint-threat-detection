# Endpoint Telemetry & ML-Based Threat Detection (IT 359 Lab Project)

An end-to-end detection pipeline built in an isolated Proxmox lab (Windows 11 + Kali Linux) for
IT 359 — Tools and Techniques in Penetration Testing. The project generates realistic endpoint
telemetry from a controlled, consent-gated keystroke-capture simulation, then focuses on the
**defensive** side: forensic log parsing, process/handle inspection, baseline metrics, and two
machine-learning models that flag anomalous behavior.

> Educational use only. Every component runs in a self-contained lab against systems the operator
> owns or is explicitly authorized to test. The capture tool is gated behind an explicit
> `--i-am-authorized` flag and is included only to produce the telemetry the detectors learn from.

## What it demonstrates

- **Telemetry generation** — a Python keystroke listener (pynput) used as a controlled data source.
- **Forensic analysis** — parse native Windows `.evtx`/Sysmon logs and inspect live process handles,
  loaded modules, and suspicious behavior.
- **Baselining** — capture before/after system metrics and diff them to surface deviations.
- **ML detection** — an IsolationForest for unsupervised anomaly detection and a RandomForest
  classifier trained on a labeled feature set.

## Layout

| Path | Purpose |
|------|---------|
| `offensive/keylogger.py` | Consent-gated keystroke capture used to generate lab telemetry |
| `defense/log_parser.py` | Parse Windows `.evtx` / Sysmon event logs |
| `defense/process_inspector.py` | Inspect process handles, modules, and behavior |
| `baseline/metrics_capture.py` | Capture system baseline metrics |
| `baseline/compare_metrics.py` | Diff before/after baselines |
| `ai/generate_dataset.py` | Build a labeled feature dataset |
| `ai/train_model.py` | Train IsolationForest + RandomForest models |
| `ai/detect.py` | Score new samples against the trained models |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. Generate telemetry (lab-owned machine only; requires explicit authorization)
python offensive/keylogger.py --i-am-authorized

# 2. Parse logs and inspect processes
python defense/log_parser.py --evtx path\to\Sysmon.evtx
python defense/process_inspector.py

# 3. Build dataset, train, and detect
python ai/generate_dataset.py
python ai/train_model.py
python ai/detect.py
```

## Tech

Python · pynput · psutil · python-evtx · scikit-learn (IsolationForest, RandomForest) · pandas · numpy

## License

MIT — see [LICENSE](LICENSE).
