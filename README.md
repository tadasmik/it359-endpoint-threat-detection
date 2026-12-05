# Endpoint Telemetry and ML Threat Detection (IT 359 Lab Project)

A detection pipeline I built for IT 359 (Tools and Techniques in Penetration Testing) in an
isolated Proxmox lab running Windows 11 and Kali Linux. A small consent-gated keystroke capture
tool generates endpoint telemetry, and the rest of the project focuses on finding that activity:
parsing Windows logs, inspecting running processes, capturing system baselines, and training two
machine learning models to flag anomalies.

For educational use only. Everything runs in a self-contained lab against systems the operator
owns or is authorized to test. The capture tool only runs behind an explicit `--i-am-authorized`
flag, and it is here just to produce the telemetry the detectors learn from.

## What it does

- Generates endpoint telemetry with a Python keystroke listener (pynput) as a controlled data source.
- Parses native Windows .evtx and Sysmon logs and inspects live process handles, loaded modules, and behavior.
- Captures before and after system metrics and diffs them to surface changes.
- Trains an IsolationForest for unsupervised anomaly detection and a RandomForest classifier on a labeled feature set.

## Layout

| Path | Purpose |
|------|---------|
| `offensive/keylogger.py` | Consent-gated keystroke capture used to generate lab telemetry |
| `defense/log_parser.py` | Parse Windows .evtx and Sysmon event logs |
| `defense/process_inspector.py` | Inspect process handles, modules, and behavior |
| `baseline/metrics_capture.py` | Capture system baseline metrics |
| `baseline/compare_metrics.py` | Diff before and after baselines |
| `ai/generate_dataset.py` | Build a labeled feature dataset |
| `ai/train_model.py` | Train the IsolationForest and RandomForest models |
| `ai/detect.py` | Score new samples against the trained models |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. Generate telemetry (lab-owned machine only, requires explicit authorization)
python offensive/keylogger.py --i-am-authorized

# 2. Parse logs and inspect processes
python defense/log_parser.py --evtx path\to\Sysmon.evtx
python defense/process_inspector.py

# 3. Build the dataset, train, and detect
python ai/generate_dataset.py
python ai/train_model.py
python ai/detect.py
```

## Tech

Python, pynput, psutil, python-evtx, scikit-learn (IsolationForest and RandomForest), pandas, numpy.

## License

MIT, see [LICENSE](LICENSE).
