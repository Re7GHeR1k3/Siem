# Enterprise SOAR Engine & Threat Correlation Center

An advanced, asynchronous Security Orchestration, Automation, and Response (SOAR) and SIEM correlation platform built natively in Python. The system processes high-velocity, heterogeneous infrastructure logs, evaluates multi-stage attacks using a stateful pattern engine, maps risks to the **MITRE ATT&CK** matrix, and triggers automated defensive playbooks.

## Key Architecture & Features
1. **Multi-Threaded Ingestion Pipeline:** Implements a decoupled producer/consumer architecture via a thread-safe `queue.Queue`.
2. **Stateful Event Correlation:** Tracks security events across sliding temporal windows using memory pools (`defaultdict`, `deque`). Detects sequential dependencies (e.g., `Host Compromise`).
3. **Threat Intelligence Integration (IOC Enrichment):** Matches incoming event sources against local Indicators of Compromise (blacklisted nodes) to dynamically escalate alert rules.
4. **Automated Mitigation (SOAR Playbooks):** Features a programmatic active response engine that simulates host network isolation and automated firewall blocking.
5. **Data Retention & Integrity:** Integrates persistent SQL-based journaling via SQLite.
6. **Robust Test Coverage:** Contains explicit unit test suites (`test_engine.py`) ensuring zero regression.

## Execution
Ensure you have a Python 3.x environment. Execute the main application loop:
```bash
python3 main.py
python3 -m unittest test_engine.py