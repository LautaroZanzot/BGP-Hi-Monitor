# BGP-Hi-Monitor

Modular Python CLI monitor for detecting BGP routing anomalies on public IP prefixes using **RIPEstat** data, **SQLite** state persistence, **SHA-256** fingerprint deduplication with configurable cooldowns, and structured **JSONL** alerting.

## Features

- **RIPEstat Collection (`RipestatCollector`)**: Queries announcement status and observed origin ASNs for each configured prefix, honoring `timeout_seconds` and `monitor` settings.
- **Rule-Based Evaluation (`evaluate_prefix`)**: Compares observed ASNs against `allowed_asns` per prefix and flags unauthorized origins (`UNEXPECTED_ORIGIN_ASN`).
- **SQLite State & Deduplication (`StateStore`)**: Tracks prefix status and alert history, suppressing duplicate notifications within a configurable cooldown window (`--cooldown-minutes`).
- **Structured JSONL Alerts (`JsonFileAlerter`)**: Emits machine-readable alert events with UTC timestamps, SHA-256 fingerprints, prefix details, allowed/observed ASNs, and finding metadata.
- **`--dry-run` Mode**: Evaluates prefixes and prints results to stdout without writing alerts or updating notification timestamps.

## Repository Structure

```text
BGP-Hi-Monitor/
├── config/
│   └── config.example.yaml      # Example monitor and prefix configuration
├── src/
│   └── bgp_monitor/
│       ├── alerters/
│       │   ├── __init__.py
│       │   └── json_alerter.py
│       ├── collectors/
│       │   ├── __init__.py
│       │   └── routing.py
│       ├── detector/
│       │   ├── __init__.py
│       │   └── rules.py
│       ├── storage/
│       │   ├── __init__.py
│       │   └── state.py
│       ├── __init__.py
│       ├── cli.py
│       └── config.py
├── .gitignore
├── README.md
└── requirements.txt

## Requirenebts & Installation

git clone [https://github.com/LautaroZanzot/BGP-Hi-Monitor.git](https://github.com/LautaroZanzot/BGP-Hi-Monitor.git)
cd BGP-Hi-Monitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt


UsageStandard CheckPowerShell$env:PYTHONPATH="src"
python -m bgp_monitor.cli check --config .\config\config.example.yaml --cooldown-minutes 60
Dry RunPowerShell$env:PYTHONPATH="src"
python -m bgp_monitor.cli check --config .\config\config.example.yaml --dry-run
CLI OptionsOptionDescriptionDefault-c, --configPath to the YAML configuration fileconfig/config.example.yaml--dbPath to the SQLite state databasedata/bgp_monitor.db--alerts-filePath to the JSONL alerts output filedata/alerts.jsonl--cooldown-minutesDeduplication cooldown window in minutes60--dry-runEvaluate without writing alerts or updating notification stateFalse

## Roadmap

Roadmap

    Automatic RESOLVED alert lifecycle in SQLite when a prefix returns to OK, plus optional close events.

    BaseAlerter interface to support additional output targets (webhooks, Slack/Discord, JSON stdout).

    Automated unit and integration tests with pytest.
