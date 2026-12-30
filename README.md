  <h1>BGP-Hi-Monitor</h1>

  <p>
    Modular Python CLI monitor for detecting BGP routing anomalies on public IP prefixes using
    <strong>RIPEstat</strong> data, <strong>SQLite</strong> state persistence,
    <strong>SHA-256</strong> fingerprint deduplication with configurable cooldowns, and structured
    <strong>JSONL</strong> alerting.
  </p>

  <h2>Features</h2>
  <ul>
    <li><strong>RIPEstat Collection (<code>RipestatCollector</code>)</strong>: Queries announcement status and observed origin ASNs for each configured prefix, honoring <code>timeout_seconds</code> and <code>monitor</code> settings.</li>
    <li><strong>Rule-Based Evaluation (<code>evaluate_prefix</code>)</strong>: Compares observed ASNs against <code>allowed_asns</code> per prefix and flags unauthorized origins (<code>UNEXPECTED_ORIGIN_ASN</code>).</li>
    <li><strong>SQLite State &amp; Deduplication (<code>StateStore</code>)</strong>: Tracks prefix status and alert history, suppressing duplicate notifications within a configurable cooldown window (<code>--cooldown-minutes</code>).</li>
    <li><strong>Structured JSONL Alerts (<code>JsonFileAlerter</code>)</strong>: Emits machine-readable alert events with UTC timestamps, SHA-256 fingerprints, prefix details, allowed/observed ASNs, and finding metadata.</li>
    <li><strong><code>--dry-run</code> Mode</strong>: Evaluates prefixes and prints results to stdout without writing alerts or updating notification timestamps.</li>
  </ul>

  <h2>Repository Structure</h2>
  <pre><code>BGP-Hi-Monitor/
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
└── requirements.txt</code></pre>

  <h2>Requirements &amp; Installation</h2>
  <ul>
    <li>Python 3.10+</li>
    <li>Dependencies listed in <code>requirements.txt</code> (<code>requests</code>, <code>pyyaml</code>)</li>
  </ul>

  <pre><code>git clone https://github.com/LautaroZanzot/BGP-Hi-Monitor.git
cd BGP-Hi-Monitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt</code></pre>

  <h2>Usage</h2>

  <h3>Standard Check</h3>
  <pre><code>$env:PYTHONPATH="src"
python -m bgp_monitor.cli check --config .\config\config.example.yaml --cooldown-minutes 60</code></pre>

  <h3>Dry Run</h3>
  <pre><code>$env:PYTHONPATH="src"
python -m bgp_monitor.cli check --config .\config\config.example.yaml --dry-run</code></pre>

  <h3>CLI Options</h3>
  <table>
    <thead>
      <tr>
        <th>Option</th>
        <th>Description</th>
        <th>Default</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><code>-c</code>, <code>--config</code></td>
        <td>Path to the YAML configuration file</td>
        <td><code>config/config.example.yaml</code></td>
      </tr>
      <tr>
        <td><code>--db</code></td>
        <td>Path to the SQLite state database</td>
        <td><code>data/bgp_monitor.db</code></td>
      </tr>
      <tr>
        <td><code>--alerts-file</code></td>
        <td>Path to the JSONL alerts output file</td>
        <td><code>data/alerts.jsonl</code></td>
      </tr>
      <tr>
        <td><code>--cooldown-minutes</code></td>
        <td>Deduplication cooldown window in minutes</td>
        <td><code>60</code></td>
      </tr>
      <tr>
        <td><code>--dry-run</code></td>
        <td>Evaluate without writing alerts or updating notification state</td>
        <td><code>False</code></td>
      </tr>
    </tbody>
  </table>

  <h2>Roadmap</h2>
  <ul>
    <li>Automatic <code>RESOLVED</code> alert lifecycle in SQLite when a prefix returns to <code>OK</code>, plus optional close events.</li>
    <li><code>BaseAlerter</code> interface to support additional output targets (webhooks, Slack/Discord, JSON stdout).</li>
    <li>Automated unit and integration tests with <code>pytest</code>.</li>
  </ul>
</body>
</html>
