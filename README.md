# enz0eSOC

A single-user security dashboard for a Suricata home lab. It turns EVE records into hourly comparisons, links related TCP cases and offers local model suggestions alongside the evidence.

**1.0.0-rc1** · Python 3.11+ · Linux · SQLite · Optional Ollama

[Setup](docs/setup.md) · [Case studies](docs/investigations.md) · [Security](SECURITY.md) · [Live portfolio](https://enz0e.github.io/enz0eSOC/) · [Release notes](CHANGELOG.md)

## Earlier experiments

[Interactive SSH benchmark](https://enz0e.github.io/enz0eSOC/benchmark.html) · [Benchmark notes](BENCHMARK.md) · [ENZ-001 investigation](ENZ-001.md)

Use the current modules under `src/` for new installations. The original root-level scripts remain available for the earlier experiments.

## From alert to analyst decision

One lab hour produced 30 TCP stream matches across eight rules. The same two endpoints appeared in all seven flows. The dashboard linked the cases into one review group while retaining the eight original records. No alert supplied a DNS application label, so the application remains unverified.

![Group evidence with baseline counts and an unverified AI assessment](docs/group-review.webp)

## Architecture

```mermaid
flowchart TD
  E[Suricata EVE file] --> M[Incremental monitor]
  E --> B[Hourly baseline scan]
  E --> H[Chart index]
  M --> C[(Monitor counts)]
  B --> D[(Cases and groups)]
  H --> T[(30-day history)]
  E --> A[Selected rule summaries]
  D --> Q[Case review queue]
  Q --> L[Local Ollama]
  A --> L
  L --> R[Private JSON reports]
  R --> UI[Loopback dashboard]
  C --> UI
  T --> UI
  D --> UI
  UI -->|Analyst decisions| D
```

The dashboard reads local data and records keyed analyst decisions. Investigation suggestions cannot change case status. The monitor and chart index use separate checkpoints. Historical charts can retain hours that are no longer available to the baseline scanner.

## Run the synthetic tests

From the repository root on Linux with Python 3.11+ and the America/Chicago timezone installed, run the following command. No third-party Python packages, live EVE data or model downloads are needed.

```sh
sh tests/run.sh
```

## Tools

| Module | Responsibility |
|---|---|
| monitor.py | Incremental EVE counting, timing exceptions and checkpoints |
| investigator.py | Per-rule routes and query names with per-run aliases |
| cadence.py, correlator.py | Interval statistics and descriptive timing overlap |
| baseline.py, incident_manager.py | Compare a completed hour, store flagged cases and record decisions |
| consolidate.py | Preview related TCP/53 cases using endpoints, flows and timing |
| classifier.py, alert_analyzer.py | Rule context and optional model review |
| ai_triage.py, case_ai.py | Scheduled rule and investigation review queues |
| soc_history.py, dashboard.py | Retained charts, case pages, sign-in and host metrics |

## Scope

This is a personal lab project. The 48-hour baseline is a heuristic, coverage is estimated from minutes with records, and a match may describe ordinary activity. The dashboard does not block traffic or change Suricata rules. See the [release review](docs/review.md) for test scope and unresolved limitations.
