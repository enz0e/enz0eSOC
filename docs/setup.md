# Local installation

These instructions describe a fresh Linux account. Existing deployments with system-wide services should keep their existing units and avoid installing duplicate user timers.

1. Place the repository at ~/enz0eSOC and use a non-root account with read access to /var/log/suricata/eve.json. Confirm the access remains available after log rotation. The code expects Python 3.11 or later, Linux /proc, SQLite, and the America/Chicago timezone database. Host information uses systemctl and optionally nvidia-smi.
2. Initialize local data. The first monitor run reads the current log. Run it once without --follow before the first dashboard start.

```bash
cd ~/enz0eSOC
umask 077
python3 --version
test -r /var/log/suricata/eve.json
sh tests/run.sh
python3 src/monitor.py
python3 src/monitor.py --status
python3 src/incident_manager.py list
python3 src/dashboard.py
```

3. In a second terminal on the server, read the generated keys privately. Store them separately in a password manager. Never paste them into a public report.

```bash
cat ~/.local/share/enz0eSOC/dashboard.key
cat ~/.local/share/enz0eSOC/review.key
```

4. On the server open http://127.0.0.1:8765 or run the following on a trusted client, replacing user and server with your SSH destination. Open the same loopback URL on that client while SSH stays connected.

```bash
ssh -N -L 127.0.0.1:8765:127.0.0.1:8765 user@server
```

Sign in with dashboard.key. A case status change also requires review.key and a note. Sign out after use. Stop the foreground dashboard with Ctrl+C before starting a service.

## Collect and investigate

```bash
python3 src/monitor.py --follow
```

In another shell, try these commands. The last command creates local case records if enough data exists.

```bash
cd ~/enz0eSOC
LOG=/var/log/suricata/eve.json
python3 src/investigator.py --sid 2200000 < "$LOG"
python3 src/cadence.py < "$LOG"
python3 src/correlator.py < "$LOG"
python3 src/baseline.py < "$LOG"
python3 src/incident_manager.py scan < "$LOG"
```

A scan needs at least 55 active minutes in the selected completed hour and at least 24 usable prior hours in the 48-hour window. Insufficient coverage exits without creating new cases. Use --hour with an ISO timestamp including a UTC offset for a historical scan. Cases retain the original evidence on repeated scans.

## Optional local model

The AI modules expect Ollama at 127.0.0.1:11434 and qwen3.5:9b installed locally. Model setup is separate. Preview the numeric evidence before running inference.

```bash
python3 src/case_ai.py
python3 src/case_ai.py --run --limit 1
```

The scheduled AI example uses example.invalid as an inert placeholder. Only substitute a domain you actually observed in your own Prowlarr logs, and only in a private copy. A matching string provides context, not process attribution. A scheduled batch handles up to three pending investigation reports plus selected rule reviews. A failed request can delay later items. Review output for errors before acting.

## Optional systemd user services

Stop foreground instances first. These examples assume /usr/bin/python3 meets the version requirement and the user manager can access the log. User services may stop at logout depending on host settings. Existing system services are independent.

```bash
mkdir -p ~/.config/systemd/user
cp systemd/enz0esoc-* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now enz0esoc-monitor.service enz0esoc-dashboard.service enz0esoc-incidents.timer
systemctl --user list-timers --all
```

After validating Ollama locally, optionally enable enz0esoc-ai.timer with systemctl --user enable --now. Incident scans run hourly at minute 05. The example AI timer runs at 00:10, 06:10, 12:10 and 18:10 server time. Use journalctl --user -u enz0esoc-incidents.service to check a scan. Stop and disable only units you installed with systemctl --user disable --now followed by their names. Preserve the private data directory when upgrading.
