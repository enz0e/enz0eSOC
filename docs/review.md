# Release review

The submitted archive held 13 Python modules with 1,539 source lines. Ten matched the previously tested workspace copies byte for byte. The archive also supplied monitor.py, cadence.py and alert_analyzer.py. No embedded home addresses, access keys or private log payloads were found in the reviewed release sources. This is a scoped review, not a guarantee.

## Changes from the submitted archive

* dashboard.py checks the existing review key's permissions, symlink status and minimum length at startup. Existing 27-character review keys remain compatible. The dashboard identifies this build as 1.0.0-rc1.
* monitor.py drains complete batches from an old descriptor after detecting file replacement. Data written after that drain, or while the process is stopped, can still be lost.
* The other eleven modules are unchanged. No original installation files, live databases, unit overrides or keys are included.

## Verification and limits

Run sh tests/run.sh with Linux and Python 3.11+. Tests exercise synthetic inputs and mock model output, authentication, redaction, retention, case grouping, dashboard interval selection, retry behavior and command-line previews. They do not reproduce the actual GPU, live capture, systemd runtime or browser layout. Unit files are new user-service examples.

* Thirty-day charts use stored EVE activity and hashes. Identical event lines in an hour can collapse into one match. Stored rule labels reflect the latest name. The index updates while the dashboard runs.
* Hourly scans and rule reviews still use the supplied EVE file. Rotations can leave too little data for comparisons. Persistent timers do not replay every missed hour.
* The baseline compares a completed hour against up to 48 earlier hours. The 55-minute rule estimates log availability. It cannot verify capture completeness.
* Grouping is intentionally narrow. It checks eight specific stream signatures on TCP/53. A group does not confirm a shared cause.
* The monitor's reference interval of 298.912 seconds was measured in one lab. Adjust it before treating deviations as meaningful elsewhere.
* AI reports can be inaccurate. Cached case reviews are keyed by a local case or group ID. Keep reports paired with their original database when restoring backups. Case and report storage have no automatic retention limit.
* The example screenshots show historical lab observations from earlier dashboard versions. No public page queries a private service.
