# Sigma Detection Pipeline

Detection-as-code for a Windows SOC. These are Sigma rules that are:

1. **Tested against real attack telemetry.** Each rule must fire on its attack recording and on nothing in the other recordings.
2. **Tuned with written-down false-positive cases.** Benign events that must *not* alert, and evasion variants that *must*.
3. **Converted automatically** to Splunk SPL and KQL (Microsoft Defender XDR / Sentinel). CI fails if the converted queries drift from the rules.

[![ci](https://github.com/Khanu123/sigma-detection-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/Khanu123/sigma-detection-pipeline/actions/workflows/ci.yml)

## Rules

| Rule | Level | ATT&CK | Fires on |
|---|---|---|---|
| [LSASS Dump via comsvcs.dll MiniDump](rules/proc_creation_win_rundll32_comsvcs_minidump.yml) | high | T1003.001, T1218.011 | case 01 |
| [LSASS Memory Read by Unusual Process](rules/proc_access_win_lsass_memory_read_unusual_process.yml) | high | T1003.001 | case 01 |
| [Run Key Set by PowerShell to Launch Hidden/Encoded PowerShell](rules/registry_set_win_runkey_powershell_encoded.yml) | high | T1547.001 | case 02 |
| [Large Base64 Payload Written to the Registry](rules/registry_set_win_base64_payload_in_registry.yml) | medium | T1112, T1027.011 | case 02 |
| [Scheduled Task Created on a Remote Host](rules/proc_creation_win_schtasks_remote_create.yml) | medium | T1053.005 | case 03 |
| [Scheduled Task Under \Microsoft\Windows\ Authored by a User](rules/win_security_scheduled_task_masquerading_microsoft_path.yml) | high | T1036.004, T1053.005 | case 03 |
| [Windows Event Log Service Disabled via Registry](rules/registry_set_win_eventlog_service_disabled.yml) | critical | T1562.002 | case 04 |
| [EventLog Service Start Type Changed (4657)](rules/win_security_eventlog_service_start_modified.yml) | critical | T1562.002 | case 04 |
| [Security Audit Log Cleared](rules/win_security_audit_log_cleared.yml) | high | T1070.001 | case 01 (lab setup, documented) |

Converted queries and the per-schema coverage are listed in **[docs/coverage.md](docs/coverage.md)**. The cases are the investigations in [threat-hunting-case-files](https://github.com/Khanu123/threat-hunting-case-files).

## How the testing works

```
rules/*.yml ──► pySigma + Sysmon/Windows logsource pipelines ──► detections/engine.py
                                                                      │
          data/*.zip (OTRF recordings, 5,754 real events) ───────────┤──► tests/expectations.yml (exact match counts)
          tests/samples.jsonl (benign + evasion variants) ────────────┘──► tests/test_rules.py
rules/*.yml ──► Splunk / Kusto backends ──► output/splunk/*.spl, output/kql/*.kql, docs/coverage.md
```

- **`detections/engine.py`** evaluates a parsed Sigma rule against a JSON event. pySigma does the parsing and adds the right `EventID`/`Channel` for each log category, so a `process_creation` rule only ever looks at Sysmon 1. [`tests/test_engine.py`](tests/test_engine.py) checks that the evaluator follows Sigma semantics: case-insensitive matching, `|all`, `1 of filter_*`, regex, missing fields.
- **`tests/expectations.yml`** sets the exact number of events each rule must match in each recording. Everything not listed must be zero. With 9 rules × 4 recordings, that's 36 checks against real Windows noise.
- **`tests/samples.jsonl`** contains the tuning cases, each with a reason. For example:
  - OneDrive writing its own Run key → must **not** fire
  - `schtasks /create ... /sc daily` → must **not** fire (`/sc` must not be mistaken for `/s`)
  - Defender's `MsMpEng.exe` reading LSASS → must **not** fire
  - renamed `rundll32` caught through `OriginalFileName` → **must** fire
  - `schtasks -create ... -s host` dash syntax → **must** fire
- **Rule quality checks**: every rule needs a UUID, an ATT&CK technique tag, false positives, references, and a file name that follows the SigmaHQ convention.

## Run it

```bash
pip install -e ".[dev]"
pytest -v                                          # 67 tests
python -m detections.convert                       # regenerate SPL/KQL + docs/coverage.md
python -m detections.scan data/case02_runkey_empire.zip   # run all rules over a log file
```

Sample scan output:

```
657 events, 9 rules, 2 alerts

[HIGH    ] Run Key Set by PowerShell to Launch Hidden or Encoded PowerShell
           host=WORKSTATION5.mordor.local time=2020-07-22 04:19:04.118
           HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater
```

## Adding a rule

1. Write `rules/<category>_win_<what>.yml`.
2. Add its expected counts to `tests/expectations.yml`. Add a recording to `data/` if none of the current ones contain the behaviour.
3. Add at least one benign sample and one evasion variant to `tests/samples.jsonl`.
4. Run `python -m detections.convert` and `pytest`.

## Honest scope

- The SPL and KQL are produced by the official pySigma backends. They have **not** been run in a live Splunk or Sentinel tenant. The rule *logic* is what's tested, against real events.
- Two rules have **no KQL output**, and [docs/coverage.md](docs/coverage.md) says why: Defender XDR has no Sysmon-style process-access table, and the Sentinel `SecurityEvent` mapping has no `TaskName`/`TaskContent` fields. I chose to say so rather than emit a query that would silently match nothing. Hand-written KQL for the 4698 case is in the [case 03 report](https://github.com/Khanu123/threat-hunting-case-files/blob/main/cases/03-remote-scheduled-task/report.md).
- pySigma packages are pinned to versions that work together (pySigma 1.5 + Kusto backend 1.0.1). Newer Splunk backends need pySigma 2.

## Credit

Test data: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT, [`data/OTRF-LICENSE`](data/OTRF-LICENSE)). Built on [pySigma](https://github.com/SigmaHQ/pySigma) and the [Sigma](https://github.com/SigmaHQ/sigma) rule format. Rules and code © Umar Khan, MIT licence.
