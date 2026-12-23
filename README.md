# Detection Engineering Pipeline

This repo is a write-up of a detection engineering lab I built on one Windows 11 machine. It contains Sigma rules, Splunk SPL alerts, Sysmon and Windows event logs, MITRE ATT&CK mappings, test records, a tuning log, evidence screenshots, and a Splunk dashboard.

I built ten detections (`DE-001` to `DE-010`). For each one I checked the available telemetry, wrote a Sigma rule and a Splunk alert, ran safe positive and negative tests, deployed the alert, fired it live, and checked the result in Triggered Alerts. When normal Windows activity caused false positives, I updated the rule and wrote down why. Learning notes and personal files stay outside this repo.

Author: Gayathri

---

## How the lab works

```
Windows 11 endpoint
  Sysmon v15.22 (SwiftOnSecurity baseline + ProcessAccess lsass include)
  Windows channels: Security, PowerShell/Operational, System, Defender/Operational
        |
        v
Splunk Enterprise 10.6 + Splunk_TA_windows 12.0.0
  index=main, sourcetype=XmlWinEventLog, source=XmlWinEventLog:<channel>
        |
        +--> 10 scheduled saved searches (every 15 min, last 15 min, throttle 60 min)
        |        DE-001 .. DE-010 -> Triggered Alerts / View Results
        |
        +--> "Detection Engineering Pipeline" dashboard
                 coverage matrix | scheduled alert health | triggered alerts | telemetry channels
```

- **Rules:** 12 Sigma YAML rules and 10 Splunk SPL searches in `rules/`.
- **Tests:** one test record per detection in `tests/`. Each record lists the commands, observed events, counts, screenshots and anything the test did not cover.
- **Tuning:** `docs/tuning-log.md` records every change made after testing, including the false positives found after deployment and the saved-search check on 2026-12-23.
- **Dashboard:** `dashboards/detection_engineering_pipeline.xml` (Splunk Classic Simple XML).
- **Evidence:** 27 screenshots in `docs/Screenshots/` covering ingestion, rule validation, alert fires and the dashboard.

---

## Lab environment

| Component | As-built lab |
|---|---|
| Endpoint | Windows 11 Home Single Language 26H2, build 26300 (one host) |
| SIEM | Splunk Enterprise 10.6.2.5 on the same host |
| Windows add-on | Splunk_TA_windows 12.0.0 |
| Endpoint telemetry | Sysmon64 v15.22 with a SwiftOnSecurity-derived config; ProcessAccess include rule added for `lsass.exe` |
| Windows channels | Security, System, Microsoft-Windows-Sysmon/Operational, Microsoft-Windows-PowerShell/Operational, Microsoft-Windows-Windows Defender/Operational |
| Index / sourcetype | `index=main`, `sourcetype=XmlWinEventLog` |
| Adversary emulation | Atomic Red Team, plus non-elevated manual equivalents when Defender blocked an atomic before execution |
| Forwarding | None in the lab; Splunk_TA_windows collects local event logs directly. See Production architecture below. |

Alert configuration used by all ten detections:

| Setting | Value |
|---|---|
| Alert type | Scheduled, cron `*/15 * * * *` |
| Time range | Last 15 minutes (`dispatch.earliest_time = -15m`, `dispatch.latest_time = now`) |
| Trigger | Number of Results > 0, Trigger Once (Digest) |
| Throttle | 60 minutes at alert level (`alert.suppress = 1`, `alert.suppress.period = 60m`) |
| Action | Add to Triggered Alerts (`alert.track = 1`) |
| Expiry | 365 days (`alert.expires = 365d`) |
| Severity | High = 4 (`DE-001`, `DE-006`, `DE-007`, `DE-008`, `DE-009`); Medium = default 3 (others) |

---

## Detection coverage

| ID | Technique | Tactic | Alert | Severity | Telemetry | Rules | Test |
|---|---|---|---|---|---|---|---|
| DE-001 | T1059.001 PowerShell | Execution | DE-001 PowerShell Encoded Command | High | Sysmon 1; PowerShell 4104 | `T1059.001_powershell_encoded_command` | [test](tests/T1059.001_powershell_encoded_command.md) |
| DE-002 | T1105 Ingress Tool Transfer | Command and Control | DE-002 Ingress Tool Transfer | Medium | Sysmon 1, 3, 11, 22 | `T1105_ingress_tool_transfer` | [test](tests/T1105_ingress_tool_transfer.md) |
| DE-003 | T1053.005 Scheduled Task | Persistence, Privilege Escalation | DE-003 Suspicious Scheduled Task Creation | Medium | Sysmon 1; Security 4698 | `T1053.005_suspicious_scheduled_task` | [test](tests/T1053.005_suspicious_scheduled_task.md) |
| DE-004 | T1547.001 Registry Run Keys | Persistence, Privilege Escalation | DE-004 Registry Run Key Persistence | Medium | Sysmon 13 | `T1547.001_registry_run_key` | [test](tests/T1547.001_registry_run_key.md) |
| DE-005 | T1218.011 Rundll32 | Defense Evasion | DE-005 Suspicious Rundll32 Execution | Medium | Sysmon 1 | `T1218.011_suspicious_rundll32` | [test](tests/T1218.011_suspicious_rundll32.md) |
| DE-006 | T1003.001 LSASS Memory | Credential Access | DE-006 LSASS Memory Access | High | Sysmon 10, 1 | `T1003.001_lsass_access` | [test](tests/T1003.001_lsass_access.md) |
| DE-007 | T1562.001 Impair Defenses | Defense Evasion | DE-007 Windows Defender Tampering | High | Sysmon 1; Defender 5007, 1116, 1117 | `T1562.001_defender_tamper_command.yml`, `T1562.001_defender_tamper_config.yml`, `T1562.001_defender_tamper.spl` | [test](tests/T1562.001_defender_tamper.md) |
| DE-008 | T1047 WMI | Execution | DE-008 Windows WMI Execution | High | Sysmon 1 | `T1047_wmi_execution` | [test](tests/T1047_wmi_execution.md) |
| DE-009 | T1486 Data Encrypted for Impact | Impact | DE-009 Ransomware File Encryption | High | Sysmon 11 | `T1486_ransomware_file_artifacts.yml`, `T1486_ransomware_encryption.spl` | [test](tests/T1486_ransomware_encryption.md) |
| DE-010 | T1021.001 Remote Desktop Protocol | Lateral Movement | DE-010 RDP Client Activity | Medium | Sysmon 1, 3 | `T1021.001_rdp_client.yml`, `T1021.001_rdp_network.yml`, `T1021.001_rdp_activity.spl` | [test](tests/T1021.001_rdp_activity.md) |

The Sigma file is `rules/sigma/<name>.yml` and the Splunk file is `rules/splunk/<name>.spl`. `DE-007` and `DE-010` use two Sigma rules because the two signals come from different log sources; one SPL alert combines them. `DE-003` and `DE-009` need extra Splunk logic (the Security 4698 XML branch and the 20-file threshold) that a single-log-source Sigma rule cannot express.

For the branch logic, output columns, tuning history and coverage limits, see [docs/detection-catalog.md](docs/detection-catalog.md).

---

## Validation results

| ID | Test | Result | Alert fire (IST) |
|---|---|---|---|
| DE-001 | Manual encoded command; negative `-Encoding`; Atomic T1059.001-15 `-E` abbreviation | Manual 1 row; negative 0; after prefix tune, manual + `-E` = 2 events | 2026-12-08 14:30:04, High |
| DE-002 | Atomic T1105-18 curl with a harmless URL; negative commands; bitsadmin manual | curl 4 rows (one per launch); negative 0; bitsadmin launch row only | 2026-12-15 12:45:59, Medium |
| DE-003 | Manual task `SOCLAB-T1053-manual`; negative task; Office Click-to-Run false-positive window | 2 rows (Sysmon 1 + Security 4698); negative 0 in rule; tuned Office window 0, historical positive 2 | 2026-12-16 21:02:47, Medium |
| DE-004 | Atomic T1547.001-9 (SystemBC) and -1 (`reg.exe` plain path); negative non-Run key | 2 rows, one per branch; negative 0; tuned Last 7 days = 3 rows, all 12/16 tests | 2026-12-16 23:15:36, Medium |
| DE-005 | Atomic T1218.011-10, -6 and -15 positive; -12 negative; -2 blocked by Defender | 3 positive rows (one per branch); negative 0; blocked case documented as prevention | 2026-12-17 19:17:40, Medium |
| DE-006 | `rundll32 comsvcs MiniDump`; Event ID 10 probe with LSA protection temporarily off; tuned allowlist | 3 tuned rows (2 `lsass-access` + 1 `dump-tooling`); live fire 2 rows | 2026-12-21 20:45:26, High |
| DE-007 | Exclusion script (Defender 5007), blocked `sc stop WinDefend` (1116/1117), live inline `Add-MpPreference` | 4 test rows out of 25,715 events; live fire 2 rows (`tamper-command` + `defender-config`) | 2026-12-21 23:00:05, High |
| DE-008 | Non-elevated `Invoke-CimMethod ... Win32_Process ... Create` (wmic.exe is not installed on 26H2) | 2 rows (`wmi-command` + `wmi-child`); first fire 1 row at window boundary, recheck produced both on every run | 2026-12-22 14:15:28, High |
| DE-009 | Safe 26-file simulation in `Downloads` (25 dummy `.akira` + `akira_readme.txt`, no real encryption) | 26 events -> 2 rows (`mass-ransom-extension` 25 files, `ransom-note` 1 file); alert View Results 2 rows | 2026-12-22 20:01:14, High |
| DE-010 | IPv6 loopback `mstsc /v:[::1]` with a local listener; RDP baseline over 7 days | Final SPL 4 rows (3 client, 1 network); live window 2 rows; baseline 0 | 2026-12-22 21:00:11, Medium |

The test records have the exact commands, observed events, notes for each finding, and screenshots. Screenshots are in [docs/Screenshots/](docs/Screenshots/); the dashboard is shown below.

![Detection Engineering Pipeline dashboard](docs/Screenshots/19-dashboard.png)

---

## Repository layout

```
.
|-- README.md
|-- dashboards/
|   `-- detection_engineering_pipeline.xml   Splunk Classic dashboard (3 rows, 5 panels)
|-- docs/
|   |-- deployment-guide.md                  Lab deployment, production UF architecture, alert standard
|   |-- detection-catalog.md                 DE-001..DE-010 catalog: branches, tests, tuning, limits
|   |-- spl-query-reference.md               Every SPL query with meaning and observed results
|   |-- tuning-log.md                        Chronological tuning decisions and lessons
|   `-- Screenshots/                         Evidence images (01..19c)
|-- rules/
|   |-- sigma/                               12 Sigma rules (portable detection logic)
|   `-- splunk/                              10 Splunk SPL saved-search queries
`-- tests/
    `-- T*.md                                 One validation record per detection
```

Key references:

- [Detection catalog](docs/detection-catalog.md)
- [SPL query reference](docs/spl-query-reference.md)
- [Deployment guide](docs/deployment-guide.md)
- [Tuning log](docs/tuning-log.md)
- [Dashboard definition](dashboards/detection_engineering_pipeline.xml)

---

## How I built each detection

I used the same steps for every detection:

1. **Pick the technique.** Choose an ATT&CK technique, look at how it shows up in Windows telemetry, and list the events needed.
2. **Check the telemetry first.** Make sure the channel and event exist before writing any logic. This is how I found the disabled 4698 audit policy (DE-003), the empty Sysmon `ProcessAccess` include section (DE-006) and the disabled Defender Operational input (DE-007).
3. **Write the Sigma rule.** Put the portable logic for one log source into the rule, with notes on false positives and coverage limits.
4. **Write the Splunk SPL.** Translate the logic to search-time SPL and add the correlation, multi-source branches, thresholds, output fields and tuning the alert needs.
5. **Test it safely.** Run a baseline over old logs, then a safe positive test and a negative test. If Defender blocks an Atomic, use a harmless manual equivalent or write down that prevention stopped it.
6. **Deploy the alert.** Apply the standard schedule, time range, trigger, throttle, expiry and severity, and share it in the app.
7. **Fire it live and take screenshots.** Run a small test in the middle of a scheduled window, check Triggered Alerts and View Results, and save the screenshot as evidence.
8. **Tune, document and commit.** Write down every false positive or logic change in the tuning log, update the test record, change both the Sigma rule and SPL when needed, update the live saved search, and commit the whole change together.

On 2026-12-23 I compared all ten live saved searches in Splunk with `rules/splunk/*.spl`. Five did not match: DE-001, DE-002 and DE-005 had older output columns, DE-004 was missing the 12/18 Package Cache fix (which let a false positive come back), and DE-003 needed the new Office Click-to-Run filter. I updated all ten and checked them again. The details are in [docs/tuning-log.md](docs/tuning-log.md).

---

## Problems I hit along the way

The full record is in [docs/tuning-log.md](docs/tuning-log.md). The main ones:

- **One log source was not enough.** `Add-MpPreference` inside a `.ps1` file does not show the command in Sysmon's command line, and `sc stop WinDefend` is blocked before a process is created. DE-007 uses Sysmon Event 1 plus Defender 5007/1116/1117 so the command, the config change and the blocked attempt are all recorded.
- **Event timing can make an alert look broken.** WMI child processes show up 1.3-1.6 s after the caller (DE-008), and a scheduled search can miss events that were just written until the hot bucket flushes (DE-007). I now run live tests in the middle of a window and check whether the event is searchable before changing the rule.
- **A single path token is not a good signal.** `\ProgramData\` in a `VC_redist` RunOnce value (DE-004) and a `\ProgramData\Microsoft\ClickToRun\` XML path in `schtasks /Create` (DE-003) both fired during normal software updates. I narrowed both filters but kept the branches that catch attacker use.
- **Alert settings are part of the rule.** A missing time range made DE-002, DE-003 and DE-005 re-fire on old events until I changed it to Last 15 minutes. Suppression is now 1 hour at alert level with Trigger Once (Digest).
- **Clean up after persistence tests.** An Atomic test left a Run key value behind (DE-004) that opened a console window at every logon until I removed it. Now I check the host baseline after every persistence test.
- **Defender blocked some tests, and that is still a result.** `certutil -urlcache`, T1053.005-7, T1218.011-2 and the first DE-006 attempts never produced a process-creation event. The rules keep those branches for hosts with weaker protection, and the test records separate "blocked before running" from "rule missed it".

---

## Production architecture (Universal Forwarder and central indexer)

The lab runs on one host, so it does not use a Universal Forwarder. In production, collection and search are normally split:

```
Endpoint 1 .. N                                          Central Splunk
  Sysmon + sysmonconfig.xml                               Indexer(s)
  Splunk Universal Forwarder                              + Splunk_TA_windows
  + Splunk_TA_windows (inputs, XML rendering)  --TCP 9997-->  parsing / field extraction
  inputs.conf: 5 WinEventLog channels        (tcpout)         |
  outputs.conf: tcpout to indexers                            Search head
                                                              + Splunk_TA_windows
                                                              + saved searches (DE-001..DE-010)
                                                              + dashboard
```

Production requirements:

- Install the **Splunk Universal Forwarder** on every monitored endpoint. Put **Splunk_TA_windows** on each UF so the Windows event channels are collected and rendered as XML, and also on the central indexer/search head so fields such as `EventCode`, `Image`, `CommandLine`, `TargetObject`, `Details`, `GrantedAccess` and `TaskContent` are extracted the same way everywhere.
- Forward events from each UF to the central indexer over **TCP 9997** using `outputs.conf` (`[tcpout]` -> `[tcpout:<group>] server = indexer.example:9997`). Use multiple indexers and TLS if the network is not trusted.
- Install Sysmon on every endpoint with the same config, including the lsass `ProcessAccess` rule. Enable `Other Object Access Events` success auditing for 4698, turn on the PowerShell Operational and Windows Defender Operational channels, and check that all five channels reach the indexer.
- Put the saved searches in a dedicated app on the search head, set sharing and permissions, and change `index=main` if events go to a different index. Compare `savedsearches.conf` with `rules/splunk/*.spl` after every change.
- Plan disk space, retention, license volume (Security and Sysmon logs are large) and time sync. Triggered Alerts is only a record in the UI, so add real alert actions such as email, a webhook or a ticket.

Step-by-step configuration, the UF `inputs.conf`/`outputs.conf` examples, alert deployment through the Splunk UI and a production readiness checklist are in [docs/deployment-guide.md](docs/deployment-guide.md).

---

## Reproducing the lab

1. Build a Windows 11 lab VM and install Splunk Enterprise, Splunk_TA_windows, Splunk Sysmon and a Sysmon configuration based on SwiftOnSecurity's. Add the lsass `ProcessAccess` include rule (DE-006) and review the Event ID 11 coverage caveat for DE-009 (Downloads is logged; other user directories may not be).
2. Add the five Windows event channels as Splunk inputs into `index=main` and confirm events arrive for Security, Sysmon, PowerShell, System and Windows Defender Operational.
3. Enable `Other Object Access Events` success auditing for 4698. Enable PowerShell script block logging if you want 4104 evidence for encoded commands.
4. Create the ten scheduled alerts in Splunk using the SPL files in `rules/splunk/` and the alert standard above. Share them in the Search and Reporting app.
5. Import `dashboards/detection_engineering_pipeline.xml` as a Classic dashboard (or paste its XML into a new dashboard's source editor). Verify the four search panels.
6. Reproduce individual detections by following the matching file in `tests/`. Use safe values only; avoid real encryption, real credential access or system-drive writes. Run one SPL once in the UI after a live test if you need the hot bucket flushed before judging an alert.
7. If you change a rule, update both the Sigma and SPL files, the deployed saved search, the test record and the tuning log in the same change.

---

## Scope and limitations

- This is a single-host lab, not a production deployment. The Sigma rules use `status: experimental` and need tuning for your environment.
- Defender blocked several positive tests on this host (DE-002 certutil, DE-003 atomic, DE-005 scriptlet, DE-006 repeat dumps). Those branches never ran live here, but I kept them for hosts with different protection settings.
- Coverage limits are listed for each detection in the test records and the [detection catalog](docs/detection-catalog.md). The main gaps: DE-010 covers outbound/client RDP only (this is Windows 11 Home with the RDP server disabled); DE-009 does not cover T1490 or unknown ransomware extensions; DE-004 does not cover Startup folders; DE-006's path allowlist is an accepted limitation; DE-007's configuration branch only matches security-relevant `New_Value` changes.
- The Sigma and Splunk rules were written and tested together. This is not an automatic Sigma-to-Splunk converter. The Splunk-only parts (4698 XML branch, 20-file threshold, multi-source unions) live in SPL and are listed in the catalog.
- Screenshots come from the lab host and were sanitized before publication to remove account and host identifiers. Text records use `LAB-HOST\analyst` (or lowercase `lab-host\analyst`) in place of the original host and account.

---

## Documentation index

| Document | Contents |
|---|---|
| [docs/detection-catalog.md](docs/detection-catalog.md) | DE-001..DE-010: purpose, branches, outputs, validation, tuning, limits |
| [docs/spl-query-reference.md](docs/spl-query-reference.md) | Every SPL query used, with meaning, observed results and tuning context |
| [docs/deployment-guide.md](docs/deployment-guide.md) | Lab setup, alert standard, Splunk UI deployment, production UF architecture, checklist |
| [docs/tuning-log.md](docs/tuning-log.md) | Chronological tuning decisions, findings and lessons |
| [dashboards/detection_engineering_pipeline.xml](dashboards/detection_engineering_pipeline.xml) | Dashboard source |
| [tests/](tests/) | One evidence-backed test record per detection |
| [docs/Screenshots/](docs/Screenshots/) | Evidence screenshots (ingestion, validation, alert fires, dashboard) |

---

## License

MIT. See [LICENSE](LICENSE).
