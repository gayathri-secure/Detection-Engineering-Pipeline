# Detection Catalog

This catalog covers each detection (`DE-001` to `DE-010`): what it looks for, how the Splunk search works, the Sigma rule or rules, the output columns, test results, tuning history and known limits. Exact SPL and validation queries are in [spl-query-reference.md](spl-query-reference.md); the dated history is in [tuning-log.md](tuning-log.md).

## Summary

| ID | Technique | Tactic | Alert | Severity | Sigma rule(s) | SPL | Telemetry |
|---|---|---|---|---|---|---|---|
| DE-001 | T1059.001 Command and Scripting Interpreter: PowerShell | Execution | DE-001 PowerShell Encoded Command | High | `T1059.001_powershell_encoded_command.yml` | `T1059.001_powershell_encoded_command.spl` | Sysmon 1 |
| DE-002 | T1105 Ingress Tool Transfer | Command and Control | DE-002 Ingress Tool Transfer | Medium | `T1105_ingress_tool_transfer.yml` | `T1105_ingress_tool_transfer.spl` | Sysmon 1, 3, 11, 22 |
| DE-003 | T1053.005 Scheduled Task/Job: Scheduled Task | Persistence, Privilege Escalation | DE-003 Suspicious Scheduled Task Creation | Medium | `T1053.005_suspicious_scheduled_task.yml` (Sysmon branch only) | `T1053.005_suspicious_scheduled_task.spl` | Sysmon 1; Security 4698 |
| DE-004 | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | DE-004 Registry Run Key Persistence | Medium | `T1547.001_registry_run_key.yml` | `T1547.001_registry_run_key.spl` | Sysmon 13 |
| DE-005 | T1218.011 System Binary Proxy Execution: Rundll32 | Defense Evasion | DE-005 Suspicious Rundll32 Execution | Medium | `T1218.011_suspicious_rundll32.yml` | `T1218.011_suspicious_rundll32.spl` | Sysmon 1 |
| DE-006 | T1003.001 OS Credential Dumping: LSASS Memory | Credential Access | DE-006 LSASS Memory Access | High | `T1003.001_lsass_access.yml` | `T1003.001_lsass_access.spl` | Sysmon 10, 1 |
| DE-007 | T1562.001 Impair Defenses: Disable or Modify Tools | Defense Evasion | DE-007 Windows Defender Tampering | High | `T1562.001_defender_tamper_command.yml` (Sysmon Event 1)<br>`T1562.001_defender_tamper_config.yml` (Defender 5007/1116/1117) | `T1562.001_defender_tamper.spl` | Sysmon 1; Defender 5007, 1116, 1117 |
| DE-008 | T1047 Windows Management Instrumentation | Execution | DE-008 Windows WMI Execution | High | `T1047_wmi_execution.yml` | `T1047_wmi_execution.spl` | Sysmon 1 |
| DE-009 | T1486 Data Encrypted for Impact | Impact | DE-009 Ransomware File Encryption | High | `T1486_ransomware_file_artifacts.yml` (Sigma emits one event per matching file; the Splunk SPL applies the threshold) | `T1486_ransomware_encryption.spl` | Sysmon 11 |
| DE-010 | T1021.001 Remote Services: Remote Desktop Protocol | Lateral Movement | DE-010 RDP Client Activity | Medium | `T1021.001_rdp_client.yml` (Sysmon EID 1)<br>`T1021.001_rdp_network.yml` (Sysmon EID 3) | `T1021.001_rdp_activity.spl` | Sysmon 1, 3 |

All ten alerts share the deployment standard: scheduled, `*/15 * * * *`, Last 15 minutes, Number of Results > 0, Trigger Once (Digest), 60-minute alert-level throttle, Add to Triggered Alerts, expiry 365 days, shared in the Search and Reporting app. High alerts set `alert.severity = 4`. Details are in [deployment-guide.md](deployment-guide.md).

---

## DE-001 - PowerShell Encoded Command

| Field | Value |
|---|---|
| Alert name | `DE-001 PowerShell Encoded Command` |
| Technique | T1059.001 Command and Scripting Interpreter: PowerShell |
| Tactic | Execution |
| Severity | High (`alert.severity = 4`) |
| Sigma rule(s) | `rules/sigma/T1059.001_powershell_encoded_command.yml` |
| SPL file | `rules/splunk/T1059.001_powershell_encoded_command.spl` |
| Test record | `tests/T1059.001_powershell_encoded_command.md` |
| Output columns | `_time`, `User`, `ProcessGuid`, `ProcessId`, `ParentImage`, `Image`, `CommandLine` |

### Purpose

Detect PowerShell or pwsh started with an encoded command, without decoding the payload at search time. The switch must be a valid prefix of `-EncodedCommand` and be followed by a base64-shaped argument of at least 16 characters.

### How the search works

- Restrict to Sysmon Event ID 1 from `Microsoft-Windows-Sysmon/Operational`.
- Take the executable basename with `split(Image, "\\")`; keep only `powershell.exe` and `pwsh.exe` (this excludes `splunk-powershell.exe`).
- `regex` requires whitespace before the switch, one of the valid prefixes `e|ec|en|enc|enco|encod|encode|encoded|...|encodedcommand`, whitespace after the switch, an optional single quote, and at least 16 base64 characters. The trailing whitespace requirement stops `-Encoding` from matching.
- Return the process identity and command line, newest first.

### Validation summary

Manual encoded `Write-Output` test: 1 row. Negative `-Encoding UTF8` test: 0 rows. Atomic Red Team T1059.001-15 used `-E`, which v1 missed; after the prefix regex was added, the manual row and the atomic `-E` row matched (2 events). Deployed alert fired 2026-12-08 14:30:04 IST (High).

### Tuning history

- 2026-12-08: switched from literal `-enc` / `-ec` / `-encodedcommand` matching to the unique-prefix regex after Atomic T1059.001-15 used `-E`.
- 2026-12-08: added the base64-shaped 16+ character requirement to stop switches such as `-ExecutionPolicy` and `-ErrorAction` colliding with short prefixes.
- 2026-12-08: removed a raw double quote inside the regex character class after a Splunk `SearchParser` mismatch error.
- 2026-12-23: live saved search aligned to the repository SPL (output columns only; logic unchanged).

### Coverage limits and prerequisites

- Sysmon Event ID 1 for process creation, with `CommandLine` populated.
- Optional: PowerShell script block logging (Event ID 4104) on `Microsoft-Windows-PowerShell/Operational` for payload review.
- Limits and notes: The search does not decode base64; confirm payload content with PowerShell 4104, which captures the script block. `-EncodedArguments` and encoded content built under `-Command` are not covered. Tuning: prefix regex fixed the `-E` false negative, base64 length controls `-ExecutionPolicy`/`-ErrorAction` collisions, and an embedded double quote was removed after a Splunk parser error. The live saved search was aligned to this SPL on 2026-12-23.

---

## DE-002 - Ingress Tool Transfer

| Field | Value |
|---|---|
| Alert name | `DE-002 Ingress Tool Transfer` |
| Technique | T1105 Ingress Tool Transfer |
| Tactic | Command and Control |
| Severity | Medium (Splunk default severity 3; no explicit `alert.severity`) |
| Sigma rule(s) | `rules/sigma/T1105_ingress_tool_transfer.yml` |
| SPL file | `rules/splunk/T1105_ingress_tool_transfer.spl` |
| Test record | `tests/T1105_ingress_tool_transfer.md` |
| Output columns | `first_seen`, `last_seen`, `User`, `Image`, `launched_with`, `dns_query`, `dest_host`, `dest_ip`, `dest_port`, `file_written` |

### Purpose

Detect downloads performed with built-in Windows utilities (`certutil.exe`, `curl.exe`, `bitsadmin.exe`) and collapse all events for one process instance into a single row with launch, DNS, network and file evidence.

### How the search works

- Normalise `proc` and `cmd`, then keep rows where the process is `certutil.exe`, `curl.exe` or `bitsadmin.exe`.
- Classify the tool by its download switch: certutil `-urlcache`/`/urlcache` or `-verifyctl`/`/verifyctl`; curl ` -o `, `--output`, `-O` or `--remote-name`; bitsadmin `/transfer`.
- Keep Sysmon events 1 (process create), 3 (network connect), 11 (file create) and 22 (DNS query).
- A launch counts (`is_launch = 1`) only on Event ID 1 when the tool matched and the command line contains `http://` or `https://`.
- `stats` groups by `ProcessGuid, User, Image`; `download_flag = max(is_launch)` keeps groups that contain a real download launch and gathers `launched_with` (Event 1), `dns_query` (Event 22 `QueryName`), `dest_host`/`dest_ip`/`dest_port` (Event 3) and `file_written` (Event 11 `TargetFilename`), with `first_seen` and `last_seen`.
- Format the timestamps and sort oldest first.

### Validation summary

Atomic T1105-7 (`certutil -urlcache`) was blocked by Defender at process creation (Trojan:Win32/Ceprolad.A), so the certutil branch could not be exercised. Atomic T1105-18 (curl, harmless LICENSE.txt URL) produced 4 rows, one per launch. Negative commands (`curl --version`, `curl -s -I`, `bitsadmin /list`, `certutil -hashfile`) produced no rows. Manual bitsadmin produced a launch row only. Deployed alert fired 2026-12-15 12:45:59 IST (Medium).

### Tuning history

- 2026-12-08: after curl produced no Event ID 3 under the SwiftOnSecurity Sysmon config, DNS `QueryName` (Event ID 22) was added as the network indicator; an optional curl network-connect include was documented but not applied.
- 2026-12-16: the alert was temporarily disabled during repeated tests because each new curl launch has a new `ProcessGuid` and creates a new alert; a `download_key` idea was recorded but not implemented.
- 2026-12-23: live saved search aligned to the repository SPL (output columns only; logic unchanged).

### Coverage limits and prerequisites

- Sysmon Events 1, 3, 11 and 22 where available. With this Sysmon config curl produces 1, 11 and 22 but not 3.
- The download URL must be visible in the process command line.
- Limits and notes: Under the SwiftOnSecurity Sysmon config, curl produced Events 1, 11 and 22 but no Event 3; DE-002 therefore reports DNS `QueryName` as the network indicator. Cached DNS lookups can leave `dns_query` blank on repeat runs. Bitsadmin transfers run inside `svchost.exe`, so network/file events carry a different `ProcessGuid` and are not correlated. The URL must appear in the command line. The `download_key` throttle idea in the tuning log is not implemented; the standard 60-minute alert-level throttle applies. The live saved search was aligned to this SPL on 2026-12-23.

---

## DE-003 - Suspicious Scheduled Task Creation

| Field | Value |
|---|---|
| Alert name | `DE-003 Suspicious Scheduled Task Creation` |
| Technique | T1053.005 Scheduled Task/Job: Scheduled Task |
| Tactic | Persistence, Privilege Escalation |
| Severity | Medium (Splunk default severity 3) |
| Sigma rule(s) | `rules/sigma/T1053.005_suspicious_scheduled_task.yml` (Sysmon branch only) |
| SPL file | `rules/splunk/T1053.005_suspicious_scheduled_task.spl` |
| Test record | `tests/T1053.005_suspicious_scheduled_task.md` |
| Output columns | `_time`, `EventCode`, `task_key`, `TaskName`, `task_cmd`, `task_args`, `task_user`, `User`, `Image`, `CommandLine` |

### Purpose

Detect scheduled task creation whose task command or task XML carries a suspicious payload token. The search combines the `schtasks.exe` command line (Sysmon) and the registered task XML (Security 4698), and extracts the task action fields for triage.

### How the search works

- Search both `Microsoft-Windows-Sysmon/Operational` and `Security` channels.
- Normalise the image basename and command line; copy `TaskContent` into `task_xml` and unescape `&lt;`, `&gt;` and `&amp;` because 4698 stores XML-escaped text; lower-case it into `xml`.
- `office_c2r = 1` when `schtasks.exe` runs with `/create`, `/xml`, a task name containing `\microsoft\office\`, an XML path containing `\programdata\microsoft\clicktorun\` and a `.xml` extension. This vendor registration pattern is the 2026-12-23 false-positive tune.
- `suspicious = 1` when either: (a) `schtasks.exe` with `/create`, `office_c2r = 0`, and any of `powershell`, `iex`, `frombase64string`, `-enc `, `mshta`, `rundll32`, `users\public`, `appdata`, `\temp`, `programdata` in the command line; or (b) Security 4698 whose unescaped XML contains the same tokens or `<hidden>true</hidden>`.
- Extract `task_cmd`, `task_args` and `task_user` from the XML with `rex` for `<Command>`, `<Arguments>` and `<UserId>`.
- `task_key = coalesce(TaskName, ProcessGuid, CommandLine)` labels which task or process produced the row. Table and sort newest first.

### Validation summary

Security 4698 produced 0 events until `Other Object Access Events` success auditing was enabled. Atomic T1053.005-7 was blocked by Defender (Trojan:Win32/Commandrob.A!ml). Manual task `SOCLAB-T1053-manual` produced 2 rows: Sysmon EventCode 1 and Security 4698 with `task_cmd = powershell.exe`. Negative task `SOCLAB-negative` was present in 4698 telemetry (count 1) but did not match the rule. Alert fired 2026-12-16 21:02:47 IST. On 2026-12-23 the alert fired with 9 benign Microsoft Office Click-to-Run rows; after the `office_c2r` tune the same SPL returned 0 rows over 14:15-14:30 and 2 rows over the 12/16 positive window. Live saved search updated 2026-12-23 15:33:29 IST.

### Tuning history

- 2026-12-16: `Other Object Access Events` success auditing enabled so Security 4698 exists.
- 2026-12-16: `TaskContent` XML unescaped before matching and `rex` extraction.
- 2026-12-16: unsupported `char()` / `chr()` calls removed.
- 2026-12-23: Office Click-to-Run false positive. Routine Office registration ran `schtasks.exe /Create ... /XML` with an XML path under `C:\ProgramData\Microsoft\ClickToRun\`, which matched the `programdata` token. Added `office_c2r` exclusion to the Sysmon branch in SPL and `filter_office_clicktorun` to the Sigma rule; the 4698 branch is unchanged. Tuned SPL returned 0 rows for 12/23 14:15-14:30 and 2 rows for the 12/16 positive window. Live saved search updated 2026-12-23 15:33:29 IST.

### Coverage limits and prerequisites

- `auditpol /set /subcategory:"Other Object Access Events" /success:enable` for Security 4698.
- Sysmon Event ID 1 is required for the `schtasks.exe` command-line branch.
- Limits and notes: Sigma covers only the Sysmon process-creation branch because a Sigma rule has one log source; the 4698 XML branch is a documented Splunk extension. Only task creation (4698) is covered, not modification (4700) or deletion (4699). The Office exclusion applies only to the Sysmon branch; the 4698 branch is unfiltered and still needs a suspicious token or `<Hidden>true</Hidden>`. `powershell` alone is a broad token; expect tuning in production. Sysmon Event 11 was not logged for the Tasks directory with this config.

---

## DE-004 - Registry Run Key Persistence

| Field | Value |
|---|---|
| Alert name | `DE-004 Registry Run Key Persistence` |
| Technique | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| Tactic | Persistence, Privilege Escalation |
| Severity | Medium (Splunk default severity 3) |
| Sigma rule(s) | `rules/sigma/T1547.001_registry_run_key.yml` |
| SPL file | `rules/splunk/T1547.001_registry_run_key.spl` |
| Test record | `tests/T1547.001_registry_run_key.md` |
| Output columns | `_time`, `EventCode`, `User`, `ProcessGuid`, `Image`, `TargetObject`, `Details`, `writer_hit`, `value_hit` |

### Purpose

Detect a Sysmon registry value set (Event ID 13) on a Run key when the writer is a script interpreter or `reg.exe`, or when the written value contains an interpreter, encoded/hidden command, download primitive or user-writable path.

### How the search works

- Restrict to Sysmon Event ID 13; keep `TargetObject` under `...\microsoft\windows\currentversion\run` or `...\policies\explorer\run` (the Run prefix also matches RunOnce, RunOnceEx, RunServices and RunServicesOnce).
- Writer branch: basename in `powershell.exe`, `pwsh.exe`, `reg.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`.
- Value branch: `Details` contains an interpreter, encoded/hidden switch, download primitive, or user-writable location (AppData, Temp, ProgramData, Downloads, Desktop, Users\Public, and environment-variable forms).
- Alert when `writer_hit = 1` OR (`value_hit = 1` AND the details do NOT contain `\programdata\package cache\`). The Package Cache exclusion is the 2026-12-18 false-positive tune; a writer hit still alerts.
- Table the raw evidence and both branch flags, newest first.

### Validation summary

Baseline (Last 24 hours) 0 rows. Atomic T1547.001-9 (SystemBC) hit both branches, 1 row; Atomic T1547.001-1 (`reg.exe` plain path) hit only the writer branch, 1 row; negative write to a non-Run key returned 0 rows. Alert fired 2026-12-16 23:15:36 IST. A leftover `socks5_powershell` value from incomplete atomic cleanup was removed manually on 12/17. VC_redist RunOnce false positives fired on 2026-12-17 13:00:19 and again on 2026-12-23 14:30:41 (the live alert still had the pre-12/18 SPL). After the live alert was updated on 2026-12-23 15:33:11 IST, the tuned SPL over Last 7 days returned 3 rows, all from the 12/16 test runs (two `socks5_powershell` writes and one `Atomic Red Team` write), with no 12/17 or 12/23 installer rows.

### Tuning history

- 2026-12-16: two branches designed (writer and suspicious value) because a plain path value has no suspicious token; installers and `explorer.exe` excluded from the writer list.
- 2026-12-17: an incomplete Atomic cleanup left `socks5_powershell` in the HKCU Run key; removed manually.
- 2026-12-18: `VC_redist` false positive. A RunOnce value pointing to `\ProgramData\Package Cache\` matched the `programdata` token. The value branch now ignores values containing `\programdata\package cache\` unless `writer_hit = 1`.
- 2026-12-23: the same false positive fired again at 14:30:41 because the live saved search still contained the pre-12/18 predicate. Live saved search updated 15:33:11 IST; tuned SPL over Last 7 days returned 3 rows, all 12/16 test writes.

### Coverage limits and prerequisites

- Sysmon Event ID 13 (registry value set) with the SwiftOnSecurity config, which already logs `CurrentVersion\Run`.
- No additional Windows auditing is required.
- Limits and notes: Startup-folder drops, Winlogon keys and BootExecute are separate techniques and are not covered. The writer list leaves out `msiexec.exe` and `explorer.exe`; a clean non-user-writable value written by an installer service will not match. A Run/RunOnce value under Package Cache written by a non-interpreter is ignored; an interpreter writer still alerts. Registration is detected, not execution at logon. `TargetObject` carries the resolved user SID in HKCU.

---

## DE-005 - Suspicious Rundll32 Execution

| Field | Value |
|---|---|
| Alert name | `DE-005 Suspicious Rundll32 Execution` |
| Technique | T1218.011 System Binary Proxy Execution: Rundll32 |
| Tactic | Defense Evasion |
| Severity | Medium (Splunk default severity 3) |
| Sigma rule(s) | `rules/sigma/T1218.011_suspicious_rundll32.yml` |
| SPL file | `rules/splunk/T1218.011_suspicious_rundll32.spl` |
| Test record | `tests/T1218.011_suspicious_rundll32.md` |
| Output columns | `_time`, `User`, `ProcessGuid`, `Image`, `CommandLine`, `dll_arg`, `reason`, `target_key` |

### Purpose

Detect `rundll32.exe` command lines that are typical of proxy execution: scriptlets, remote URLs, ordinal exports, INF install handlers, file-protocol handlers, DLLs in user-writable paths, or non-DLL targets.

### How the search works

- Restrict to Sysmon Event ID 1 with image basename `rundll32.exe`.
- Extract `dll_arg`, the first token after `rundll32.exe` on the lower-cased command line.
- Set seven flags: `scriptlet` (`javascript:`/`vbscript:`), `remote` (`http://`/`https://`/`ftp://`), `ordinal` (`,#`), `inf` (`setupapi`/`syssetup`/`advpack`/`infdefaultinstall`), `protocol` (`url.dll,fileprotocolhandler` or `url.dll,openurl`), `userpath` (AppData, Users\Public, ProgramData, Windows\Temp, Temp, Downloads, Desktop), `nodll` (target argument has no `.dll`, `.cpl` or `.ocx`).
- `reason = case(...)` in the order `scriptlet`, `remote-url`, `ordinal-export`, `inf-install`, `file-protocol-handler`, `user-writable-path`, `non-dll-target`; the first true flag wins.
- `target_key = coalesce(dll_arg, CommandLine)` is carried in the output for grouping. Table and sort newest first.

### Validation summary

Baseline 0 rows. Atomic T1218.011-10 (non-DLL `.png` target in Downloads) returned 1 row labelled `user-writable-path`; T1218.011-6 (`syssetup.dll` INF handler) 1 row `inf-install`; T1218.011-15 (`url.dll,FileProtocolHandler calc.exe`) 1 row `file-protocol-handler`, repeated for the live alert. Negative T1218.011-12 (`Control_RunDLL` on a DLL outside user paths) 0 rows. T1218.011-2 (VBscript scriptlet) was blocked by Defender before process creation (ThreatID 2147725444). Alert fired 2026-12-17 19:17:40 IST (Medium).

### Tuning history

- 2026-12-17: `target_key` added to the result table for grouping (`dll_arg`, falling back to `CommandLine`).
- 2026-12-23: live saved search aligned to the repository SPL (output columns only; logic unchanged).

### Coverage limits and prerequisites

- Sysmon Event ID 1 with command line.
- Limits and notes: A renamed `rundll32.exe` is missed because the rule keys on the image basename. `Control_RunDLL`/`OpenAs_RunDLL` on files outside the user-writable list is not flagged (CVE-2021-40444-shaped abuse is a future branch). Legitimate INF installers, printer UI and updater DLLs in user paths can match. The rule reports process creation, not whether the DLL loaded. The live saved search was aligned to this SPL on 2026-12-23.

---

## DE-006 - LSASS Memory Access

| Field | Value |
|---|---|
| Alert name | `DE-006 LSASS Memory Access` |
| Technique | T1003.001 OS Credential Dumping: LSASS Memory |
| Tactic | Credential Access |
| Severity | High (`alert.severity = 4`) |
| Sigma rule(s) | `rules/sigma/T1003.001_lsass_access.yml` |
| SPL file | `rules/splunk/T1003.001_lsass_access.spl` |
| Test record | `tests/T1003.001_lsass_access.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `tgt`, `ga`, `cmd`, `CallTrace`, `target_key` |

### Purpose

Detect either a process opening `lsass.exe` with memory-read access rights (Sysmon Event ID 10) or the launch of tooling/command lines commonly used to dump LSASS memory (Sysmon Event ID 1).

### How the search works

- `lsass-access` (Event 10): `TargetImage` ends with `\lsass.exe`; `GrantedAccess` is one of `0x1010`, `0x1410`, `0x1418`, `0x1438`, `0x143a`, `0x1fffff`; the source image is not allowlisted (Defender `MsMpEng.exe`, Splunk `splunkd.exe`, and core System32 processes `csrss`, `wininit`, `services`, `winlogon`, `smss`, `taskhostw`, `svchost`, `lsass` by full path suffix). Benign query-only masks (`0x1000`, `0x2000`, `0x101000`) are not in the list.
- `dump-tooling` (Event 1): `procdump.exe`/`procdump64.exe` with `lsass`; `rundll32.exe` with `comsvcs` and `minidump`; `createdump.exe`; `out-minidump` or `minidumpwritedump` with `lsass`; `mimikatz.exe` with `sekurlsa`.
- `reason` is the first matching branch (`lsass-access` before `dump-tooling`). `actor` is `SourceUser` or `User`; `src` is `SourceImage` or `Image`; `target_key` is `src|ga` for access rows or `src|cmd` for tool rows.
- Table the evidence, newest first.

### Validation summary

Prerequisite: the SwiftOnSecurity Sysmon config had an empty ProcessAccess include (no Event ID 10); an include rule for `C:\Windows\System32\lsass.exe` was added and confirmed by Event ID 16. With LSA protection on, a `rundll32 comsvcs.dll, MiniDump` launch was logged as `dump-tooling` (1 row) but the dump was blocked. With LSA protection temporarily off (then restored and rebooted), a probe produced 2 Event ID 10 rows (`0x1010`, `0x1fffff`) for `lsass-access`. First tuning run returned 222 rows, almost all `splunkd.exe`; after allowlisting `splunkd.exe` and boot/logon System32 processes, the window returned 3 rows. Live fire produced 2 rows at 20:34:46; alert fired 2026-12-21 20:45:26 IST (High). LSA protection was restored to `RunAsPPL = 2`, `RunAsPPLBoot = 2`.

### Tuning history

- 2026-12-21: Sysmon `ProcessAccess` include rule added for `C:\Windows\System32\lsass.exe`; reload confirmed by Event ID 16.
- 2026-12-21: allowlist tuned after 222 rows in the first window, almost all `splunkd.exe`; `splunkd.exe`, Defender `MsMpEng.exe` and core System32 processes allowlisted by full path suffix, leaving 3 rows.
- 2026-12-21: branch A validated with LSA protection temporarily off and then restored; with protection on, the blocked open produces no Event ID 10 and only the `dump-tooling` branch fires.

### Coverage limits and prerequisites

- Sysmon `ProcessAccess` include rule: `<TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>`. Without it there is no Event ID 10.
- Sysmon Event ID 1 for the tooling branch.
- On hosts with LSA protection (`RunAsPPL = 2`), expect the access branch to be silent because blocked opens are not logged; keep the tooling branch and pair with OS-level alerts.
- Limits and notes: Event ID 10 requires the Sysmon ProcessAccess rule and logs only successful opens; with LSA protection enabled a blocked attempt produces no Event 10, so the alert is silent while the OS blocks the dump. The path-suffix allowlist means code injected into an allowlisted image (e.g. real `svchost.exe`) would not fire the access branch; pair with service-creation and image-load monitoring in production. `procdump` and `mimikatz` were not run on this host. A dump by PID only has no `lsass` token and is caught by branch A only on hosts without LSA protection. `createdump.exe` is matched by image alone and can be noisy.

---

## DE-007 - Windows Defender Tampering

| Field | Value |
|---|---|
| Alert name | `DE-007 Windows Defender Tampering` |
| Technique | T1562.001 Impair Defenses: Disable or Modify Tools |
| Tactic | Defense Evasion |
| Severity | High (`alert.severity = 4`) |
| Sigma rule(s) | `rules/sigma/T1562.001_defender_tamper_command.yml` (Sysmon Event 1)<br>`rules/sigma/T1562.001_defender_tamper_config.yml` (Defender 5007/1116/1117) |
| SPL file | `rules/splunk/T1562.001_defender_tamper.spl` |
| Test record | `tests/T1562.001_defender_tamper.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `detail`, `target_key` |

### Purpose

Detect attempts to weaken Microsoft Defender from three angles: the tampering command line (Sysmon), the resulting Defender configuration change (Event 5007), and tamper attempts Defender blocked and recorded (Events 1116/1117).

### How the search works

- Search both `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-Windows Defender/Operational`.
- `tamper-command` (Event 1): PowerShell `Add/Set/Remove-MpPreference` with `-Exclusion*` or `-Disable*`; `sc.exe`/`net.exe`/`net1.exe` acting on `WinDefend`, `WdNisSvc` or `SecurityHealthService` with stop/config/delete/pause/disabled; PowerShell `Stop-Service`/`Set-Service`/`sc`/`net` equivalents; `reg.exe add/delete` on a Windows Defender key with Disable or Exclusion; `MpCmdRun.exe -RemoveDefinitions`.
- `defender-config` (Event 5007): `New_Value` contains `\exclusions\` or matches `\disable... = 0x1`. `Old_Value` is ignored, so removing an exclusion or re-enabling protection does not alert.
- `tamper-blocked` (Events 1116/1117): `Threat_Name` contains `mptamper`.
- `reason` is the first true branch in the order `tamper-command`, `defender-config`, `tamper-blocked`. `actor`, `src`, `detail` and `target_key` are built per branch. Table and sort newest first.

### Validation summary

Exclusion add/remove from a `.ps1` file wrote Defender 5007 (add with `New_Value`, remove with only `Old_Value`); the Sysmon Event 1 row showed only the script path, so `defender-config` caught it. `sc.exe stop WinDefend` was blocked by Defender before process creation (1116/1117 Trojan:Win32/MpTamperSrvDisableAV.H, no Sysmon Event 1), caught by `tamper-blocked`. Tuned SPL over Today (25,715 events in the two channels) returned 4 rows from the test only, excluding 49 routine 5007 rows and 20 prior 1116 rows. Live fire (inline `Add-MpPreference -ExclusionPath`) produced 2 rows (`tamper-command` + `defender-config`); alert fired 2026-12-21 23:00:05 IST (High) with `result_count=2`. An earlier 22:20 live fire was missed by the 22:30 run because the hot bucket had not flushed; repeating at 22:45 fired at 23:00. Exclusion removed and WinDefend Running verified after tests.

### Tuning history

- 2026-12-21: `Microsoft-Windows-Windows Defender/Operational` input enabled in Splunk.
- 2026-12-21: Event 5007 filtered to `New_Value` containing `\Exclusions\` or a `\Disable... = 0x1`; routine bookkeeping such as `ServiceStartStates` is ignored.
- 2026-12-21: tuned SPL over Today (25,715 events in the two channels) returned 4 rows from the test only, excluding 49 routine 5007 rows and 20 prior 1116 rows.
- 2026-12-21: an inline `Add-MpPreference -ExclusionPath` live fire produced 2 rows; the alert fired at 23:00:05 IST. An earlier 22:20 fire was missed by the 22:30 run because the hot bucket had not flushed; the test was repeated at 22:45. No rule change.

### Coverage limits and prerequisites

- Sysmon Event ID 1 with command line.
- Splunk input for `Microsoft-Windows-Windows Defender/Operational` with `renderXml = 1`.
- Defender Operational channel logs 5007, 1116 and 1117; field names are `New_Value`, `Old_Value`, `Threat_Name`, `Action_Name` and `EventCode`.
- Limits and notes: Two Sigma rules are required because process creation (Sysmon) and Defender Operational events are different log sources; one SPL alert unions them. Defender field names from `renderXml=1` use underscores (`New_Value`, `Threat_Name`, `Action_Name`), confirmed with `transpose`/`stats` field checks. 5007 is high-volume, so only `New_Value` for exclusions or a Disable switch set to 0x1 is matched. Legitimate admin exclusions will fire in production and need an allowlist.

---

## DE-008 - Windows WMI Execution

| Field | Value |
|---|---|
| Alert name | `DE-008 Windows WMI Execution` |
| Technique | T1047 Windows Management Instrumentation |
| Tactic | Execution |
| Severity | High (`alert.severity = 4`) |
| Sigma rule(s) | `rules/sigma/T1047_wmi_execution.yml` |
| SPL file | `rules/splunk/T1047_wmi_execution.spl` |
| Test record | `tests/T1047_wmi_execution.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `detail`, `target_key` |

### Purpose

Detect WMI process execution from both the caller's command line and the resulting child process under `WmiPrvSE.exe`.

### How the search works

- Restrict to Sysmon Event ID 1.
- `wmi-child`: `ParentImage` ends with `\wmiprvse.exe` and the child is not allowlisted (`wmiprvse.exe`, `wmiapsrv.exe`, `werfault.exe`, `conhost.exe`, `taskhostw.exe`, `dllhost.exe`).
- `wmi-command`: command line contains `Invoke-CimMethod` or `Invoke-WmiMethod` with `Win32_Process` and `Create`; or `wmic` + `process` + `call` + `create`; or `[wmiclass]` + `Win32_Process` + `Create`.
- `reason` is `wmi-child` when true, otherwise `wmi-command`. `src` is `ParentImage` for child rows and `Image` for command rows; `detail` is the command line; `target_key` is `wmi-child|<proc>` or `wmi-command|<image>|<cmd>`. Table, sort newest first.

### Validation summary

Baseline over Last 7 days: 0 rows. `wmic.exe` is not installed on Windows 11 26H2, so the manual equivalent of Atomic T1047 #5 used non-elevated `Invoke-CimMethod -ClassName Win32_Process -MethodName Create`, producing 2 rows: `wmi-command` on the caller `powershell.exe` and `wmi-child` on the `cmd.exe` spawned by `WmiPrvSE.exe`. Alert saved 2026-12-22 14:07:35 IST and fired at the 14:15:28 slot (High) with `result_count=1` showing only `wmi-command`, because the child landed just beyond the window boundary. Rechecks produced both rows on every run (child 1.3-1.6 s after caller). The 14:30 and 14:45 runs returned `result_count=1` with `suppressed=1` under the 60-minute throttle.

### Tuning history

- 2026-12-22: `wmic.exe` is not installed on Windows 11 26H2, so the atomic was validated with the non-elevated `Invoke-CimMethod -ClassName Win32_Process -MethodName Create` equivalent. The `wmic` tokens remain in the rule for older hosts.
- 2026-12-22: first live fire caught only `wmi-command` because the child process landed at the window boundary; rechecks produced both rows on every run (child 1.3-1.6 s after the caller). No rule change.

### Coverage limits and prerequisites

- Sysmon Event ID 1 with `ParentImage` and command line.
- Limits and notes: Only Sysmon Event ID 1 is covered; WMI reconnaissance that creates no process is out of scope. VBScript/COM callers, C# and encoded commands do not show the `wmi-command` tokens but `wmi-child` still catches the spawned process. The allowlist has not been exercised by real management agents on this host. A wrapper PowerShell whose command line embeds the `Invoke-CimMethod` text also matches by substring, by design. Remote WMI execution requires the rule on the target host. Start live tests mid-window so caller and child share a scheduled window.

---

## DE-009 - Ransomware File Encryption

| Field | Value |
|---|---|
| Alert name | `DE-009 Ransomware File Encryption` |
| Technique | T1486 Data Encrypted for Impact |
| Tactic | Impact |
| Severity | High (`alert.severity = 4`) |
| Sigma rule(s) | `rules/sigma/T1486_ransomware_file_artifacts.yml` (Sigma emits one event per matching file; the Splunk SPL applies the threshold) |
| SPL file | `rules/splunk/T1486_ransomware_encryption.spl` |
| Test record | `tests/T1486_ransomware_encryption.md` |
| Output columns | `reason`, `Image`, `files`, `events`, `first_seen`, `last_seen`, `actors`, `sample_target` |

### Purpose

Detect ransomware file artifacts from Sysmon Event ID 11: a ransom note, or a burst of files renamed with a known ransomware extension by one image.

### How the search works

- Restrict to Sysmon Event ID 11. Derive basename `base` and final suffix `ext` from the lower-cased `TargetFilename`.
- `is_ext = 1` when `ext` is one of the 31 known ransomware extensions (`.akira`, `.locked`, `.lockbit`, `.encrypted`, `.enc`, ... `.darkside`).
- `is_note = 1` when `ext` is `.txt`, `.hta`, `.html` or `.htm` and the basename contains `decrypt`, `ransom`, `recover`, `restore`, `your_files`, or (`readme` with `akira`, `decrypt`, `recover` or `restore`).
- Keep rows matching either test, then `stats count as events, dc(TargetFilename) as files, earliest/latest(_time), latest(TargetFilename) as sample_target, values(User) as actors` grouped by `reason, Image`.
- Keep rows where `reason = "ransom-note"` (one file is enough) OR (`reason = "mass-ransom-extension"` AND `files >= 20`). Format first/last seen and table.

### Validation summary

Baseline over Last 7 days: 1,779 Event ID 11 events, 1,676 distinct targets, 45 images, 3 users; targeted match query 0 rows. Atomic T1486 #10 (100 x 1 MB to `C:\`, elevated) was adapted to a safe non-elevated test: 25 x 1 KB dummy `.akira` files plus `akira_readme.txt` in `Downloads\de009-test` (no real encryption). 26 Event ID 11 events produced 2 rows: `mass-ransom-extension` (files 25, events 25) and `ransom-note` (files 1). Test folder removed afterwards. Alert saved 2026-12-22 19:45:27 IST; the test was repeated at 19:46:37 and the 20:00 scheduled run fired 20:01:14 (High) with `result_count=2`, `run_time=66.9 s`.

### Tuning history

- 2026-12-22: the elevated atomic (100 MB to `C:\`) was replaced by a safe non-elevated simulation: 25 dummy `.akira` files plus `akira_readme.txt` in `Downloads\de009-test`. The 20-distinct-file threshold was chosen from the 0-match baseline over 1,779 Event ID 11 rows.
- 2026-12-22: live test repeated inside the 19:45-20:00 window; the 20:00 run fired at 20:01:14 with `result_count=2` and `run_time=66.9 s`.

### Coverage limits and prerequisites

- Sysmon Event ID 11 (FileCreate). The SwiftOnSecurity config logs Downloads and risky extensions, not every path; confirm the paths your policy needs are covered.
- No additional Windows auditing is required.
- Limits and notes: Sysmon Event ID 11 coverage is the limit: SwiftOnSecurity logs Downloads and targeted risky extensions, not every write in Documents or AppData. The extension list is finite; unknown extensions, in-place encryption and unlisted suffix double extensions are missed. The 20-distinct-file threshold can be evaded by slow encryption or a burst straddling the 15-minute window; run more frequently or over overlapping windows in production. Ransom-note names are heuristic. No content/entropy inspection. T1490 (shadow-copy or backup destruction) is not covered.

---

## DE-010 - RDP Client Activity

| Field | Value |
|---|---|
| Alert name | `DE-010 RDP Client Activity` |
| Technique | T1021.001 Remote Services: Remote Desktop Protocol |
| Tactic | Lateral Movement |
| Severity | Medium (Splunk default severity 3) |
| Sigma rule(s) | `rules/sigma/T1021.001_rdp_client.yml` (Sysmon EID 1)<br>`rules/sigma/T1021.001_rdp_network.yml` (Sysmon EID 3) |
| SPL file | `rules/splunk/T1021.001_rdp_activity.spl` |
| Test record | `tests/T1021.001_rdp_activity.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `detail`, `target_key` |

### Purpose

Detect outbound RDP activity from this host: a known RDP client process launch, or an outbound network connection to TCP 3389 by any process.

### How the search works

- Search Sysmon Events 1 and 3 from `Microsoft-Windows-Sysmon/Operational`.
- `rdp-client`: Event ID 1 where the image basename is `mstsc.exe`, `msrdc.exe`, `wfreerdp.exe`, `xfreerdp.exe` or `rdesktop.exe`.
- `rdp-network`: Event ID 3 where `DestinationPort = 3389` and `Initiated` is true (outbound side only).
- Keep rows matching either, set `reason` to `rdp-client` or `rdp-network`, `actor = User`, `src = Image`, `detail` = full command line for client rows or `DestinationIp:DestinationPort initiated=<value>` for network rows.
- `target_key` is `rdp-client|<image>|<cmdline>` or `rdp-network|<image>|<dest_ip>:<port>`. Table and sort newest first.

### Validation summary

Sysmon Event ID 3 field check showed data present (2 distinct ports, 52 distinct destination IPs, `Initiated` both true and false). Baseline over Last 7 days: 0 matches. Safe live rounds: `mstsc /v:127.0.0.1` refused (only Event 1); IPv4 loopback listener accepted but produced no Event 3 because the SwiftOnSecurity config excludes `127.0.0.1`; IPv6 loopback listener on `[::1]:3389` plus `mstsc /v:[::1]` produced Event 1 at 20:31:51 and Event 3 at 20:31:54 (plus a listener-side Event 3 from `powershell.exe`, excluded by `Initiated = true`). Final SPL over Today returned 4 rows (3 `rdp-client`, 1 `rdp-network`). Alert saved 2026-12-22 20:46:22 IST; IPv6-loopback live test between 20:47 and 21:00 produced 2 rows; scheduled run fired 21:00:11.424 IST (Medium, Digest) with `result_count=2`, `suppressed=0`, `run_time=9.52 s`.

### Tuning history

- 2026-12-22: IPv4 loopback produced no Event ID 3 because the SwiftOnSecurity config excludes `127.0.0.1`; validation used IPv6 loopback `[::1]:3389` with a local listener.
- 2026-12-22: `Initiated = true` added to `rdp-network` so the listener-side event from `powershell.exe` is excluded; final SPL returned 3 `rdp-client` and 1 `rdp-network` rows over Today.
- 2026-12-23: live saved search aligned to the repository SPL (output columns only; logic unchanged).

### Coverage limits and prerequisites

- Sysmon Events 1 and 3. Network-connect logging is include-based in the SwiftOnSecurity config; confirm the port and image coverage you need.
- Inbound RDP server-side events are out of scope in this lab (Windows 11 Home, RDP server disabled).
- Limits and notes: Outbound/client side only. The host is Windows 11 Home with the RDP server disabled, so inbound RDP logon detection (Security 4624 logon type 10/7, 4625, TerminalServices 1149/21) is excluded and recorded as a coverage limit. `rdp-network` covers only fixed port 3389 and is blind to non-default ports, RD Gateway and Sysmon loopback excludes (e.g. 127.0.0.1). `rdp-client` keys on five known image names; renamed clients are caught only by `rdp-network`. Legitimate administrator RDP use will alert and needs allowlisting in production. The live saved search was aligned to this SPL on 2026-12-23.

---

## Cross-cutting notes

- **Detection status.** Every alert uses the same schedule, window and throttle; High alerts are DE-001, DE-006, DE-007, DE-008 and DE-009.
- **Sigma versus SPL.** The Sigma rules hold the single-log-source logic. The Splunk searches add correlation across sources, thresholds, output shaping and tuning where needed. The Sigma files are portable reference rules, not input for an automatic converter.
- **Author.** Gayathri.
