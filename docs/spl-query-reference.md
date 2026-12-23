# SPL Query Reference

This is the reference for every Splunk SPL query used in this repo: the ten deployed alert searches, the four dashboard panels, the validation and baseline queries from the test records, and the tuning and hunting fragments in `docs/tuning-log.md`.
The files in `rules/splunk/` are the source of truth for the deployed alerts, and Part 1 is copied from them word for word. On 2026-12-23 I compared every live saved search in Splunk with its file and all ten matched; the check is in `docs/tuning-log.md`.

## Conventions

- **Index and base search.** The lab indexes all Windows events into `index=main`. The canonical base is `index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:<channel>"`. Sysmon is `Microsoft-Windows-Sysmon/Operational`; Security is `Security`; Defender is `Microsoft-Windows-Windows Defender/Operational`.
- **Time range.** Alert SPL files contain no time range. Every saved alert runs on a schedule with `dispatch.earliest_time = -15m` and `dispatch.latest_time = now`; the time picker is set separately during ad-hoc validation.
- **Alert behaviour shared by all ten alerts.** Every 15 minutes (`*/15 * * * *`), Last 15 minutes, Number of Results > 0, Trigger Once (Digest), 60-minute alert-level throttle (`alert.suppress = 1`, `alert.suppress.period = 60m`), Add to Triggered Alerts, expiry 365 days. High alerts store `alert.severity = 4`; Medium alerts use Splunk's default severity 3. See `docs/deployment-guide.md` for the full standard.
- **Strings and case.** `like()` patterns use `%` wildcards and are matched against lower-cased fields, so every comparison field is passed through `lower()`. Backslashes are doubled inside Splunk double-quoted strings.
- **Paths.** File paths are repository-relative (`rules/...`, `tests/...`, `docs/...`).

### Query inventory

| Section | Query / source | Kind |
|---|---|---|
| Part 1 | DE-001 to DE-010, `rules/splunk/*.spl` | Deployed alert searches |
| Part 2 | 4 searches in `dashboards/detection_engineering_pipeline.xml` | Dashboard panels |
| Part 3 | T1021.001 1a/1b, T1053.005 prerequisite and negative checks, T1486 1a | Validation and baseline queries |
| Part 4 | Hunting, tuning, superseded and proposed fragments from `docs/tuning-log.md` and the test records | Tuning fragments |


## Part 1 - Deployed alert queries

### DE-001 - PowerShell Encoded Command

| Field | Value |
|---|---|
| Alert | `DE-001 PowerShell Encoded Command` |
| Severity | High (`alert.severity = 4`) |
| Technique | T1059.001 Command and Scripting Interpreter: PowerShell |
| Tactic | Execution |
| Sigma rule(s) | `rules/sigma/T1059.001_powershell_encoded_command.yml` |
| SPL file | `rules/splunk/T1059.001_powershell_encoded_command.spl` |
| Test record | `tests/T1059.001_powershell_encoded_command.md` |
| Output columns | `_time`, `User`, `ProcessGuid`, `ProcessId`, `ParentImage`, `Image`, `CommandLine` |

**Purpose.** Detect PowerShell or pwsh started with an encoded command, without decoding the payload at search time. The switch must be a valid prefix of `-EncodedCommand` and be followed by a base64-shaped argument of at least 16 characters.

**How the query works.**

- Restrict to Sysmon Event ID 1 from `Microsoft-Windows-Sysmon/Operational`.
- Take the executable basename with `split(Image, "\\")`; keep only `powershell.exe` and `pwsh.exe` (this excludes `splunk-powershell.exe`).
- `regex` requires whitespace before the switch, one of the valid prefixes `e|ec|en|enc|enco|encod|encode|encoded|...|encodedcommand`, whitespace after the switch, an optional single quote, and at least 16 base64 characters. The trailing whitespace requirement stops `-Encoding` from matching.
- Return the process identity and command line, newest first.

**SPL (verbatim from `rules/splunk/T1059.001_powershell_encoded_command.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval proc = lower(mvindex(split(Image, "\\"), -1))
| where proc IN ("powershell.exe", "pwsh.exe")
| regex CommandLine="(?i)\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+'?[A-Za-z0-9+/=]{16,}"
| table _time User ProcessGuid ProcessId ParentImage Image CommandLine
| sort - _time
```

**Validation.** Manual encoded `Write-Output` test: 1 row. Negative `-Encoding UTF8` test: 0 rows. Atomic Red Team T1059.001-15 used `-E`, which v1 missed; after the prefix regex was added, the manual row and the atomic `-E` row matched (2 events). Deployed alert fired 2026-12-08 14:30:04 IST (High).

**Tuning notes and coverage limits.** The search does not decode base64; confirm payload content with PowerShell 4104, which captures the script block. `-EncodedArguments` and encoded content built under `-Command` are not covered. Tuning: prefix regex fixed the `-E` false negative, base64 length controls `-ExecutionPolicy`/`-ErrorAction` collisions, and an embedded double quote was removed after a Splunk parser error. The live saved search was aligned to this SPL on 2026-12-23.

### DE-002 - Ingress Tool Transfer

| Field | Value |
|---|---|
| Alert | `DE-002 Ingress Tool Transfer` |
| Severity | Medium (Splunk default severity 3; no explicit `alert.severity`) |
| Technique | T1105 Ingress Tool Transfer |
| Tactic | Command and Control |
| Sigma rule(s) | `rules/sigma/T1105_ingress_tool_transfer.yml` |
| SPL file | `rules/splunk/T1105_ingress_tool_transfer.spl` |
| Test record | `tests/T1105_ingress_tool_transfer.md` |
| Output columns | `first_seen`, `last_seen`, `User`, `Image`, `launched_with`, `dns_query`, `dest_host`, `dest_ip`, `dest_port`, `file_written` |

**Purpose.** Detect downloads performed with built-in Windows utilities (`certutil.exe`, `curl.exe`, `bitsadmin.exe`) and collapse all events for one process instance into a single row with launch, DNS, network and file evidence.

**How the query works.**

- Normalise `proc` and `cmd`, then keep rows where the process is `certutil.exe`, `curl.exe` or `bitsadmin.exe`.
- Classify the tool by its download switch: certutil `-urlcache`/`/urlcache` or `-verifyctl`/`/verifyctl`; curl ` -o `, `--output`, `-O` or `--remote-name`; bitsadmin `/transfer`.
- Keep Sysmon events 1 (process create), 3 (network connect), 11 (file create) and 22 (DNS query).
- A launch counts (`is_launch = 1`) only on Event ID 1 when the tool matched and the command line contains `http://` or `https://`.
- `stats` groups by `ProcessGuid, User, Image`; `download_flag = max(is_launch)` keeps groups that contain a real download launch and gathers `launched_with` (Event 1), `dns_query` (Event 22 `QueryName`), `dest_host`/`dest_ip`/`dest_port` (Event 3) and `file_written` (Event 11 `TargetFilename`), with `first_seen` and `last_seen`.
- Format the timestamps and sort oldest first.

**SPL (verbatim from `rules/splunk/T1105_ingress_tool_transfer.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| eval proc = lower(mvindex(split(Image, "\\"), -1)), cmd = lower(CommandLine)
| where proc IN ("certutil.exe", "curl.exe", "bitsadmin.exe")
| eval tool = case(
    proc="certutil.exe" AND (like(cmd, "%-urlcache%") OR like(cmd, "%/urlcache%") OR like(cmd, "%-verifyctl%") OR like(cmd, "%/verifyctl%")), "certutil",
    proc="curl.exe" AND (like(cmd, "% -o %") OR like(cmd, "%--output%") OR like(cmd, "%--remote-name%")), "curl",
    proc="bitsadmin.exe" AND like(cmd, "%/transfer%"), "bitsadmin")
| where EventCode IN (1, 3, 11, 22)
| eval is_launch = if(EventCode = 1 AND isnotnull(tool) AND (like(cmd, "%http://%") OR like(cmd, "%https://%")), 1, 0)
| stats max(is_launch) as download_flag
        values(eval(if(EventCode = 1, CommandLine, null()))) as launched_with
        values(eval(if(EventCode = 22, QueryName, null()))) as dns_query
        values(eval(if(EventCode = 3, DestinationHostname, null()))) as dest_host
        values(eval(if(EventCode = 3, DestinationIp, null()))) as dest_ip
        values(eval(if(EventCode = 3, DestinationPort, null()))) as dest_port
        values(eval(if(EventCode = 11, TargetFilename, null()))) as file_written
        min(_time) as first_seen
        max(_time) as last_seen
  by ProcessGuid, User, Image
| where download_flag = 1
| convert ctime(first_seen) ctime(last_seen)
| table first_seen last_seen User Image launched_with dns_query dest_host dest_ip dest_port file_written
| sort - first_seen
```

**Validation.** Atomic T1105-7 (`certutil -urlcache`) was blocked by Defender at process creation (Trojan:Win32/Ceprolad.A), so the certutil branch could not be exercised. Atomic T1105-18 (curl, harmless LICENSE.txt URL) produced 4 rows, one per launch. Negative commands (`curl --version`, `curl -s -I`, `bitsadmin /list`, `certutil -hashfile`) produced no rows. Manual bitsadmin produced a launch row only. Deployed alert fired 2026-12-15 12:45:59 IST (Medium).

**Tuning notes and coverage limits.** Under the SwiftOnSecurity Sysmon config, curl produced Events 1, 11 and 22 but no Event 3; DE-002 therefore reports DNS `QueryName` as the network indicator. Cached DNS lookups can leave `dns_query` blank on repeat runs. Bitsadmin transfers run inside `svchost.exe`, so network/file events carry a different `ProcessGuid` and are not correlated. The URL must appear in the command line. The `download_key` throttle idea in the tuning log is not implemented; the standard 60-minute alert-level throttle applies. The live saved search was aligned to this SPL on 2026-12-23.

### DE-003 - Suspicious Scheduled Task Creation

| Field | Value |
|---|---|
| Alert | `DE-003 Suspicious Scheduled Task Creation` |
| Severity | Medium (Splunk default severity 3) |
| Technique | T1053.005 Scheduled Task/Job: Scheduled Task |
| Tactic | Persistence, Privilege Escalation |
| Sigma rule(s) | `rules/sigma/T1053.005_suspicious_scheduled_task.yml` (Sysmon branch only) |
| SPL file | `rules/splunk/T1053.005_suspicious_scheduled_task.spl` |
| Test record | `tests/T1053.005_suspicious_scheduled_task.md` |
| Output columns | `_time`, `EventCode`, `task_key`, `TaskName`, `task_cmd`, `task_args`, `task_user`, `User`, `Image`, `CommandLine` |

**Purpose.** Detect scheduled task creation whose task command or task XML carries a suspicious payload token. The search combines the `schtasks.exe` command line (Sysmon) and the registered task XML (Security 4698), and extracts the task action fields for triage.

**How the query works.**

- Search both `Microsoft-Windows-Sysmon/Operational` and `Security` channels.
- Normalise the image basename and command line; copy `TaskContent` into `task_xml` and unescape `&lt;`, `&gt;` and `&amp;` because 4698 stores XML-escaped text; lower-case it into `xml`.
- `office_c2r = 1` when `schtasks.exe` runs with `/create`, `/xml`, a task name containing `\microsoft\office\`, an XML path containing `\programdata\microsoft\clicktorun\` and a `.xml` extension. This vendor registration pattern is the 2026-12-23 false-positive tune.
- `suspicious = 1` when either: (a) `schtasks.exe` with `/create`, `office_c2r = 0`, and any of `powershell`, `iex`, `frombase64string`, `-enc `, `mshta`, `rundll32`, `users\public`, `appdata`, `\temp`, `programdata` in the command line; or (b) Security 4698 whose unescaped XML contains the same tokens or `<hidden>true</hidden>`.
- Extract `task_cmd`, `task_args` and `task_user` from the XML with `rex` for `<Command>`, `<Arguments>` and `<UserId>`.
- `task_key = coalesce(TaskName, ProcessGuid, CommandLine)` labels which task or process produced the row. Table and sort newest first.

**SPL (verbatim from `rules/splunk/T1053.005_suspicious_scheduled_task.spl`).**

```
index=main sourcetype=XmlWinEventLog (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="XmlWinEventLog:Security")
| eval proc = lower(mvindex(split(coalesce(Image, ""), "\\"), -1))
| eval cmd = lower(coalesce(CommandLine, ""))
| eval task_xml = replace(coalesce(TaskContent, ""), "&lt;", "<")
| eval task_xml = replace(task_xml, "&gt;", ">")
| eval task_xml = replace(task_xml, "&amp;", "&")
| eval xml = lower(task_xml)
| eval office_c2r = if(proc = "schtasks.exe" AND like(cmd, "%/create%") AND like(cmd, "%/xml%") AND like(cmd, "%microsoft\\office\\%") AND like(cmd, "%\\programdata\\microsoft\\clicktorun\\%") AND like(cmd, "%.xml%"), 1, 0)
| eval suspicious = if(
      (proc = "schtasks.exe" AND office_c2r = 0 AND like(cmd, "%/create%") AND
        (like(cmd, "%powershell%") OR like(cmd, "%iex%") OR like(cmd, "%frombase64string%")
         OR like(cmd, "%-enc %") OR like(cmd, "%mshta%") OR like(cmd, "%rundll32%")
         OR like(cmd, "%users\public%") OR like(cmd, "%appdata%") OR like(cmd, "%\temp%")
         OR like(cmd, "%programdata%")))
      OR
      (EventCode = 4698 AND
        (like(xml, "%powershell%") OR like(xml, "%mshta%") OR like(xml, "%rundll32%")
         OR like(xml, "%users\public%") OR like(xml, "%appdata%") OR like(xml, "%\temp%")
         OR like(xml, "%programdata%") OR like(xml, "%<hidden>true</hidden>%")))
    , 1, 0)
| where suspicious = 1
| rex field=task_xml "(?i)<Command>(?<task_cmd>[^<]*)</Command>"
| rex field=task_xml "(?i)<Arguments>(?<task_args>[^<]*)</Arguments>"
| rex field=task_xml "(?i)<UserId>(?<task_user>[^<]*)</UserId>"
| eval task_key = coalesce(TaskName, ProcessGuid, CommandLine)
| table _time EventCode task_key TaskName task_cmd task_args task_user User Image CommandLine
| sort - _time
```

**Validation.** Security 4698 produced 0 events until `Other Object Access Events` success auditing was enabled. Atomic T1053.005-7 was blocked by Defender (Trojan:Win32/Commandrob.A!ml). Manual task `SOCLAB-T1053-manual` produced 2 rows: Sysmon EventCode 1 and Security 4698 with `task_cmd = powershell.exe`. Negative task `SOCLAB-negative` was present in 4698 telemetry (count 1) but did not match the rule. Alert fired 2026-12-16 21:02:47 IST. On 2026-12-23 the alert fired with 9 benign Microsoft Office Click-to-Run rows; after the `office_c2r` tune the same SPL returned 0 rows over 14:15-14:30 and 2 rows over the 12/16 positive window. Live saved search updated 2026-12-23 15:33:29 IST.

**Tuning notes and coverage limits.** Sigma covers only the Sysmon process-creation branch because a Sigma rule has one log source; the 4698 XML branch is a documented Splunk extension. Only task creation (4698) is covered, not modification (4700) or deletion (4699). The Office exclusion applies only to the Sysmon branch; the 4698 branch is unfiltered and still needs a suspicious token or `<Hidden>true</Hidden>`. `powershell` alone is a broad token; expect tuning in production. Sysmon Event 11 was not logged for the Tasks directory with this config.

### DE-004 - Registry Run Key Persistence

| Field | Value |
|---|---|
| Alert | `DE-004 Registry Run Key Persistence` |
| Severity | Medium (Splunk default severity 3) |
| Technique | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| Tactic | Persistence, Privilege Escalation |
| Sigma rule(s) | `rules/sigma/T1547.001_registry_run_key.yml` |
| SPL file | `rules/splunk/T1547.001_registry_run_key.spl` |
| Test record | `tests/T1547.001_registry_run_key.md` |
| Output columns | `_time`, `EventCode`, `User`, `ProcessGuid`, `Image`, `TargetObject`, `Details`, `writer_hit`, `value_hit` |

**Purpose.** Detect a Sysmon registry value set (Event ID 13) on a Run key when the writer is a script interpreter or `reg.exe`, or when the written value contains an interpreter, encoded/hidden command, download primitive or user-writable path.

**How the query works.**

- Restrict to Sysmon Event ID 13; keep `TargetObject` under `...\microsoft\windows\currentversion\run` or `...\policies\explorer\run` (the Run prefix also matches RunOnce, RunOnceEx, RunServices and RunServicesOnce).
- Writer branch: basename in `powershell.exe`, `pwsh.exe`, `reg.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`.
- Value branch: `Details` contains an interpreter, encoded/hidden switch, download primitive, or user-writable location (AppData, Temp, ProgramData, Downloads, Desktop, Users\Public, and environment-variable forms).
- Alert when `writer_hit = 1` OR (`value_hit = 1` AND the details do NOT contain `\programdata\package cache\`). The Package Cache exclusion is the 2026-12-18 false-positive tune; a writer hit still alerts.
- Table the raw evidence and both branch flags, newest first.

**SPL (verbatim from `rules/splunk/T1547.001_registry_run_key.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| eval proc = lower(mvindex(split(coalesce(Image, ""), "\\"), -1))
| eval object = lower(coalesce(TargetObject, ""))
| eval details = lower(coalesce(Details, ""))
| where like(object, "%\\microsoft\\windows\\currentversion\\run%") OR like(object, "%\\microsoft\\windows\\currentversion\\policies\\explorer\\run%")
| eval writer_hit = if(proc IN ("powershell.exe", "pwsh.exe", "reg.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"), 1, 0)
| eval value_hit = if(
      like(details, "%powershell%") OR like(details, "%pwsh%") OR like(details, "%iex%")
      OR like(details, "%frombase64string%") OR like(details, "%downloadstring%")
      OR like(details, "%webclient%") OR like(details, "%wscript%") OR like(details, "%cscript%")
      OR like(details, "%mshta%") OR like(details, "%rundll32%") OR like(details, "%regsvr32%")
      OR like(details, "%cmd /c%") OR like(details, "%-enc %") OR like(details, "%-windowstyle hidden%")
      OR like(details, "%-w hidden%") OR like(details, "%appdata%") OR like(details, "%temp%")
      OR like(details, "%userprofile%") OR like(details, "%programdata%")
      OR like(details, "%\\appdata%") OR like(details, "%\\users\\public%")
      OR like(details, "%\\temp%") OR like(details, "%\\programdata%")
      OR like(details, "%\\downloads%") OR like(details, "%\\desktop%"), 1, 0)
| where writer_hit = 1 OR (value_hit = 1 AND NOT like(details, "%\\programdata\\package cache\\%"))
| table _time EventCode User ProcessGuid Image TargetObject Details writer_hit value_hit
| sort - _time
```

**Validation.** Baseline (Last 24 hours) 0 rows. Atomic T1547.001-9 (SystemBC) hit both branches, 1 row; Atomic T1547.001-1 (`reg.exe` plain path) hit only the writer branch, 1 row; negative write to a non-Run key returned 0 rows. Alert fired 2026-12-16 23:15:36 IST. A leftover `socks5_powershell` value from incomplete atomic cleanup was removed manually on 12/17. VC_redist RunOnce false positives fired on 2026-12-17 13:00:19 and again on 2026-12-23 14:30:41 (the live alert still had the pre-12/18 SPL). After the live alert was updated on 2026-12-23 15:33:11 IST, the tuned SPL over Last 7 days returned 3 rows, all from the 12/16 test runs (two `socks5_powershell` writes and one `Atomic Red Team` write), with no 12/17 or 12/23 installer rows.

**Tuning notes and coverage limits.** Startup-folder drops, Winlogon keys and BootExecute are separate techniques and are not covered. The writer list leaves out `msiexec.exe` and `explorer.exe`; a clean non-user-writable value written by an installer service will not match. A Run/RunOnce value under Package Cache written by a non-interpreter is ignored; an interpreter writer still alerts. Registration is detected, not execution at logon. `TargetObject` carries the resolved user SID in HKCU.

### DE-005 - Suspicious Rundll32 Execution

| Field | Value |
|---|---|
| Alert | `DE-005 Suspicious Rundll32 Execution` |
| Severity | Medium (Splunk default severity 3) |
| Technique | T1218.011 System Binary Proxy Execution: Rundll32 |
| Tactic | Defense Evasion |
| Sigma rule(s) | `rules/sigma/T1218.011_suspicious_rundll32.yml` |
| SPL file | `rules/splunk/T1218.011_suspicious_rundll32.spl` |
| Test record | `tests/T1218.011_suspicious_rundll32.md` |
| Output columns | `_time`, `User`, `ProcessGuid`, `Image`, `CommandLine`, `dll_arg`, `reason`, `target_key` |

**Purpose.** Detect `rundll32.exe` command lines that are typical of proxy execution: scriptlets, remote URLs, ordinal exports, INF install handlers, file-protocol handlers, DLLs in user-writable paths, or non-DLL targets.

**How the query works.**

- Restrict to Sysmon Event ID 1 with image basename `rundll32.exe`.
- Extract `dll_arg`, the first token after `rundll32.exe` on the lower-cased command line.
- Set seven flags: `scriptlet` (`javascript:`/`vbscript:`), `remote` (`http://`/`https://`/`ftp://`), `ordinal` (`,#`), `inf` (`setupapi`/`syssetup`/`advpack`/`infdefaultinstall`), `protocol` (`url.dll,fileprotocolhandler` or `url.dll,openurl`), `userpath` (AppData, Users\Public, ProgramData, Windows\Temp, Temp, Downloads, Desktop), `nodll` (target argument has no `.dll`, `.cpl` or `.ocx`).
- `reason = case(...)` in the order `scriptlet`, `remote-url`, `ordinal-export`, `inf-install`, `file-protocol-handler`, `user-writable-path`, `non-dll-target`; the first true flag wins.
- `target_key = coalesce(dll_arg, CommandLine)` is carried in the output for grouping. Table and sort newest first.

**SPL (verbatim from `rules/splunk/T1218.011_suspicious_rundll32.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval proc = lower(mvindex(split(coalesce(Image, ""), "\\"), -1))
| where proc = "rundll32.exe"
| eval cmd = lower(coalesce(CommandLine, ""))
| rex field=cmd "rundll32[.]exe[^ ]*[ ]+(?<dll_arg>[^ ]+)"
| eval flag_scriptlet = if(like(cmd, "%javascript:%") OR like(cmd, "%vbscript:%"), 1, 0)
| eval flag_remote = if(like(cmd, "%http://%") OR like(cmd, "%https://%") OR like(cmd, "%ftp://%"), 1, 0)
| eval flag_ordinal = if(like(cmd, "%,#%"), 1, 0)
| eval flag_inf = if(like(cmd, "%setupapi%") OR like(cmd, "%syssetup%") OR like(cmd, "%advpack%") OR like(cmd, "%infdefaultinstall%"), 1, 0)
| eval flag_protocol = if(like(cmd, "%url.dll,fileprotocolhandler%") OR like(cmd, "%url.dll,openurl%"), 1, 0)
| eval flag_userpath = if(like(cmd, "%\\appdata\\%") OR like(cmd, "%\\users\\public\\%") OR like(cmd, "%\\programdata\\%") OR like(cmd, "%\\windows\\temp\\%") OR like(cmd, "%\\temp\\%") OR like(cmd, "%\\downloads\\%") OR like(cmd, "%\\desktop\\%"), 1, 0)
| eval flag_nodll = if(isnotnull(dll_arg) AND NOT like(dll_arg, "%.dll%") AND NOT like(dll_arg, "%.cpl%") AND NOT like(dll_arg, "%.ocx%"), 1, 0)
| eval reason = case(flag_scriptlet=1, "scriptlet", flag_remote=1, "remote-url", flag_ordinal=1, "ordinal-export", flag_inf=1, "inf-install", flag_protocol=1, "file-protocol-handler", flag_userpath=1, "user-writable-path", flag_nodll=1, "non-dll-target")
| where isnotnull(reason)
| eval target_key = coalesce(dll_arg, CommandLine)
| table _time User ProcessGuid Image CommandLine dll_arg reason target_key
| sort - _time
```

**Validation.** Baseline 0 rows. Atomic T1218.011-10 (non-DLL `.png` target in Downloads) returned 1 row labelled `user-writable-path`; T1218.011-6 (`syssetup.dll` INF handler) 1 row `inf-install`; T1218.011-15 (`url.dll,FileProtocolHandler calc.exe`) 1 row `file-protocol-handler`, repeated for the live alert. Negative T1218.011-12 (`Control_RunDLL` on a DLL outside user paths) 0 rows. T1218.011-2 (VBscript scriptlet) was blocked by Defender before process creation (ThreatID 2147725444). Alert fired 2026-12-17 19:17:40 IST (Medium).

**Tuning notes and coverage limits.** A renamed `rundll32.exe` is missed because the rule keys on the image basename. `Control_RunDLL`/`OpenAs_RunDLL` on files outside the user-writable list is not flagged (CVE-2021-40444-shaped abuse is a future branch). Legitimate INF installers, printer UI and updater DLLs in user paths can match. The rule reports process creation, not whether the DLL loaded. The live saved search was aligned to this SPL on 2026-12-23.

### DE-006 - LSASS Memory Access

| Field | Value |
|---|---|
| Alert | `DE-006 LSASS Memory Access` |
| Severity | High (`alert.severity = 4`) |
| Technique | T1003.001 OS Credential Dumping: LSASS Memory |
| Tactic | Credential Access |
| Sigma rule(s) | `rules/sigma/T1003.001_lsass_access.yml` |
| SPL file | `rules/splunk/T1003.001_lsass_access.spl` |
| Test record | `tests/T1003.001_lsass_access.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `tgt`, `ga`, `cmd`, `CallTrace`, `target_key` |

**Purpose.** Detect either a process opening `lsass.exe` with memory-read access rights (Sysmon Event ID 10) or the launch of tooling/command lines commonly used to dump LSASS memory (Sysmon Event ID 1).

**How the query works.**

- `lsass-access` (Event 10): `TargetImage` ends with `\lsass.exe`; `GrantedAccess` is one of `0x1010`, `0x1410`, `0x1418`, `0x1438`, `0x143a`, `0x1fffff`; the source image is not allowlisted (Defender `MsMpEng.exe`, Splunk `splunkd.exe`, and core System32 processes `csrss`, `wininit`, `services`, `winlogon`, `smss`, `taskhostw`, `svchost`, `lsass` by full path suffix). Benign query-only masks (`0x1000`, `0x2000`, `0x101000`) are not in the list.
- `dump-tooling` (Event 1): `procdump.exe`/`procdump64.exe` with `lsass`; `rundll32.exe` with `comsvcs` and `minidump`; `createdump.exe`; `out-minidump` or `minidumpwritedump` with `lsass`; `mimikatz.exe` with `sekurlsa`.
- `reason` is the first matching branch (`lsass-access` before `dump-tooling`). `actor` is `SourceUser` or `User`; `src` is `SourceImage` or `Image`; `target_key` is `src|ga` for access rows or `src|cmd` for tool rows.
- Table the evidence, newest first.

**SPL (verbatim from `rules/splunk/T1003.001_lsass_access.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| eval src = lower(coalesce(SourceImage, Image, ""))
| eval tgt = lower(coalesce(TargetImage, ""))
| eval ga = lower(coalesce(GrantedAccess, ""))
| eval cmd = lower(coalesce(CommandLine, ""))
| eval allow_src = if(like(src, "%\\msmpeng.exe") OR like(src, "%\\splunk\\bin\\splunkd.exe") OR like(src, "%\\windows\\system32\\csrss.exe") OR like(src, "%\\windows\\system32\\wininit.exe") OR like(src, "%\\windows\\system32\\services.exe") OR like(src, "%\\windows\\system32\\winlogon.exe") OR like(src, "%\\windows\\system32\\smss.exe") OR like(src, "%\\windows\\system32\\taskhostw.exe") OR like(src, "%\\windows\\system32\\svchost.exe") OR like(src, "%\\windows\\system32\\lsass.exe"), 1, 0)
| eval access_hit = if(EventCode=10 AND like(tgt, "%\\lsass.exe") AND ga IN ("0x1010", "0x1410", "0x1418", "0x1438", "0x143a", "0x1fffff") AND allow_src=0, 1, 0)
| eval tool_hit = if(EventCode=1 AND (like(src, "%\\procdump.exe") OR like(src, "%\\procdump64.exe")) AND like(cmd, "%lsass%"), 1, 0)
| eval tool_hit = if(EventCode=1 AND like(src, "%\\rundll32.exe") AND like(cmd, "%comsvcs%") AND like(cmd, "%minidump%"), 1, tool_hit)
| eval tool_hit = if(EventCode=1 AND like(src, "%\\createdump.exe"), 1, tool_hit)
| eval tool_hit = if(EventCode=1 AND (like(cmd, "%out-minidump%") OR like(cmd, "%minidumpwritedump%")) AND like(cmd, "%lsass%"), 1, tool_hit)
| eval tool_hit = if(EventCode=1 AND like(src, "%\\mimikatz.exe") AND like(cmd, "%sekurlsa%"), 1, tool_hit)
| eval reason = case(access_hit=1, "lsass-access", tool_hit=1, "dump-tooling")
| where isnotnull(reason)
| eval actor = coalesce(SourceUser, User)
| eval src = coalesce(SourceImage, Image)
| eval target_key = if(access_hit=1, src + "|" + ga, src + "|" + cmd)
| table _time reason EventCode actor src tgt ga cmd CallTrace target_key
| sort - _time
```

**Validation.** Prerequisite: the SwiftOnSecurity Sysmon config had an empty ProcessAccess include (no Event ID 10); an include rule for `C:\Windows\System32\lsass.exe` was added and confirmed by Event ID 16. With LSA protection on, a `rundll32 comsvcs.dll, MiniDump` launch was logged as `dump-tooling` (1 row) but the dump was blocked. With LSA protection temporarily off (then restored and rebooted), a probe produced 2 Event ID 10 rows (`0x1010`, `0x1fffff`) for `lsass-access`. First tuning run returned 222 rows, almost all `splunkd.exe`; after allowlisting `splunkd.exe` and boot/logon System32 processes, the window returned 3 rows. Live fire produced 2 rows at 20:34:46; alert fired 2026-12-21 20:45:26 IST (High). LSA protection was restored to `RunAsPPL = 2`, `RunAsPPLBoot = 2`.

**Tuning notes and coverage limits.** Event ID 10 requires the Sysmon ProcessAccess rule and logs only successful opens; with LSA protection enabled a blocked attempt produces no Event 10, so the alert is silent while the OS blocks the dump. The path-suffix allowlist means code injected into an allowlisted image (e.g. real `svchost.exe`) would not fire the access branch; pair with service-creation and image-load monitoring in production. `procdump` and `mimikatz` were not run on this host. A dump by PID only has no `lsass` token and is caught by branch A only on hosts without LSA protection. `createdump.exe` is matched by image alone and can be noisy.

### DE-007 - Windows Defender Tampering

| Field | Value |
|---|---|
| Alert | `DE-007 Windows Defender Tampering` |
| Severity | High (`alert.severity = 4`) |
| Technique | T1562.001 Impair Defenses: Disable or Modify Tools |
| Tactic | Defense Evasion |
| Sigma rule(s) | `rules/sigma/T1562.001_defender_tamper_command.yml` (Sysmon Event 1)<br>`rules/sigma/T1562.001_defender_tamper_config.yml` (Defender 5007/1116/1117) |
| SPL file | `rules/splunk/T1562.001_defender_tamper.spl` |
| Test record | `tests/T1562.001_defender_tamper.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `detail`, `target_key` |

**Purpose.** Detect attempts to weaken Microsoft Defender from three angles: the tampering command line (Sysmon), the resulting Defender configuration change (Event 5007), and tamper attempts Defender blocked and recorded (Events 1116/1117).

**How the query works.**

- Search both `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-Windows Defender/Operational`.
- `tamper-command` (Event 1): PowerShell `Add/Set/Remove-MpPreference` with `-Exclusion*` or `-Disable*`; `sc.exe`/`net.exe`/`net1.exe` acting on `WinDefend`, `WdNisSvc` or `SecurityHealthService` with stop/config/delete/pause/disabled; PowerShell `Stop-Service`/`Set-Service`/`sc`/`net` equivalents; `reg.exe add/delete` on a Windows Defender key with Disable or Exclusion; `MpCmdRun.exe -RemoveDefinitions`.
- `defender-config` (Event 5007): `New_Value` contains `\exclusions\` or matches `\disable... = 0x1`. `Old_Value` is ignored, so removing an exclusion or re-enabling protection does not alert.
- `tamper-blocked` (Events 1116/1117): `Threat_Name` contains `mptamper`.
- `reason` is the first true branch in the order `tamper-command`, `defender-config`, `tamper-blocked`. `actor`, `src`, `detail` and `target_key` are built per branch. Table and sort newest first.

**SPL (verbatim from `rules/splunk/T1562.001_defender_tamper.spl`).**

```
index=main sourcetype=XmlWinEventLog (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="XmlWinEventLog:Microsoft-Windows-Windows Defender/Operational")
| eval proc = lower(mvindex(split(coalesce(Image, ""), "\\"), -1))
| eval cmd = lower(coalesce(CommandLine, ""))
| eval newv = lower(coalesce(New_Value, ""))
| eval threat = lower(coalesce(Threat_Name, ""))
| eval tamper_cmd = if(EventCode=1 AND proc IN ("powershell.exe", "pwsh.exe") AND (like(cmd, "%add-mppreference%") OR like(cmd, "%set-mppreference%") OR like(cmd, "%remove-mppreference%")) AND (like(cmd, "%-exclusion%") OR like(cmd, "%-disable%")), 1, 0)
| eval tamper_cmd = if(EventCode=1 AND proc IN ("sc.exe", "net.exe", "net1.exe") AND (like(cmd, "%windefend%") OR like(cmd, "%wdnissvc%") OR like(cmd, "%securityhealthservice%")) AND (like(cmd, "% stop %") OR like(cmd, "% config %") OR like(cmd, "% delete %") OR like(cmd, "% pause %") OR like(cmd, "%disabled%")), 1, tamper_cmd)
| eval tamper_cmd = if(EventCode=1 AND proc IN ("powershell.exe", "pwsh.exe") AND (like(cmd, "%windefend%") OR like(cmd, "%wdnissvc%") OR like(cmd, "%securityhealthservice%")) AND (like(cmd, "%stop-service%") OR like(cmd, "%set-service%") OR like(cmd, "%sc.exe stop%") OR like(cmd, "%sc.exe config%") OR like(cmd, "%net stop%") OR like(cmd, "%-startuptype disabled%")), 1, tamper_cmd)
| eval tamper_cmd = if(EventCode=1 AND proc="reg.exe" AND like(cmd, "%windows defender%") AND (like(cmd, "%add%") OR like(cmd, "%delete%")) AND (like(cmd, "%disable%") OR like(cmd, "%exclusion%")), 1, tamper_cmd)
| eval tamper_cmd = if(EventCode=1 AND proc="mpcmdrun.exe" AND like(cmd, "%-removedefinitions%"), 1, tamper_cmd)
| eval cfg_hit = if(EventCode=5007 AND (like(newv, "%\\exclusions\\%") OR like(newv, "%\\disable% = 0x1")), 1, 0)
| eval block_hit = if(EventCode IN (1116, 1117) AND like(threat, "%mptamper%"), 1, 0)
| eval reason = case(tamper_cmd=1, "tamper-command", cfg_hit=1, "defender-config", block_hit=1, "tamper-blocked")
| where isnotnull(reason)
| eval actor = coalesce(User, Detection_User, "")
| eval src = case(tamper_cmd=1, Image, cfg_hit=1, coalesce(Product_Name, "Windows Defender"), block_hit=1, Threat_Name)
| eval detail = case(tamper_cmd=1, CommandLine, cfg_hit=1, New_Value, block_hit=1, coalesce(Path, "") + " | action=" + coalesce(Action_Name, ""))
| eval target_key = case(tamper_cmd=1, lower(Image) + "|" + lower(CommandLine), cfg_hit=1, "defender-config|" + newv, block_hit=1, "tamper-blocked|" + threat + "|" + lower(coalesce(Path, "")))
| table _time reason EventCode actor src detail target_key
| sort - _time
```

**Validation.** Exclusion add/remove from a `.ps1` file wrote Defender 5007 (add with `New_Value`, remove with only `Old_Value`); the Sysmon Event 1 row showed only the script path, so `defender-config` caught it. `sc.exe stop WinDefend` was blocked by Defender before process creation (1116/1117 Trojan:Win32/MpTamperSrvDisableAV.H, no Sysmon Event 1), caught by `tamper-blocked`. Tuned SPL over Today (25,715 events in the two channels) returned 4 rows from the test only, excluding 49 routine 5007 rows and 20 prior 1116 rows. Live fire (inline `Add-MpPreference -ExclusionPath`) produced 2 rows (`tamper-command` + `defender-config`); alert fired 2026-12-21 23:00:05 IST (High) with `result_count=2`. An earlier 22:20 live fire was missed by the 22:30 run because the hot bucket had not flushed; repeating at 22:45 fired at 23:00. Exclusion removed and WinDefend Running verified after tests.

**Tuning notes and coverage limits.** Two Sigma rules are required because process creation (Sysmon) and Defender Operational events are different log sources; one SPL alert unions them. Defender field names from `renderXml=1` use underscores (`New_Value`, `Threat_Name`, `Action_Name`), confirmed with `transpose`/`stats` field checks. 5007 is high-volume, so only `New_Value` for exclusions or a Disable switch set to 0x1 is matched. Legitimate admin exclusions will fire in production and need an allowlist.

### DE-008 - Windows WMI Execution

| Field | Value |
|---|---|
| Alert | `DE-008 Windows WMI Execution` |
| Severity | High (`alert.severity = 4`) |
| Technique | T1047 Windows Management Instrumentation |
| Tactic | Execution |
| Sigma rule(s) | `rules/sigma/T1047_wmi_execution.yml` |
| SPL file | `rules/splunk/T1047_wmi_execution.spl` |
| Test record | `tests/T1047_wmi_execution.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `detail`, `target_key` |

**Purpose.** Detect WMI process execution from both the caller's command line and the resulting child process under `WmiPrvSE.exe`.

**How the query works.**

- Restrict to Sysmon Event ID 1.
- `wmi-child`: `ParentImage` ends with `\wmiprvse.exe` and the child is not allowlisted (`wmiprvse.exe`, `wmiapsrv.exe`, `werfault.exe`, `conhost.exe`, `taskhostw.exe`, `dllhost.exe`).
- `wmi-command`: command line contains `Invoke-CimMethod` or `Invoke-WmiMethod` with `Win32_Process` and `Create`; or `wmic` + `process` + `call` + `create`; or `[wmiclass]` + `Win32_Process` + `Create`.
- `reason` is `wmi-child` when true, otherwise `wmi-command`. `src` is `ParentImage` for child rows and `Image` for command rows; `detail` is the command line; `target_key` is `wmi-child|<proc>` or `wmi-command|<image>|<cmd>`. Table, sort newest first.

**SPL (verbatim from `rules/splunk/T1047_wmi_execution.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval proc = lower(mvindex(split(coalesce(Image, ""), "\\"), -1))
| eval parent = lower(coalesce(ParentImage, ""))
| eval cmd = lower(coalesce(CommandLine, ""))
| eval wmi_child = if(like(parent, "%\\wmiprvse.exe") AND NOT proc IN ("wmiprvse.exe", "wmiapsrv.exe", "werfault.exe", "conhost.exe", "taskhostw.exe", "dllhost.exe"), 1, 0)
| eval wmi_cmd = if((like(cmd, "%invoke-cimmethod%") OR like(cmd, "%invoke-wmimethod%")) AND like(cmd, "%win32_process%") AND like(cmd, "%create%"), 1, 0)
| eval wmi_cmd = if(like(cmd, "%wmic%") AND like(cmd, "%process%") AND like(cmd, "%call%") AND like(cmd, "%create%"), 1, wmi_cmd)
| eval wmi_cmd = if(like(cmd, "%[wmiclass]%") AND like(cmd, "%win32_process%") AND like(cmd, "%create%"), 1, wmi_cmd)
| eval reason = case(wmi_child=1, "wmi-child", wmi_cmd=1, "wmi-command")
| where isnotnull(reason)
| eval actor = coalesce(User, "")
| eval src = if(wmi_child=1, ParentImage, Image)
| eval detail = CommandLine
| eval target_key = if(wmi_child=1, "wmi-child|" + proc, "wmi-command|" + lower(Image) + "|" + cmd)
| table _time reason EventCode actor src detail target_key
| sort - _time
```

**Validation.** Baseline over Last 7 days: 0 rows. `wmic.exe` is not installed on Windows 11 26H2, so the manual equivalent of Atomic T1047 #5 used non-elevated `Invoke-CimMethod -ClassName Win32_Process -MethodName Create`, producing 2 rows: `wmi-command` on the caller `powershell.exe` and `wmi-child` on the `cmd.exe` spawned by `WmiPrvSE.exe`. Alert saved 2026-12-22 14:07:35 IST and fired at the 14:15:28 slot (High) with `result_count=1` showing only `wmi-command`, because the child landed just beyond the window boundary. Rechecks produced both rows on every run (child 1.3-1.6 s after caller). The 14:30 and 14:45 runs returned `result_count=1` with `suppressed=1` under the 60-minute throttle.

**Tuning notes and coverage limits.** Only Sysmon Event ID 1 is covered; WMI reconnaissance that creates no process is out of scope. VBScript/COM callers, C# and encoded commands do not show the `wmi-command` tokens but `wmi-child` still catches the spawned process. The allowlist has not been exercised by real management agents on this host. A wrapper PowerShell whose command line embeds the `Invoke-CimMethod` text also matches by substring, by design. Remote WMI execution requires the rule on the target host. Start live tests mid-window so caller and child share a scheduled window.

### DE-009 - Ransomware File Encryption

| Field | Value |
|---|---|
| Alert | `DE-009 Ransomware File Encryption` |
| Severity | High (`alert.severity = 4`) |
| Technique | T1486 Data Encrypted for Impact |
| Tactic | Impact |
| Sigma rule(s) | `rules/sigma/T1486_ransomware_file_artifacts.yml` (Sigma emits one event per matching file; the Splunk SPL applies the threshold) |
| SPL file | `rules/splunk/T1486_ransomware_encryption.spl` |
| Test record | `tests/T1486_ransomware_encryption.md` |
| Output columns | `reason`, `Image`, `files`, `events`, `first_seen`, `last_seen`, `actors`, `sample_target` |

**Purpose.** Detect ransomware file artifacts from Sysmon Event ID 11: a ransom note, or a burst of files renamed with a known ransomware extension by one image.

**How the query works.**

- Restrict to Sysmon Event ID 11. Derive basename `base` and final suffix `ext` from the lower-cased `TargetFilename`.
- `is_ext = 1` when `ext` is one of the 31 known ransomware extensions (`.akira`, `.locked`, `.lockbit`, `.encrypted`, `.enc`, ... `.darkside`).
- `is_note = 1` when `ext` is `.txt`, `.hta`, `.html` or `.htm` and the basename contains `decrypt`, `ransom`, `recover`, `restore`, `your_files`, or (`readme` with `akira`, `decrypt`, `recover` or `restore`).
- Keep rows matching either test, then `stats count as events, dc(TargetFilename) as files, earliest/latest(_time), latest(TargetFilename) as sample_target, values(User) as actors` grouped by `reason, Image`.
- Keep rows where `reason = "ransom-note"` (one file is enough) OR (`reason = "mass-ransom-extension"` AND `files >= 20`). Format first/last seen and table.

**SPL (verbatim from `rules/splunk/T1486_ransomware_encryption.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| eval target = lower(coalesce(TargetFilename, ""))
| eval base = mvindex(split(target, "\\"), -1)
| eval ext = "." + mvindex(split(base, "."), -1)
| eval is_ext = if(ext IN (".akira", ".locked", ".lockbit", ".encrypted", ".enc", ".crypt", ".crypted", ".conti", ".ryk", ".dharma", ".phobos", ".wcry", ".wncry", ".zepto", ".cerber", ".locky", ".revil", ".sodinokibi", ".maze", ".ragnar", ".avos", ".mallox", ".blackcat", ".royal", ".clop", ".blackbasta", ".rhysida", ".babuk", ".hive", ".blackmatter", ".darkside"), 1, 0)
| eval is_note = if(ext IN (".txt", ".hta", ".html", ".htm") AND (like(base, "%decrypt%") OR like(base, "%ransom%") OR like(base, "%recover%") OR like(base, "%restore%") OR like(base, "%your_files%") OR (like(base, "%readme%") AND (like(base, "%akira%") OR like(base, "%decrypt%") OR like(base, "%recover%") OR like(base, "%restore%")))), 1, 0)
| where is_ext=1 OR is_note=1
| eval reason = if(is_note=1, "ransom-note", "mass-ransom-extension")
| eval actor = coalesce(User, "")
| stats count as events dc(TargetFilename) as files earliest(_time) as first_seen latest(_time) as last_seen latest(TargetFilename) as sample_target values(actor) as actors by reason, Image
| where reason="ransom-note" OR (reason="mass-ransom-extension" AND files >= 20)
| eval first_seen = strftime(first_seen, "%Y-%m-%d %H:%M:%S"), last_seen = strftime(last_seen, "%Y-%m-%d %H:%M:%S")
| table reason Image files events first_seen last_seen actors sample_target
```

**Validation.** Baseline over Last 7 days: 1,779 Event ID 11 events, 1,676 distinct targets, 45 images, 3 users; targeted match query 0 rows. Atomic T1486 #10 (100 x 1 MB to `C:\`, elevated) was adapted to a safe non-elevated test: 25 x 1 KB dummy `.akira` files plus `akira_readme.txt` in `Downloads\de009-test` (no real encryption). 26 Event ID 11 events produced 2 rows: `mass-ransom-extension` (files 25, events 25) and `ransom-note` (files 1). Test folder removed afterwards. Alert saved 2026-12-22 19:45:27 IST; the test was repeated at 19:46:37 and the 20:00 scheduled run fired 20:01:14 (High) with `result_count=2`, `run_time=66.9 s`.

**Tuning notes and coverage limits.** Sysmon Event ID 11 coverage is the limit: SwiftOnSecurity logs Downloads and targeted risky extensions, not every write in Documents or AppData. The extension list is finite; unknown extensions, in-place encryption and unlisted suffix double extensions are missed. The 20-distinct-file threshold can be evaded by slow encryption or a burst straddling the 15-minute window; run more frequently or over overlapping windows in production. Ransom-note names are heuristic. No content/entropy inspection. T1490 (shadow-copy or backup destruction) is not covered.

### DE-010 - RDP Client Activity

| Field | Value |
|---|---|
| Alert | `DE-010 RDP Client Activity` |
| Severity | Medium (Splunk default severity 3) |
| Technique | T1021.001 Remote Services: Remote Desktop Protocol |
| Tactic | Lateral Movement |
| Sigma rule(s) | `rules/sigma/T1021.001_rdp_client.yml` (Sysmon EID 1)<br>`rules/sigma/T1021.001_rdp_network.yml` (Sysmon EID 3) |
| SPL file | `rules/splunk/T1021.001_rdp_activity.spl` |
| Test record | `tests/T1021.001_rdp_activity.md` |
| Output columns | `_time`, `reason`, `EventCode`, `actor`, `src`, `detail`, `target_key` |

**Purpose.** Detect outbound RDP activity from this host: a known RDP client process launch, or an outbound network connection to TCP 3389 by any process.

**How the query works.**

- Search Sysmon Events 1 and 3 from `Microsoft-Windows-Sysmon/Operational`.
- `rdp-client`: Event ID 1 where the image basename is `mstsc.exe`, `msrdc.exe`, `wfreerdp.exe`, `xfreerdp.exe` or `rdesktop.exe`.
- `rdp-network`: Event ID 3 where `DestinationPort = 3389` and `Initiated` is true (outbound side only).
- Keep rows matching either, set `reason` to `rdp-client` or `rdp-network`, `actor = User`, `src = Image`, `detail` = full command line for client rows or `DestinationIp:DestinationPort initiated=<value>` for network rows.
- `target_key` is `rdp-client|<image>|<cmdline>` or `rdp-network|<image>|<dest_ip>:<port>`. Table and sort newest first.

**SPL (verbatim from `rules/splunk/T1021.001_rdp_activity.spl`).**

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=1 OR EventCode=3)
| eval proc = lower(mvindex(split(coalesce(Image, ""), "\\"), -1))
| eval rdp_client = if(EventCode=1 AND proc IN ("mstsc.exe", "msrdc.exe", "wfreerdp.exe", "xfreerdp.exe", "rdesktop.exe"), 1, 0)
| eval rdp_net = if(EventCode=3 AND tonumber(DestinationPort)=3389 AND lower(tostring(Initiated))="true", 1, 0)
| where rdp_client=1 OR rdp_net=1
| eval reason = if(rdp_client=1, "rdp-client", "rdp-network")
| eval actor = coalesce(User, "")
| eval src = Image
| eval detail = if(rdp_client=1, CommandLine, coalesce(DestinationIp, "") + ":" + tostring(DestinationPort) + " initiated=" + tostring(Initiated))
| eval target_key = if(rdp_client=1, "rdp-client|" + lower(Image) + "|" + lower(coalesce(CommandLine, "")), "rdp-network|" + lower(Image) + "|" + lower(coalesce(DestinationIp, "")) + ":" + tostring(DestinationPort))
| table _time reason EventCode actor src detail target_key
| sort - _time
```

**Validation.** Sysmon Event ID 3 field check showed data present (2 distinct ports, 52 distinct destination IPs, `Initiated` both true and false). Baseline over Last 7 days: 0 matches. Safe live rounds: `mstsc /v:127.0.0.1` refused (only Event 1); IPv4 loopback listener accepted but produced no Event 3 because the SwiftOnSecurity config excludes `127.0.0.1`; IPv6 loopback listener on `[::1]:3389` plus `mstsc /v:[::1]` produced Event 1 at 20:31:51 and Event 3 at 20:31:54 (plus a listener-side Event 3 from `powershell.exe`, excluded by `Initiated = true`). Final SPL over Today returned 4 rows (3 `rdp-client`, 1 `rdp-network`). Alert saved 2026-12-22 20:46:22 IST; IPv6-loopback live test between 20:47 and 21:00 produced 2 rows; scheduled run fired 21:00:11.424 IST (Medium, Digest) with `result_count=2`, `suppressed=0`, `run_time=9.52 s`.

**Tuning notes and coverage limits.** Outbound/client side only. The host is Windows 11 Home with the RDP server disabled, so inbound RDP logon detection (Security 4624 logon type 10/7, 4625, TerminalServices 1149/21) is excluded and recorded as a coverage limit. `rdp-network` covers only fixed port 3389 and is blind to non-default ports, RD Gateway and Sysmon loopback excludes (e.g. 127.0.0.1). `rdp-client` keys on five known image names; renamed clients are caught only by `rdp-network`. Legitimate administrator RDP use will alert and needs allowlisting in production. The live saved search was aligned to this SPL on 2026-12-23.


## Part 2 - Dashboard queries

The dashboard is defined in `dashboards/detection_engineering_pipeline.xml` (Splunk Classic Simple XML). It has three rows and five panels: four table panels backed by searches and one static HTML panel ("How to read this dashboard") with no query. The XML stores `>` as `&gt;`; the queries below are shown as Splunk parses them. Screenshots are `docs/Screenshots/19-dashboard.png`, `19b-dashboard.png` and `19c-dashboard.png`.

| # | Panel | Time range | Output |
|---|---|---|---|
| 1 | Detection coverage | `-24h@h` to `now` (not meaningful for `makeresults`) | `ID`, `Technique`, `Tactic`, `Alert`, `Severity`, `Branches`, `Sources` |
| 2 | Scheduled alert health | `-24h@h` to `now` | `Alert`, `Runs`, `With_Results`, `Suppressed`, `Avg_Run_s`, `Max_Run_s` |
| 3 | Triggered alerts | `-7d@d` to `now` | `Time`, `Alert`, `Severity`, `Mode` |
| 4 | Telemetry channels | `-24h@h` to `now` | `channel`, `Events` |


### Dashboard query 1 - Detection coverage - DE-001 to DE-010 (all validated, alerts live)

**Panel meaning.** Coverage matrix. `makeresults count=10` builds ten rows; `streamstats` numbers them 1 to 10; `case()` maps each row to its ID, technique, tactic, alert name, severity, branches and source events. `sort` and `table` present the catalog view. This panel does not query event data; it is the at-a-glance summary of what was built and validated. The time picker for this panel is `-24h@h` to `now`, which does not affect `makeresults`.

**SPL.**

```
| makeresults count=10
| streamstats count as n
| eval ID=case(n=1,"DE-001", n=2,"DE-002", n=3,"DE-003", n=4,"DE-004", n=5,"DE-005", n=6,"DE-006", n=7,"DE-007", n=8,"DE-008", n=9,"DE-009", n=10,"DE-010")
| eval Technique=case(n=1,"T1059.001 PowerShell", n=2,"T1105 Ingress Tool Transfer", n=3,"T1053.005 Scheduled Task", n=4,"T1547.001 Registry Run Keys", n=5,"T1218.011 Rundll32", n=6,"T1003.001 LSASS Memory", n=7,"T1562.001 Impair Defenses", n=8,"T1047 WMI Execution", n=9,"T1486 Data Encrypted for Impact", n=10,"T1021.001 Remote Desktop Protocol")
| eval Tactic=case(n=1,"Execution", n=2,"Command and Control", n=3 OR n=4,"Persistence, PrivEsc", n=5 OR n=7,"Defense Evasion", n=6,"Credential Access", n=8,"Execution", n=9,"Impact", n=10,"Lateral Movement")
| eval Alert=case(n=1,"DE-001 PowerShell Encoded Command", n=2,"DE-002 Ingress Tool Transfer", n=3,"DE-003 Suspicious Scheduled Task Creation", n=4,"DE-004 Registry Run Key Persistence", n=5,"DE-005 Suspicious Rundll32 Execution", n=6,"DE-006 LSASS Memory Access", n=7,"DE-007 Windows Defender Tampering", n=8,"DE-008 Windows WMI Execution", n=9,"DE-009 Ransomware File Encryption", n=10,"DE-010 RDP Client Activity")
| eval Severity=case(n=1 OR n=6 OR n=7 OR n=8 OR n=9, "High", true(), "Medium")
| eval Branches=case(n=1,"Encoded PowerShell process + base64 payload; 4104 script block", n=2,"certutil/curl/bitsadmin + URL; DNS 22, file 11, net 3 via ProcessGuid", n=3,"schtasks /create tokens (Sysmon 1) + Security 4698 TaskContent", n=4,"Run key write (EID 13): writer process OR suspicious value", n=5,"7 flags: scriptlet, remote-url, ordinal, inf, protocol, userpath, nodll", n=6,"lsass-access (EID 10) + dump-tooling (EID 1)", n=7,"tamper-command + defender-config + tamper-blocked", n=8,"wmi-child + wmi-command (EID 1)", n=9,"ransom-note + mass-ransom-extension (20+ files)", n=10,"rdp-client (EID 1) + rdp-network (EID 3, 3389 Initiated=true)")
| eval Sources=case(n=1,"Sysmon 1, PowerShell 4104", n=2,"Sysmon 1, 22, 11, 3", n=3,"Sysmon 1, Security 4698", n=4,"Sysmon 13", n=5,"Sysmon 1", n=6,"Sysmon 10, 1", n=7,"Sysmon 1, Defender 5007/1116/1117", n=8,"Sysmon 1", n=9,"Sysmon 11", n=10,"Sysmon 1, 3")
| sort n
| table ID Technique Tactic Alert Severity Branches Sources
```


### Dashboard query 2 - Scheduled alert health - Last 24 hours

**Panel meaning.** Scheduled alert health. Searches Splunk's internal scheduler log for saved searches named `DE-*` over the last 24 hours. `stats` counts total runs, runs with results (`result_count > 0`), runs suppressed by the throttle (`suppressed=1`), and average/maximum run time per alert. It shows whether the ten scheduled alerts are actually running and how long they take. `With_Results` counts runs that returned rows, including those later suppressed by the throttle.

**SPL.**

```
index=_internal sourcetype=scheduler savedsearch_name="DE-*"
| stats count as Runs, sum(eval(if(tonumber(result_count)>0,1,0))) as With_Results, sum(eval(if(suppressed=1,1,0))) as Suppressed, avg(run_time) as Avg_Run_s, max(run_time) as Max_Run_s by savedsearch_name
| eval Avg_Run_s=round(Avg_Run_s,1), Max_Run_s=round(Max_Run_s,1)
| rename savedsearch_name as Alert
| table Alert Runs With_Results Suppressed Avg_Run_s Max_Run_s
| sort Alert
```


### Dashboard query 3 - Triggered alerts - Last 7 days

**Panel meaning.** Triggered alerts history. Searches the internal audit index for `action="alert_fired"` events whose saved-search name matches `DE-*` over the last 7 days (the retention of the Triggered Alerts UI). `trigger_time` is formatted for display; `severity` 4 is labelled High, 3 Medium, 2 Low (with a fallback to the raw value); `digest_mode=1` is labelled Digest, otherwise Per result. `rename`/`table`/`sort` present newest first. The output should match the Triggered Alerts page in Splunk.

**SPL.**

```
index=_audit action="alert_fired" ss_name="DE-*"
| eval Alert_Time=strftime(trigger_time, "%Y-%m-%d %H:%M:%S")
| eval Severity_Label=case(tonumber(severity)=4, "High", tonumber(severity)=3, "Medium", tonumber(severity)=2, "Low", true(), tostring(severity))
| eval Mode=if(tonumber(digest_mode)=1, "Digest", "Per result")
| rename ss_name as Alert, Alert_Time as Time, Severity_Label as Severity
| table Time Alert Severity Mode
| sort - Time
```


### Dashboard query 4 - Telemetry channels - Last 24 hours

**Panel meaning.** Telemetry channels. Counts `XmlWinEventLog` events in `index=main` over the last 24 hours, strips the `XmlWinEventLog:` prefix from `source` to get the channel name, and displays events per channel, largest first. It verifies the five expected inputs are flowing: Security, Sysmon, PowerShell, System and Windows Defender Operational. Counts vary with host activity.

**SPL.**

```
index=main sourcetype=XmlWinEventLog
| eval channel=replace(source, "XmlWinEventLog:", "")
| stats count as Events by channel
| sort - Events
```


The `index=_internal` and `index=_audit` searches require no data-model changes and are read-only Splunk telemetry. In a production deployment with a different index name, replace `index=main` in the coverage-independent panels (telemetry channels) and base the coverage matrix on the deployed catalog.

## Part 3 - Validation and baseline queries from the test records

These ad-hoc searches were run during the test cycles before the final alert queries were deployed. They are recorded here so every concrete SPL block in `tests/*.md` is preserved with its meaning and observed result. All other test windows reran the final SPL shown in Part 1 and are not duplicated.

### V1 - T1021.001 Test 1a: Sysmon Event ID 3 field and volume check (`tests/T1021.001_rdp_activity.md`)

**Meaning.** Confirms that Sysmon network-connect telemetry exists in the retained 7-day data and that the fields required by the `rdp-network` branch (`DestinationPort`, `DestinationIp`, `Initiated`) are populated before writing a rule. Run over Last 7 days.

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats count as events dc(DestinationPort) as distinct_ports dc(DestinationIp) as distinct_ips values(Initiated) as initiated_values
```

**Observed result.** Event ID 3 telemetry present: two distinct destination ports and 52 distinct destination IPs; `Initiated` contained both `true` and `false`. This justified using `DestinationPort` and `Initiated` as rule fields.

### V2 - T1021.001 Test 1b: pre-rule RDP baseline (`tests/T1021.001_rdp_activity.md`)

**Meaning.** A broad pre-rule baseline over Last 7 days
(`12/15/26 7:30 PM - 12/22/26 8:18 PM` IST) that keeps any `mstsc`-family process launch or any Event 3 to port 3389, without the `Initiated = true` condition or the final output shape. It checks whether RDP-like activity already exists on the host before testing. It is superseded by the final DE-010 query in Part 1.

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=1 OR EventCode=3)
| eval proc = lower(mvindex(split(coalesce(Image, ""), "\\"), -1))
| where (EventCode=1 AND proc IN ("mstsc.exe", "msrdc.exe", "wfreerdp.exe", "xfreerdp.exe", "rdesktop.exe")) OR (EventCode=3 AND tonumber(DestinationPort)=3389)
| table _time EventCode proc Image CommandLine DestinationIp DestinationPort Initiated User
| sort - _time
```

**Observed result.** 0 events: no RDP client launch or port-3389 connection existed in retained data before testing. (During Test 2, the same broad logic was used to count 4 rows over Today, including the listener-side event that the final `Initiated = true` filter removes.)

### V3 - T1053.005 Test 1: Security 4698 audit prerequisite (`tests/T1053.005_suspicious_scheduled_task.md`)

**Meaning.** Checks whether Security Event ID 4698 is arriving at all. The rule's XML branch is blind if Windows audit policy does not generate 4698. Run before enabling `Other Object Access Events` success auditing.

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Security" EventCode=4698
| stats count
```

**Observed result.** 0 before enabling auditing. After `auditpol /set /subcategory:"Other Object Access Events" /success:enable`, creating the benign check task `soclab-4698-check` produced 4698 events in Splunk; the task was then deleted.

### V4 - T1053.005 Test 4: negative task presence check (`tests/T1053.005_suspicious_scheduled_task.md`)

**Meaning.** Proves the negative task `SOCLAB-negative` (created with `notepad.exe`) was actually recorded by Windows, so a 0-row detection result is a true negative rather than missing telemetry.

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Security" EventCode=4698 "*SOCLAB-negative*"
| stats count
```

**Observed result.** 1 event. The DE-003 SPL still returned only the two `SOCLAB-T1053-manual` rows, confirming the token logic ignores a benign task.

### V5 - T1486 Test 1a: Sysmon Event ID 11 volume and field check (`tests/T1486_ransomware_encryption.md`)

**Meaning.** Confirms Event ID 11 exists in the retained 7-day baseline, measures volume, and verifies `TargetFilename`, `Image` and `User` are populated before building the ransomware file-artifact rule. Run over Last 7 days.

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| stats count as total_events dc(TargetFilename) as distinct_targets dc(Image) as distinct_images dc(User) as distinct_users
```

**Observed result.** `total_events = 1779`, `distinct_targets = 1676`, `distinct_images = 45`, `distinct_users = 3`. A separate targeted match over the same 7 days returned 0 rows, which set the baseline for the safe live test and the 20-file threshold.

## Part 4 - Hunting, tuning and superseded SPL fragments

These fragments are preserved from `docs/tuning-log.md` and the post-deployment sections of the test records. Some are not standalone searches: they are aggregations, filters or code lines that were added to the canonical base or to the final alert queries in Part 1. For fragments that are part of a deployed query, Part 1 shows the complete runnable version.

### H1 - Initial process baseline aggregation (2026-12-07 hunting baseline)

**Meaning.** The first host baseline grouped Sysmon process creation by image and parent image. The tuning log records the aggregation only; use it on the Sysmon Event ID 1 base shown below. It exposed that Splunk's own service activity dominated the baseline, which led to the hunting filter H2.

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| stats count by Image, ParentImage
```

**Recorded reference.** `stats count by Image, ParentImage`; result rows were dominated by `...\postgres.exe` -> `cmd.exe` running `splunk.exe show-decrypted` as `NT SERVICE\Splunkd`. This filter belongs to hunting, not to DE-001.

### H2 - Hunting filter for Splunk's own activity (2026-12-07)

**Meaning.** Removes Splunk-initiated process activity from the hunting baseline so user and adversary processes are visible. Applied after the baseline aggregation; not added to DE-001, which only inspects PowerShell process creation where this activity does not appear.

```
| where NOT like(ParentImage, "%Splunk%") AND NOT like(CommandLine, "%Splunk%")
     AND NOT match(User, "Splunkd")
```


### H3 - DE-002 telemetry gap checks (2026-12-08)

**Meaning.** Two quick aggregations used on the Sysmon base to diagnose why the curl test produced no destination IP/port. The first counted events per `EventCode` for curl; the second confirmed network-connect logging worked in general. Both are recorded in the tuning log without the full base prefix.

Curl events by type (observed: EventCode 1 = 4, 11 = 4, 22 = 4, 3 = 0):

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" Image="*curl.exe" | stats count by EventCode
```

Network events by image (observed: 2,153 rows for `Code.exe`, `OpenCode.exe` and `opencode-cli.exe`):

```
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 | stats count by Image
```

**Result.** Confirmed `EventCode 3` logging worked but the SwiftOnSecurity `NetworkConnect` include list did not select `curl.exe`. DE-002 was re-pointed to Event 22 (`QueryName`) for DNS evidence and the optional `curl.exe` include was documented but not applied.

### T1 - DE-001 v1 switch logic (superseded)

**Meaning.** v1 of DE-001 matched only `-enc`, `-encodedcommand` and `-ec` literally. It missed the Atomic Red Team `-E` abbreviation (false negative) and was replaced by the prefix regex in the final SPL (Part 1, DE-001; also T2 below).

```
| where (proc = "powershell.exe" OR proc = "pwsh.exe")
    AND (like(cmd, "%-enc %") OR like(cmd, "%-encodedcommand %") OR like(cmd, "%-ec %"))
```


### T2 - DE-001 v2 prefix regex (current logic)

**Meaning.** Replaces the v1 literal list. `(?i)` makes the prefix case-insensitive, `\s` anchors on the switch, the alternation enumerates every valid unique prefix of `-EncodedCommand` from `-E` upward, `\s+` requires a following argument (so `-Encoding` does not match), and `'?[A-Za-z0-9+/=]{16,}` requires a base64-shaped value of at least 16 characters. This is the exact line in `rules/splunk/T1059.001_powershell_encoded_command.spl`.

```
| regex CommandLine="(?i)\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+'?[A-Za-z0-9+/=]{16,}"
```


### T3 - DE-001 regex parser-fix fragment (illustrative)

**Meaning.** After a Splunk `SearchParser: Mismatched ']'` error caused by a double quote inside the regex character class, the optional-quote part became `'?`. The tuning log shows only this abbreviated fragment (the `...` represents the prefix alternation); the runnable form is T2 and the final SPL. Use only as a record of the fix.

```
| regex CommandLine="...\s+'?[A-Za-z0-9+/=]{16,}"
```


### T4 - DE-003 XML unescape (2026-12-16)

**Meaning.** `TaskContent` in Security 4698 is stored with XML entities escaped (`&lt;Command&gt;`), so `rex` extraction returned blank fields. These three lines convert `&lt;`, `&gt;` and `&amp;` before matching and extraction. They are part of the final DE-003 SPL (Part 1).

```
| eval task_xml = replace(coalesce(TaskContent, ""), "&lt;", "<")
| eval task_xml = replace(task_xml, "&gt;", ">")
| eval task_xml = replace(task_xml, "&amp;", "&")
```


### T5 - DE-003 `task_key` and alert-grouping table (2026-12-16)

**Meaning.** Added a computed key so the result table shows which task or process produced each row. The Sysmon and 4698 rows of one task carry different keys (Sysmon `ProcessGuid` vs. `TaskName`), so suppression remains the 60-minute alert-level throttle. These lines are part of the final DE-003 SPL.

```
| eval task_key = coalesce(TaskName, ProcessGuid, CommandLine)
| table _time EventCode task_key TaskName task_cmd task_args task_user User Image CommandLine
```


### T6 - DE-002 proposed `download_key` (not implemented)

**Meaning.** Recorded as an open improvement during the 2026-12-16 duplicate-alert investigation. Adding this computed stable key (user + tool + written files) and including it in the output for per-field throttling would suppress repeated downloads of the same file by the same tool. It is not in the deployed DE-002 SPL; the final query keeps `ProcessGuid` grouping and the standard alert-level 60-minute throttle.

```
| eval download_key = User + "|" + Image + "|" + coalesce(mvjoin(file_written, ","), "no-file")
```


### T7 - DE-004 pre-tune value-branch predicate (superseded; caused 2026-12-23 recurrence)

**Meaning.** The original value-branch predicate matched any suspicious token, including `\ProgramData\` in a `VC_redist` RunOnce value pointing into `\ProgramData\Package Cache\`. The repository SPL was fixed on 2026-12-18, but the live DE-004 saved search still contained this line and the same false positive fired again on 2026-12-23. Replaced by T8.

```
| where writer_hit = 1 OR value_hit = 1
```


### T8 - DE-004 tuned value-branch predicate (current logic)

**Meaning.** The writer branch still alerts (`writer_hit = 1`). The value branch alerts only when `value_hit = 1` and the details do not contain `\programdata\package cache\`. A non-interpreter installer writing a Package Cache RunOnce value is ignored; `powershell.exe`, `reg.exe` or another writer in the list still alerts. This is the exact line in `rules/splunk/T1547.001_registry_run_key.spl` and in the live saved search after 2026-12-23 15:33:11 IST.

```
| where writer_hit = 1 OR (value_hit = 1 AND NOT like(details, "%\\programdata\\package cache\\%"))
```


### T9 - DE-007 field-name inspection (no reusable query stored)

**Meaning.** During T1562.001 Test 3, the raw Defender events were inspected with `transpose` and `stats` commands to confirm the indexed field names before writing the rule. The test record states the commands by name only, not as full SPL. Result: Defender XML `Old Value`, `New Value`, `Threat Name` and `Action Name` are indexed as `Old_Value`, `New_Value`, `Threat_Name` and `Action_Name`; the XML `EventID` is `EventCode`. DE-007 in Part 1 uses those indexed names. No reusable ad-hoc query text was recorded for this check.

## Maintenance

When a detection changes: edit the file in `rules/splunk/`, copy the exact search into the deployed Splunk saved search, rerun the false-positive and historical positive windows, update `tests/` and `docs/tuning-log.md`, update Part 1 of this document if the SPL or its explanation changed, and verify the live saved search matches the file. A rule that exists only in the repository is not deployed; the 2026-12-23 DE-004 recurrence is the reference example.
