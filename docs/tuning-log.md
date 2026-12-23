# Tuning Log

Every change to a detection after its first test is recorded here: what was
observed, what was changed, and why. The rule files are versioned in Git; this
log explains the reasoning behind each revision.

| Date | Detection | Type | Change |
|---|---|---|---|
| 2026-12-07 | Hunting baseline | False positive | Excluded Splunk internal process activity |
| 2026-12-08 | DE-001 T1059.001 | False negative | Added all abbreviations of `-EncodedCommand` |
| 2026-12-08 | DE-001 T1059.001 | False positive control | Added base64 argument requirement |
| 2026-12-08 | DE-001 T1059.001 | Query fix | Removed raw double quote from regex character class |
| 2026-12-08 | DE-001 T1059.001 | Alert noise | Throttle 1 hour (alert-level; corrected 2026-12-18) |
| 2026-12-08 | DE-002 T1105 | Telemetry gap | Switched network evidence to DNS (`EventCode 22`) |
| 2026-12-08 | DE-002 T1105 | Prevention, not detection | Defender blocked certutil before execution; documented |
| 2026-12-15 | DE-002 T1105 | Alert noise | Throttle 1 hour (alert-level; corrected 2026-12-18) |
| 2026-12-16 | DE-003 T1053.005 | Data source gap | Enabled 4698 auditing (`Other Object Access Events`) |
| 2026-12-16 | DE-003 T1053.005 | Prevention, not detection | Defender blocked Atomic T1053.005-7 (`Trojan:Win32/Commandrob.A!ml`); manual equivalent used |
| 2026-12-16 | DE-003 T1053.005 | Query fix | Unescaped `TaskContent` XML before extracting task fields |
| 2026-12-16 | DE-003 T1053.005 | Compatibility fix | Removed unsupported `char()` / `chr()` calls from the query |
| 2026-12-16 | DE-003 T1053.005 | Alert noise | Throttle 1 hour (alert-level; corrected 2026-12-18) |
| 2026-12-16 | DE-002 T1105 | Alert noise | Temporarily disabled during testing; `ProcessGuid` throttle does not collapse new process instances |
| 2026-12-16 | DE-004 T1547.001 | Design | Two branches (writer + suspicious value) because a plain path value has no token |
| 2026-12-16 | DE-004 T1547.001 | False positive control | Installers and explorer excluded from the writer list; Program Files path not tokenised |
| 2026-12-16 | DE-004 T1547.001 | Data source | No Sysmon change needed; SwiftOnSecurity config already includes CurrentVersion\Run |
| 2026-12-16 | DE-004 T1547.001 | Alert noise | Throttle 1 hour (alert-level; corrected 2026-12-18) |
| 2026-12-16 | DE-002 T1105 | Alert noise | Re-enabled after temporary disable; `download_key` proposal still open |
| 2026-12-17 | DE-004 T1547.001 | Cleanup | Atomic cleanup left `socks5_powershell` in HKCU Run; window flashed at logon until removed manually |
| 2026-12-17 | DE-005 T1218.011 | Validation | Three positive branches and one negative; scriptlet variant blocked by Defender (`ThreatID 2147725444`) |
| 2026-12-17 | DE-005 T1218.011 | Grouping field | Added `target_key` (dll_arg, fallback CommandLine) to the result table |
| 2026-12-17 | DE-002, DE-003, DE-005 | Scheduling defect | Missing alert time range made the scheduled searches scan all time and re-fire on old events |
| 2026-12-18 | DE-001 to DE-005 | Documentation fix | Per-field suppression requires Trigger: For each result; kept Once + 1-hour alert-level throttle |
| 2026-12-18 | DE-004 T1547.001 | False positive | `VC_redist` RunOnce value points into `\ProgramData\Package Cache\`; value branch now ignores Package Cache unless the writer hits |
| 2026-12-21 | DE-006 T1003.001 | Data source gap | SwiftOnSecurity config had an empty Sysmon `ProcessAccess` include, so Event ID 10 was never logged; added a `TargetImage` `lsass.exe` include rule |
| 2026-12-21 | DE-006 T1003.001 | Validation | LSA protection (`RunAsPPL=2`) blocks memory-read opens (error 5), so branch A was validated with protection temporarily off; branch B validated first, then blocked by Defender (`HackTool:Win32/DumpLsass.H`) |
| 2026-12-21 | DE-006 T1003.001 | False positive noise | `splunkd.exe` opens every process with `PROCESS_ALL_ACCESS` (~220 rows/hour) and core System32 processes open LSASS at boot when protection is off; both allowlisted by full path suffix |
| 2026-12-21 | DE-006 T1003.001 | Coverage gap | Path-suffix allowlist would miss malicious code injected into an allowlisted image (e.g. `svchost.exe`); documented as an accepted limitation |
| 2026-12-21 | DE-006 T1003.001 | Alert deploy + live fire | Stored `alert.expires = 365h` (form unit is hours by default); corrected to `365d`. Temporary PPL-off round produced 2 Event 10 rows (20:34:46); alert fired at 20:45:26 (`result_count=2`, High) and appears in Triggered Alerts (`08b-alert-triggered.png`). Protection restored (`2/2`, reboot 21:11:59) |
| 2026-12-21 | DE-007 T1562.001 | Data source | Enabled `Microsoft-Windows-Windows Defender/Operational` in Splunk; confirmed 117 events in Splunk (5007 x53, 1116 x22, 1117 x18) |
| 2026-12-21 | DE-007 T1562.001 | False positive noise | 5007 fires on routine bookkeeping (e.g. `ServiceStartStates`); match only `New_Value` containing `\Exclusions\` or `\Disable... = 0x1` |
| 2026-12-21 | DE-007 T1562.001 | Telemetry gap | `Add-MpPreference` inside a `.ps1` file is absent from Sysmon Event 1 command line; covered by the `defender-config` branch via Defender 5007 |
| 2026-12-21 | DE-007 T1562.001 | Prevention, not detection | `sc.exe stop WinDefend` blocked by Defender before process creation (1116 `Trojan:Win32/MpTamperSrvDisableAV.H`); no Sysmon Event 1; covered by the `tamper-blocked` branch via 1116/1117 |
| 2026-12-21 | DE-007 T1562.001 | Rule design | Two Sigma rules because Sysmon `process_creation` and `windefend` are different log sources; one SPL alert unions both |
| 2026-12-21 | DE-007 T1562.001 | Validation | Tuned SPL over Today (25,715 events) returned 4 rows from the test only; 49 routine 5007 and 20 prior 1116 rows excluded |
| 2026-12-21 | DE-007 T1562.001 | Alert deploy + live fire | Saved alert DE-007 (Shared in App, High, `*/15 * * * *`, Last 15m, `alert.expires = 365d`). Live fire 22:45:14 produced 2 rows (Sysmon EID 1 `tamper-command`, Defender 5007 `defender-config`); 23:00 scheduled run `result_count=2, condition=1`, Triggered Alerts High (`08b-alert-triggered.png`, `15-alert-defender-tamper-results.png`). Exclusion removed, WinDefend Running |
| 2026-12-21 | DE-007 T1562.001 | Test timing / flush | 22:20 live fire missed by the 22:30 scheduled run (0 results): the search saw only hot-bucket data flushed up to 22:15:30. Live fire repeated at 22:45 and the 23:00 run fired. No rule change |
| 2026-12-22 | DE-008 T1047 | Validation | `wmic.exe` is not installed on Windows 11 26H2; validated with a non-elevated `Invoke-CimMethod ... Win32_Process ... Create` call; produced `wmi-command` (caller `powershell.exe`) and `wmi-child` (`WmiPrvSE.exe` child) |
| 2026-12-22 | DE-008 T1047 | Alert deploy + live fire | Saved DE-008 alert (High, `*/15 * * * *`, Last 15m, throttle 60m). 14:15:28 run fired (`result_count=1`, `condition=1`): only `wmi-command`; recheck showed `wmi-child` arrives 1.3-1.6 s after the caller, so the single row was a window-boundary artifact. 14:30/14:45 runs `suppressed=1` by the 60m throttle. No rule change |
| 2026-12-22 | DE-009 T1486 | Validation | Sysmon EID 11 baseline over Last 7 days: 1,779 events, 1,676 distinct targets, 45 images; targeted match query 0 rows. Atomic T1486 #10 (100 MB to `C:\`, elevated) adapted to 25 dummy 1 KB `.akira` files + `akira_readme.txt` in `Downloads\de009-test` (no real encryption, no UAC); 26 events -> 2 rows (`mass-ransom-extension` 25 files, `ransom-note` 1 file) |
| 2026-12-22 | DE-009 T1486 | Alert deploy + live fire | Saved alert `DE-009 Ransomware File Encryption` 19:45:27 (High, `*/15 * * * *`, Last 15m, throttle 60m, Shared in App). Live test 19:46:37 (26 EID 11 events) inside the 19:45-20:00 window; 20:00 scheduled run fired 20:01:14 with `result_count=2`, `condition=1`, `suppressed=0`; Triggered Alerts High (`08b-alert-triggered.png`, `17b-alert-ransomware-results.png`). Test folder removed |
| 2026-12-22 | DE-010 T1021.001 | Validation | Sysmon EID 1 baseline + filter validated for `mstsc.exe`; EID 3 to port 3389 produced no event for a refused connect or for `127.0.0.1` (Sysmon config excludes loopback); validated EID 3 over IPv6 loopback `[::1]` with a local listener. Final SPL: 4 rows (3 `rdp-client`, 1 `rdp-network`) after `Initiated = true` filtered out the listener-side `powershell.exe` EID 3 row |
| 2026-12-22 | DE-010 T1021.001 | Scope | Windows 11 Home host has RDP server disabled (`fDenyTSConnections = 1`, no 3389 listener); inbound RDP logon detection (Security 4624 type 10/7, 4625, TerminalServices 1149/21) excluded from the rule and recorded as a coverage limit |
| 2026-12-22 | DE-010 T1021.001 | Alert deploy + live fire | Saved `DE-010 RDP Client Activity` 20:46:22 (Medium, `*/15 * * * *`, Last 15m, throttle 60m, Shared in App). Live IPv6-loopback test between 20:47 and 21:00 (2 events: EID 1 + EID 3) inside the 20:45-21:00 window; 21:00 scheduled run `condition=1` at 21:00:11.324, fired 21:00:11.424 with `result_count=2`, `suppressed=0`, `run_time=9.52` s; Triggered Alerts Medium/Digest (`08b-alert-triggered.png`, `18b-alert-rdp-results.png`). `mstsc` stopped, no files created |
| 2026-12-23 | DE-003 T1053.005 | False positive | Microsoft Office Click-to-Run registered 9 tasks with `schtasks.exe /Create ... /XML "C:\ProgramData\Microsoft\ClickToRun\..."`; the `programdata` token matched the XML definition path. Excluded Office Click-to-Run registration in SPL (`office_c2r`) and Sigma (`filter_office_clicktorun`); tuned SPL over 12/23 14:15-14:30 returned 0 rows, 12/16 20:45-21:05 returned 2 rows; live DE-003 updated |
| 2026-12-23 | DE-004 T1547.001 | Deployment drift | Live DE-004 saved search still ran the pre-12/18 SPL without the `\ProgramData\Package Cache\` exclusion, so the same `VC_redist` RunOnce pattern fired again at 14:30:41 (2 rows). Live alert updated to repo SPL; tuned SPL over Last 7 days returned 3 rows, all 12/16 test rows, none from 12/17 or 12/23 installer writes |
| 2026-12-23 | DE-001, DE-002, DE-004, DE-005 | Deployment drift audit | Compared all 10 live saved searches with `rules/splunk/*.spl`. DE-001, DE-002 and DE-005 replaced with the final repo SPL (15:39:18, 15:39:40, 15:40:01 IST; output columns only); DE-003 re-saved 15:33:29 and DE-004 15:33:11. All 10 live searches now match the repository |

---

## 2026-12-07 — Hunting baseline: Splunk's own process activity

**Context.** The first process baseline on the host
(`stats count by Image, ParentImage`) was dominated by Splunk maintenance
activity, which made user and adversary processes hard to see.

**Observation.** Rows of the form:

```
ParentImage : ...\postgres.exe
Image       : C:\Windows\System32\cmd.exe
CommandLine : cmd.exe /c "D:\...\splunk.exe" show-decrypted --value "$8$..."
User        : NT SERVICE\Splunkd
```

**Analysis.** `show-decrypted` with `$8$` values is Splunk decrypting its own
stored secrets during normal operation. Not malicious. It is nonetheless exactly
the kind of behaviour a real detection would flag (living-off-the-land binary
spawning a shell), which makes it a useful example of why service accounts and
known software paths need explicit allow-listing.

**Change.** Hunting filter extended:

```spl
| where NOT like(ParentImage, "%Splunk%") AND NOT like(CommandLine, "%Splunk%")
     AND NOT match(User, "Splunkd")
```

**Why not in the rule.** This exclusion belongs to the hunting query, not to
DE-001. DE-001 only inspects PowerShell process creation, where Splunk activity
does not appear. Exclusions are scoped to the smallest query that needs them.

---

## 2026-12-08 — DE-001: false negative on the `-E` abbreviation

**Context.** Atomic Red Team test `T1059.001-15` was run to validate DE-001.

**Observation.** The test executed:

```
CommandLine : powershell.exe -NoProfile -E VwByAGkAdABlAC0ASABvAHMAdAAgADcANQBkADIAOAA0AGUANAAt...
```

v1 logic:

```spl
| where (proc = "powershell.exe" OR proc = "pwsh.exe")
    AND (like(cmd, "%-enc %") OR like(cmd, "%-encodedcommand %") OR like(cmd, "%-ec %"))
```

Result: **no match.** The only detection at that point was the manual test row,
meaning the adversary emulation succeeded silently.

**Analysis.** PowerShell resolves any unique prefix of a parameter name.
`-EncodedCommand` can therefore be written as `-E`, `-En`, `-Enc`, `-Enco`,
`-Encod`, `-Encode`, `-Encoded`, `-EncodedC`, ... `-EncodedCommand`. Enumerating
three literal strings was insufficient.

**Change.** Replaced the literal list with an explicit alternation of every valid
prefix, anchored on the switch plus a required base64 argument:

```spl
| regex CommandLine="(?i)\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+'?[A-Za-z0-9+/=]{16,}"
```

**Result after change.** The `-E` row from Atomic Red Team and the manual
`-EncodedCommand` row both match (2 events).

---

## 2026-12-08 — DE-001: false positive control for `-e`

**Context.** Adding `-e` as a prefix makes the rule broader.

**Observation.** Short switches collide with other PowerShell parameters:

```
-ExecutionPolicy Bypass
-ExecutionPolicy RemoteSigned
-ErrorAction SilentlyContinue
```

**Analysis.** `-ExecutionPolicy` and `-ErrorAction` both begin with `-E`. A naive
`contains "-e"` rule would fire on routine administrative activity and generate
noise on every scripted deployment.

**Change.** Two constraints were added:

1. the switch must be followed by whitespace, so `-Encoding` does not match
2. the argument must look like base64 and be at least 16 characters

The legitimate values above are either too short or do not match the switch
prefix list, so they are rejected.

**Verification.** Negative test
`powershell -NoProfile -Command "Get-Content 'C:\Windows\win.ini' -Encoding UTF8"`
returns 0 rows.

---

## 2026-12-08 — DE-001: Splunk parser error from an embedded quote

**Context.** The first deployed version of the v2 query failed with:

```
Error in 'SearchParser': Mismatched ']'.
```

**Observation.** The regex contained a character class with a literal double
quote: `["']?`. Splunk treats the embedded `"` as the end of the quoted string,
leaving `[A-Za-z0-9+/=]` outside a string, which the parser then rejects.

**Change.** Removed the double quote from the class and kept only the optional
single quote: `'?`.

```spl
| regex CommandLine="...\s+'?[A-Za-z0-9+/=]{16,}"
```

**Lesson.** Splunk search strings are double-quoted. A regex used inside them
cannot contain a raw `"`.

---

## 2026-12-08 — DE-001: alert noise control

**Context.** The detection was deployed as scheduled alert `DE-001 PowerShell
Encoded Command` (`*/15 * * * *`).

**Observation.** An encoded command that keeps running, or repeated identical
tests, produce one triggered instance per 15-minute window.

**Change.** Throttle enabled:

| Setting | Value |
|---|---|
| Throttle | Yes |
| Suppress by field | `ProcessId` |
| Window | 1 hour |

**Rationale.** `ProcessId` identifies a single process instance. Correlated
duplicates from the same process are suppressed, while a genuinely new encoded
launch still alerts.

**Note on expiry.** Splunk requires an expiry value; it was set to 24 days. The
alert must be renewed before expiry or it stops running. Recorded here so the
limitation is not discovered mid-demo.

---

## 2026-12-08 — DE-002: network telemetry gap for `curl.exe`

**Context.** The curl atomic test (`T1105-18`) downloaded a file successfully, but
the detection showed no destination IP or port.

**Observation.** `Image="*curl.exe" | stats count by EventCode` returned:

```
EventCode 1  ? 4    (process creation)
EventCode 11 ? 4    (file creation)
EventCode 22 ? 4    (DNS query)
EventCode 3  ? 0    (network connection)
```

At the same time, `EventCode=3 | stats count by Image` showed 2,153 network
events for `Code.exe`, `OpenCode.exe` and `opencode-cli.exe`, so network logging
itself works.

**Analysis.** The SwiftOnSecurity Sysmon configuration logs network connections
on an include basis. Its `NetworkConnect` include list contains `certutil.exe`
and `bitsadmin.exe`, but **not** `curl.exe`, and port `443` is not in the
included port list. `Code.exe` is logged because it runs from `C:\Users\...`,
which matches the `Image begin with C:\Users` rule. curl runs from
`C:\Windows\System32`, so it matches nothing.

**Change.** The detection was re-pointed to `EventCode 22` and reports
`QueryName` as `dns_query`. Process + DNS + file is sufficient to answer "what
was downloaded, from where, to where".

**Optional follow-up.** Adding `curl.exe` to the Sysmon include list restores
Event 3 for this tool:

```xml
<Image condition="image">curl.exe</Image>
```

```powershell
# elevated shell
$x = Get-Content "$env:TEMP\sysmonconfig-export.xml" -Raw
$old = '<Image condition="image">certutil.exe</Image>'
$x = $x.Replace($old, $old + "`r`n`t`t`t" + '<Image condition="image">curl.exe</Image>')
Set-Content "$env:TEMP\sysmonconfig-curl.xml" -Value $x -Encoding UTF8
C:\Windows\Sysmon64.exe -c "$env:TEMP\sysmonconfig-curl.xml"
```

Not applied at the time of writing; the detection works without it.

---

## 2026-12-08 — DE-002: attack blocked before it produced telemetry

**Context.** Atomic test `T1105-7 certutil download (urlcache)` was executed to
validate the certutil branch.

**Observation.** The test never ran:

```
Exception calling "Start" with "0" argument(s): "Access is denied"
```

Defender recorded:

```
ThreatID : 2147726914   Trojan:Win32/Ceprolad.A
Resource : CmdLine:_C:\Windows\System32\cmd.exe /c cmd /c certutil -urlcache -split -f
           https://www.example.com/ Atomic-license.txt
```

The block reproduced with two different URLs and from an independent shell, so
it is a behaviour signature on the command line, not a content verdict on the
downloaded file.

**Analysis.** This is a prevention win, not a detection failure: the process was
never created, so no Sysmon event exists. A detection cannot fire on an event
that was never generated.

**Change.** None to the rule. The certutil branch is retained because many
environments run with behaviour monitoring disabled or with exclusions for
certificate tooling. The limitation is recorded in
`tests/T1105_ingress_tool_transfer.md`.

**Why it stays in the log.** It is a common interview question — "what happens
when your detection is blocked by endpoint protection?" — and the correct answer
is that you must know which control acted and why no telemetry exists.

---

## 2026-12-15 — DE-002: DNS caching produces blank `dns_query`

**Context.** Reviewing the deployed alert output.

**Observation.** Of four rows from one atomic run, only two contained
`dns_query`. The other two were blank.

**Analysis.** Windows caches DNS responses. Sysmon `EventCode 22` is generated
only when a lookup actually reaches the resolver. A cached hit produces no
event, so the correlation has no DNS row for that process.

**Change.** None to the rule. Recorded as analyst guidance: a missing
`dns_query` does not mean the process made no network connection. When Event 3
is available it should be treated as primary; DNS is a fallback, not proof of
absence.

---

## 2026-12-15 — DE-002: alert noise control

**Context.** The detection was deployed as scheduled alert `DE-002 Ingress Tool
Transfer` (`*/15 * * * *`).

**Change.**

| Setting | Value |
|---|---|
| Throttle | Yes |
| Suppress by field | `ProcessGuid` |
| Window | 1 hour |

**Rationale.** `ProcessGuid` is unique per process instance, so repeated
scheduling runs over the same event are suppressed while a genuinely new
download still alerts. `ProcessGuid` was added to the alert's output table
specifically so the throttle field is present in the results.

---

## 2026-12-16 - DE-003: Security 4698 was not enabled

**Context.** The first data check for scheduled task creation returned only
Sysmon EventCode 1 events. The Security log branch had no data.

**Observation.**

```spl
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Security" EventCode=4698
| stats count
```

returned 0. `auditpol /get /subcategory:"Other Object Access Events"` showed
the subcategory was not configured for success auditing.

**Analysis.** Security 4698 ("A scheduled task was created") is generated by
the Object Access audit policy, not by Task Scheduler operational logging.
It is disabled by default on Windows 11. Without it, the task XML is missing
from the telemetry, including hidden or API-created tasks.

**Change.** Enabled success auditing:

```powershell
auditpol /set /subcategory:"Other Object Access Events" /success:enable
```

Verified by creating a benign task `soclab-4698-check`; 4698 events appeared
in Splunk, and the task was deleted.

**Lesson.** A detection that relies on 4698 must document the audit policy as
a deployment prerequisite. The rule cannot detect what the operating system
was never asked to log.

---

## 2026-12-16 - DE-003: Atomic test 7 blocked before telemetry

**Context.** Atomic Red Team `T1053.005-7` (Qakbot-style base64 task) was run
to validate the scheduled-task detection.

**Observation.** The test never started:

```
Exception calling "Start" with "0" argument(s): "Access is denied"
At ...\invoke-atomicredteam\2.3.0\Private\Invoke-Process.ps1:45
```

Defender recorded:

```
ThreatID         : 2147849223
ThreatName       : Trojan:Win32/Commandrob.A!ml
SeverityID       : 5 (Severe)
DidThreatExecute : False
Resource         : CmdLine:_C:\Windows\System32\cmd.exe /c reg add HKCU\SOFTWARE\ATOMIC-T1053.005 ...
                   schtasks.exe /Create /F /TN ATOMIC-T1053.005 /TR ... IEX(...FromBase64String...)
```

**Analysis.** This is prevention, not a detection failure. The command line
was classified before `cmd.exe` was created, so neither Sysmon nor Security
4698 could produce an event. The signature is on the encoded PowerShell
command line, not on the task name or the registry key.

**Change.** None to the rule. The detection was validated with an equivalent
manual task that keeps the suspicious behaviour but removes the blocked
string:

```powershell
schtasks.exe /create /tn "SOCLAB-T1053-manual" /tr "powershell.exe -NoProfile -WindowStyle Hidden -Command Start-Sleep -Seconds 2" /sc daily /st 07:45 /f
```

This produced one Sysmon EventCode 1 row and one Security 4698 row. The rule
remains in place for environments where Defender behaviour monitoring is
disabled or excluded.

**Why it stays in the log.** "What happens when endpoint protection blocks
your test?" is a standard detection-engineering question. The correct answer
is to identify which control acted, confirm that no telemetry was generated,
and validate the rule with a safe equivalent.

---

## 2026-12-16 - DE-003: TaskContent XML is escaped

**Context.** The 4698 row matched the detection, but the extracted
`task_cmd`, `task_args` and `task_user` columns were blank.

**Observation.** A diagnostic query on the 4698 event returned:

```
TaskName    : \SOCLAB-T1053-manual
tc_len      : 2296
has_escaped : 1
```

`TaskContent` contained `&lt;Command&gt;` rather than `<Command>`.

**Analysis.** Splunk preserves the XML entity encoding in `TaskContent`. The
suspicious-token check still matched because the word `powershell` is plain
text, but the `rex` commands that looked for `<Command>`, `<Arguments>` and
`<UserId>` could not match escaped tags.

**Change.** Unescape the three entities that matter for the XML structure
before matching and extraction:

```spl
| eval task_xml = replace(coalesce(TaskContent, ""), "&lt;", "<")
| eval task_xml = replace(task_xml, "&gt;", ">")
| eval task_xml = replace(task_xml, "&amp;", "&")
```

The initial attempt also tried to convert `&quot;` and `&apos;` with
`char()` or `chr()`. Both functions are unsupported in this Splunk build, so
those two conversions were removed. Task arguments containing quotes will
display as `&quot;` until a supported conversion is found; the detection and
the main fields are unaffected.

**Verification.** The 4698 row now shows `task_cmd = powershell.exe`,
`task_args = -NoProfile -WindowStyle Hidden -Command Start-Sleep -Seconds 2`,
and `task_user` populated with the creating account (`<host>\<user>` after
sanitisation).

---

## 2026-12-16 - DE-003: alert noise control and task_key

**Context.** The detection was deployed as scheduled alert `DE-003 Suspicious
Scheduled Task Creation` (`*/15 * * * *`, Medium).

**Observation.** The two rows produced by one task creation do not share a
single identifier: the Sysmon row has `ProcessGuid`, while the Security row
has `TaskName`. A throttle field must be present in the alert output.

**Change.** Added a computed key and included it in the result table:

```spl
| eval task_key = coalesce(TaskName, ProcessGuid, CommandLine)
| table _time EventCode task_key TaskName task_cmd task_args task_user User Image CommandLine
```

The alert throttles on `task_key` for 1 hour.

**Rationale.** The 4698 row is keyed by the task name, which is stable across
repeated scheduling runs. The Sysmon row is keyed by its process instance, so
a genuinely new `schtasks.exe` launch still alerts. Repeated creation of the
same task name can therefore alert again through the Sysmon row; that is
acceptable for a lab and is a candidate for a future stable task-name key
extracted from `/tn`.

**Verification.** The deployed alert fired on 2026-12-16 21:02:47 IST with
severity Medium.

---

## 2026-12-16 - DE-002: multiple alerts during testing

**Context.** DE-002 produced multiple triggered alerts during repeated curl
tests and was temporarily disabled to stop the noise.

**Observation.** The atomic test launches `curl.exe` four times per run, and
each launch receives a new `ProcessGuid`. The alert throttles on
`ProcessGuid`, so it suppresses only the same process instance. Repeated
atomic runs create new process instances and therefore new alerts. If the
alert's trigger condition is "For each result" rather than "Once", a single
run with four curl processes can create four triggered-alert entries.

**Analysis.** This is normal Windows behaviour, not a rule defect. In a real
SOC, each new download attempt is probably worth an alert. In a lab, repeated
test runs create noise that has nothing to do with adversary activity.

**Change.** The rule was temporarily disabled during testing. Before the final
repository screenshots it must be re-enabled. Two options are recorded:

1. Keep `ProcessGuid` and accept one alert per download attempt.
2. Add a stable download key and throttle on it:

```spl
| eval download_key = User + "|" + Image + "|" + coalesce(mvjoin(file_written, ","), "no-file")
```

Include `download_key` in the result table and throttle on it for 1 hour.
This suppresses repeated downloads of the same file by the same tool and
user, while a different file or tool still alerts.

**Verification.** After the change, rerun the curl test twice and confirm that
the second run is suppressed when the file path is unchanged.

---

## 2026-12-16 - DE-004: a plain path value needs the writer branch

**Context.** Atomic T1547.001-1 (`Reg Key Run`) writes
`C:\Path\AtomicRedTeam.exe` into the HKCU Run key with `reg.exe`.

**Observation.** The value contains no interpreter, no encoded or hidden
switch, and no user-writable directory. The value branch alone would have
returned 0 rows; the writer branch is what matched (`writer_hit = 1`,
`value_hit = 0`). Atomic T1547.001-9 (SystemBC) matched both branches.

**Analysis.** Persistence values come in two shapes: a suspicious command
line, or a clean-looking path to a binary. Matching on data content alone
misses the second shape; matching on the writer alone flags every legitimate
installer. The key filter limits the writer branch to Run keys, and installer
processes (`msiexec.exe`, `explorer.exe`) are left out of the writer list.

**Change.** None after validation. Both branches are kept, and both were
validated independently: test 1 hits writer and value, test 2 hits writer only.

**Lesson.** Test both sides of an `OR` condition separately. One firing does
not prove both branches work.

---

## 2026-12-16 - DE-004: TargetObject contains the user SID

**Context.** The deployed SPL throttles by `TargetObject` for 1 hour.

**Observation.** Sysmon reports the expanded key path:

```
HKCU\S-1-5-21-<...>-1001\Software\Microsoft\Windows\CurrentVersion\Run\socks5_powershell
```

rather than the literal `HKCU\Software\...` written in the command line.

**Analysis.** The SID makes the throttle key per-user, which is the desired
granularity: two users writing the same value name are two separate
persistence entries. It also keeps `HKCU` and `HKLM` writes distinct. The
lowercased `TargetObject` comparison in the SPL is unaffected by the
expansion, because the key path is matched with `like` on the tail of the
string.

**Change.** None. Documented so future rules that key on registry paths do not
assume the literal hive name.

---

## 2026-12-16 - DE-002: re-enabled after testing

**Context.** DE-002 had been disabled to stop repeated alerts during the curl
tests.

**Change.** Alert re-enabled. The `ProcessGuid` throttle remains in place and
the stable `download_key` proposal stays recorded above as an open
improvement. Re-enabling does not itself fix the duplicate-alert behaviour;
it only restores the alert to service.

---

## 2026-12-17 - DE-004: test artifact left in HKCU Run after cleanup

**Context.** After the DE-004 tests, a window opened and closed at every logon
on the test laptop.

**Observation.** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` still
held the value written by Atomic T1547.001-9:

```
socks5_powershell = powershell.exe -windowstyle hidden -ExecutionPolicy Bypass -File
```

The value was the one captured by the alert that fired at 23:15 on
2026-12-16, but the atomic cleanup had not removed it. On logon Windows ran
the command, `powershell.exe` found no script after `-File`, exited
immediately, and the console window flashed. Test 2's `Atomic Red Team` value
was absent, and no `SOCLAB` or `ATOMIC` scheduled tasks remained.

**Analysis.** This is not a detection defect - the alert correctly reported the
still-present value. The cleanup failed: the Run key value stayed in the user's
profile across reboots until I checked it.

**Change.** Value removed (`Remove-ItemProperty`), verified that only
OneDrive, Docker Desktop and Edge remain in HKCU Run, and confirmed the next
reboot was silent. No change to the rule or to DE-004.

**Lesson.** A persistence test closes only when the host is back at
baseline. Re-check the Run key, `RunOnce` and scheduled tasks; "cleanup
command was run" is not the same as "the value is gone".

---

## 2026-12-17 - DE-002, DE-003, DE-005: alerts had no time range

**Context.** The Triggered Alerts page showed 16 entries on 2026-12-17.
DE-002 and DE-003 were firing in pairs at 10:42, 12:54, 15:06 and 18:24 with
no new attacker activity; DE-005 fired at 19:17:40 as intended.

**Observation.** `Splunk/etc/apps/search/local/savedsearches.conf`:

| Alert | `dispatch.earliest_time` | `dispatch.latest_time` |
|---|---|---|
| DE-001 | `-15m` | `now` |
| DE-002 | *(absent)* | *(absent)* |
| DE-003 | *(absent)* | *(absent)* |
| DE-004 | `-15m` | `now` |
| DE-005 | *(absent)* | *(absent)* |

A saved search with no time range scans **all time** on every scheduled run.
The alerts therefore re-evaluated the original test events every 15 minutes.
The 1-hour alert-level throttle capped the repeat rate, and the irregular gaps
(2h12, 3h18) match the laptop sleeping between runs.

**Analysis.** Not a rule defect - every row found was a real event from the
validation tests. The defect is in the alert configuration: the time range
set in the search bar before "Save As Alert" was lost for DE-002, DE-003 and
DE-005. DE-001 and DE-004 prove the setting persists when it is captured.

**Change (required in the UI for each of DE-002, DE-003, DE-005).** Edit the
alert, set **Time Range ? Last 15 minutes**, and save. The saved search must
show `dispatch.earliest_time = -15m` and `dispatch.latest_time = now`.

**Lesson.** Verify the saved configuration, not the screen used to create it:
after every alert is saved, read `savedsearches.conf` and check the six keys
`cron_schedule`, `dispatch.earliest_time`, `dispatch.latest_time`,
`alert.suppress`, `alert.suppress.period`, `alert.suppress.fields`.

---

## 2026-12-17 - DE-001 to DE-005: throttle is alert-level, not per field

**Context.** The alert notes said "throttle for 1 hour by `ProcessId`,
`ProcessGuid`, `task_key`, `TargetObject` or `target_key`". The saved
configuration has `alert.suppress = 1` and `alert.suppress.period` for every
alert, but no `alert.suppress.fields` anywhere.

**Observation.** The Edit Alert dialog shows `Throttle? Suppress triggering
for 1 hour(s)` under Throttle Options, and nothing else. Splunk shows the
"Suppress results containing field value" box only when **Trigger** is set to
**For each result**. With **Trigger: Once** the only option is a time period.

**Analysis.** The design asked for a combination Splunk does not offer:
"Once" plus per-field suppression. There are two consistent choices:

1. **Trigger: Once** + suppress triggering for 1 hour. At most one triggered
   alert per hour for the whole search; multi-row detections such as DE-003
   (Sysmon row + 4698 row) stay together in one triggered alert.
2. **Trigger: For each result** + suppress results containing field value +
   1 hour. Different field values alert immediately; repeated values are
   suppressed; every matching row becomes its own triggered alert.

**Decision.** Keep option 1 for all five alerts: Trigger **Once**, suppress
triggering for **1 hour**. It matches the lab workflow (one test at a time,
one triggered-alert entry per run) and keeps DE-003's two rows together.

**Change.** No configuration change. The wording "throttle by `<field>`" in
earlier entries and in the test documents is corrected to "1-hour alert-level
throttle". The key fields (`ProcessId`, `ProcessGuid`, `task_key`,
`TargetObject`, `target_key`) stay in the result tables for pivoting and
grouping, not for suppression.

**Lesson.** Check which trigger mode a suppression feature requires before
documenting it. In Splunk, field-level throttle means "For each result".

---
## 2026-12-17 - DE-005: rundll32 validation summary

**Context.** T1218.011 validation on 2026-12-17.

**Observation.** Three positive branches each produced one row
(`user-writable-path`, `inf-install`, `file-protocol-handler`), the legitimate
`Control_RunDLL` call produced 0 rows, and the scriptlet atomic was blocked
before process creation (`ThreatID 2147725444`).

**Analysis.** The two dialogs ("specified module could not be found",
"installation failed") are documented atomic outcomes, not detection errors:
the process creation that carries the command line is visible even when the
DLL load fails. The negative test also exposed a coverage limit -
`Control_RunDLL` pointing outside user-writable directories is not flagged,
which is the CVE-2021-40444 shape and a candidate for a future branch.

**Change.** `target_key` was added to the result table for the throttle.
The alert was deployed and fired at 19:17:40 IST.

**Lesson.** A test that "doesn't work" can still be a successful detection
test; record what the dialog proves rather than dismissing the test.

---

## 2026-12-18 - DE-004: installer RunOnce entry was a false positive

**Context.** DE-004 fired on 2026-12-17 at 13:00:19 with no attacker
activity. That 13:00 scheduled run evaluated 12:45-13:00.

**Observation.** Four Run-related Sysmon Event 13 rows in that window:

```
VC_redist.x86.exe (Windows\Temp\{...}\.be\) -> HKCU\...\RunOnce\{0e4ccf1b-...}
    "C:\ProgramData\Package Cache\{...}\VC_redist.x86.exe" /burn.runonce
VC_redist.x64.exe (Windows\Temp\{...}\.be\) -> HKCU\...\RunOnce\{91ee571b-...}
    "C:\ProgramData\Package Cache\{...}\VC_redist.x64.exe" /burn.runonce
msedge.exe -> HKCU\...\Run\MicrosoftEdgeAutoLaunch_...
    "...msedge.exe" --no-startup-window --win-session-start
```

All four were `EventType = SetValue` with populated `Details`. No Event 13
row existed for the `socks5_powershell` removal in the window, so the
cleanup was not the trigger.

The Visual C++ Redistributable installer (Burn engine) writes temporary
`RunOnce` values that point into the Microsoft Package Cache. The value
contains `\ProgramData\`, one of the value tokens, so the value branch
matched; the writer `VC_redist*.exe` is not in the writer list, so the writer
branch did not. Windows shell had also written
`RunNotification\StartupNotify\*` DWORD entries by `sihost.exe`: their path
starts with `CurrentVersion\Run` (passes the key filter) but neither branch
matches, so they never alert.

**Analysis.** False positive from a broad location token applied to any
writer. `\ProgramData\` is legitimate for installers that cache their
binaries there.

**Change.** The value branch ignores `Details` under
`\ProgramData\Package Cache\`; a writer hit still alerts:

```spl
| where writer_hit = 1 OR (value_hit = 1 AND NOT like(details, "%\\programdata\\package cache\\%"))
```

Sigma equivalent: `filter_package_cache` (`Details|contains:
'\ProgramData\Package Cache\'`) with
`condition: selection_key and (selection_writer or (selection_value and not filter_package_cache))`.

**Verification.** Tuned SPL over 12/17 12:45-13:00 returns **0 rows**; the
2026-12-16 test window returns the same **2 rows** (one per branch).

**Lesson.** Location tokens are weak without writer context. Either pair
them with the writing process or exclude known installer cache paths. Also
note the prefix behaviour: `CurrentVersion\Run` matches `RunOnce`,
`RunNotification` and `RunServices` too.

---

## 2026-12-21 - DE-006: Sysmon was not logging ProcessAccess

**Context.** DE-006 needs Sysmon Event ID 10 (ProcessAccess) to see an open
handle on LSASS. The SwiftOnSecurity Sysmon config on the host ships with:

```xml
<ProcessAccess onmatch="include">
    <!--NOTE: Using "include" with no rules means nothing in this section will be logged-->
</ProcessAccess>
```

**Observation.** No Event ID 10 rows existed for any process. The rule could
not fire on any LSASS access even if the toolkit worked perfectly.

**Change.** A narrow include rule restricted to LSASS:

```xml
<ProcessAccess onmatch="include">
    <TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>
</ProcessAccess>
```

Saved in `D:\projects\SOC-Lab\Tools\Sysmon\sysmonconfig.xml` (baseline copy
kept as `sysmonconfig-baseline.xml`) and applied elevated with
`Sysmon64.exe -c sysmonconfig.xml`. Sysmon confirmed the reload with Event ID
16 at 14:49:42 IST (`ConfigurationFileHash SHA256=313E830D...`).

**Baseline.** About 10 Event ID 10 rows in 2 hours, all benign: `svchost.exe`
and Defender `MsMpEng.exe` opening LSASS with `0x1000`, `0x2000`, `0x101000`
(query-only). None match the dangerous masks (`0x1010`, `0x1410`, `0x1418`,
`0x1438`, `0x143A`, `0x1FFFFF`).

**Lesson.** A Sigma rule is only as good as its data source. Before writing
the rule, check that the event exists; an empty Sysmon `onmatch="include"`
section is silent by design.

---

## 2026-12-21 - DE-006: LSA protection blocks the opens the rule needs

**Context.** The host runs with LSA protection on (`RunAsPPL = 2`,
`RunAsPPLBoot = 2`, `IsPplAutoEnabled = 2`).

**Observation.** An elevated probe reproducing credential-theft style access
(`OpenProcess` on lsass PID 1256) got:

| Mask | Result |
|---|---|
| `0x1000` | handle OK |
| `0x1010` | handle 0, error 5 |
| `0x1410` | handle 0, error 5 |
| `0x1FFFFF` | handle 0, error 5 |

Sysmon Event ID 10 records only **successful** opens. While protection is on,
branch A can never see a denied attempt.

**Validation.** Protection was temporarily set to `0/0` and the host rebooted
(15:21:23). The same probe then succeeded for `0x1010` and `0x1FFFFF` at
15:33:27 and produced two Event ID 10 rows from `powershell.exe` with
`SourceUser LAB-HOST\analyst`. Protection was restored to `2/2` and the
host rebooted at 16:41:01; a post-reboot probe confirmed `0x1010`, `0x1410`,
`0x1FFFFF` all fail with error 5 again.

**Lesson.** Prevention and detection mask each other. When the OS blocks
LSASS memory-read opens, the Event 10 rule goes quiet: the silence is the
protection working, not the rule failing. Pair the rule with a negative test
(protection off) and document the prerequisite.

---

## 2026-12-21 - DE-006: Defender blocks the dump command on repeat attempts

**Context.** Branch B (`dump-tooling`) matches the process command line
(`rundll32 ... comsvcs.dll, MiniDump ...`).

**Observation.** The first attempt at 15:17:33 created the `rundll32.exe`
process, logged Event ID 1, and failed inside the DLL with exit code
`-2147024891` (`0x80070005`, access denied) because PPL was on. No dump file
was written. Later attempts (15:29:23, 15:29:49, 15:33:29) produced no Event
ID 1: Defender blocked the launch at process creation:

```
Microsoft-Windows-Windows Defender/Operational
1116  HackTool:Win32/DumpLsass.H  ThreatID 2147786203
1117  remediation applied
```

`Start-Process` returned "This command cannot be run due to the error: Access
is denied." No `.dmp` existed in `C:\Windows\Temp` or `%TEMP%`.

**Analysis.** Defender's cloud signature learned the command after the first
run. Branch B therefore has a single successful test window (15:17:33), and
the earlier attempt could not have been caught by branch A because the open
never reached lsass.

**Lesson.** A blocked launch is prevention evidence, not detection evidence.
Record both, and keep one clean positive run per branch.

---

## 2026-12-21 - DE-006: splunkd and core System32 noise when protection is off

**Context.** With LSA protection off, the first run of the new rule over
15:31-16:31 returned **222 rows**, nearly all identical:

```
SourceImage   D:\projects\SOC-Lab\Splunk\bin\splunkd.exe
User          NT SERVICE\Splunkd
GrantedAccess 0x1fffff
```

**Observation.** `splunkd.exe` opens every process with PROCESS_ALL_ACCESS
every ~10 seconds for resource-usage introspection (this row barely appears
when PPL is on: the open fails). The second unprotected boot also produced
boot/logon opens:

| Time (IST) | SourceImage | GrantedAccess |
|---|---|---|
| 15:21:43 | `C:\WINDOWS\system32\csrss.exe` | `0x1fffff` |
| 15:21:43 | `C:\WINDOWS\system32\wininit.exe` | `0x1fffff` |
| 15:30:02 | `C:\WINDOWS\system32\taskhostw.exe` | `0x1410` |
| 15:41:23 | `C:\WINDOWS\system32\svchost.exe` | `0x1fffff` |

**Change.** Both the Sigma rule and the SPL gained filters by full path
suffix:

- `\Splunk\bin\splunkd.exe` (path suffix, not only the process name)
- `\Windows\System32\csrss.exe`, `wininit.exe`, `services.exe`,
  `winlogon.exe`, `smss.exe`, `taskhostw.exe`, `svchost.exe`, `lsass.exe`
- `\MsMpEng.exe` (Defender) kept

`taskmgr.exe`, `rundll32.exe`, `procdump*.exe` and `powershell.exe` are **not**
filtered. After the change the tuned SPL over 12:33-16:33 returned exactly
**3 rows**: the two probe `lsass-access` rows and the 15:17:33 `dump-tooling`
row.

**Limitation.** A binary named `svchost.exe` in `C:\Temp` still alerts (path
is `\Temp\svchost.exe`, not `\Windows\System32\svchost.exe`), but malicious
code injected into the real System32 `svchost.exe`/`taskhostw.exe` opening
LSASS would be allowlisted and missed. In production, narrow this with
signature checks or pair the rule with service-creation and image-load
monitoring.

**Lesson.** Service accounts cause most of the process-access noise. Allowlist
by full image path, keep the filter small, and note what the allowlist will
miss.

---

## 2026-12-21 - DE-006: branch-by-branch validation summary

| Branch | Test | Result |
|---|---|---|
| `dump-tooling` | `rundll32 comsvcs.dll, MiniDump 1256 C:\Windows\Temp\lsass-comsvcs.dmp full` (15:17:33) | 1 row; dump blocked by PPL (`0x80070005`); Defender blocked repeats |
| `lsass-access` | Elevated `OpenProcess` `0x1010` and `0x1FFFFF` with protection temporarily off (15:33:27) | 2 rows from `powershell.exe` |
| Negative control | Query-only opens `0x1000`, `0x2000`, `0x101000` by `svchost.exe` / `MsMpEng.exe` | 0 rows |
| Filtered noise | `splunkd.exe` (`0x1fffff`, ~220 rows/hour), System32 boot processes | 0 rows after allowlist |

Sigma rule parsed with `yamlcheck.ps1`. See `tests/T1003.001_lsass_access.md`
for the full record.

---

## 2026-12-21 - DE-006: post-deployment live fire and Triggered Alerts history

**Context.** DE-001 to DE-005 each showed a Triggered Alerts row after
deployment. DE-006 was deployed at ~20:05 after its validation rows had
already aged out of the 15-minute alert window, so a second controlled
protection-off round was run to keep the same standard.

**Observation.** 20:29 reboot with `RunAsPPL=0`; 20:34:46 elevated probe got
handles for `0x1010` and `0x1FFFFF`; the 20:45:26 scheduled run logged
`status=success, result_count=2, condition=1` and the Triggered Alerts page
showed `DE-006 LSASS Memory Access`, `High`, `Scheduled`, `Digest`.
Restoration (`RunAsPPL=2`, `RunAsPPLBoot=2`, reboot 21:11:59) followed.

**Triggered Alerts is live, not an audit log.** Two visible changes versus the
18 Dec screenshot (`08-alert-triggered.png`):

- `DE-001` (fired 2026-12-08 14:30) was gone: Splunk defaults to
  `alerts_max_history = 7d` under `[scheduler]` in `limits.conf`.
- A new `DE-005` row at 2026-12-21 15:00:47 came from the LSASS test's
  `rundll32 comsvcs.dll, MiniDump ...` launch, which also matches DE-005.

**Evidence.** Refreshed Triggered Alerts saved as
`docs/Screenshots/08b-alert-triggered.png`; old `08-alert-triggered.png` kept
as the earlier snapshot. Alert results: `13b-alert-lsass-results.png`.

**Lesson.** A screenshot of Triggered Alerts is a point-in-time capture. State
the capture date and retention rule when using it as evidence, and do not
treat an empty or shorter list as "the alert disappeared".

---

## 2026-12-21 - DE-007: why one detection needs three branches

**Context.** T1562.001 (Impair Defenses: Disable or Modify Tools) was tested
against Defender with a harmless exclusion add/remove and an `sc stop
WinDefend` attempt from one elevated script (`de007-test.ps1`).

**Observations.**

1. `Add-MpPreference -ExclusionPath C:\Windows\Temp\de007-test` succeeded and
   wrote Defender **5007** (New Value `...\Exclusions\Paths\C:\Windows\Temp\de007-test
   = 0x0`, 21:42:09.799). `Remove-MpPreference` wrote a second 5007 with the
   path in the Old Value only (21:42:15.070). The exclusion list was empty
   again afterwards.
2. Sysmon Event 1 logged the `powershell.exe ... -File ...de007-test.ps1`
   launch, but not the cmdlet name: the command line is only the script path.
   A command-line-only rule sees nothing.
3. `sc.exe stop WinDefend` was classified by Defender as
   `Trojan:Win32/MpTamperSrvDisableAV.H` **before the process was created**
   (1116 at 21:42:17.769 and .803; 1117 action Remove at 21:43:26.971). There
   is no `sc.exe stop WinDefend` in Sysmon Event 1, and `WinDefend` stayed
   `Running` / `NOT_STOPPABLE`. A command-line-only rule would miss this too.
4. Defender 5007 is noisy by nature: 53 events on 2026-12-21, including
   routine `ServiceStartStates = 0x1` -> `0x0` bookkeeping. Splunk field names
   from `renderXml=1` are `Old_Value` / `New_Value`; Defender 1116/1117
   expose `Threat_Name`, `Path`, `Action_Name`, `Action_ID`.

**Change.** One Splunk alert (`T1562.001_defender_tamper.spl`) with three
branches, fed by two Sigma rules because Sigma allows one logsource per rule:

- `tamper-command` - Sysmon Event 1 command lines (MpPreference cmdlets with
  `-Exclusion*`/`-Disable*`, service stop/config on Defender services,
  `reg add/delete ... Windows Defender ... Disable/Exclusion`,
  `MpCmdRun -RemoveDefinitions`). Not exercised by the script-file test.
- `defender-config` - Defender 5007 where `New_Value` contains `\Exclusions\`
  or matches `\Disable... = 0x1`. Ignores `Old_Value` so exclusion removal
  (cleanup) does not alert, and ignores the 49 routine 5007 rows that day.
- `tamper-blocked` - Defender 1116/1117 where `Threat_Name` contains
  `MpTamper`. This is the only branch that sees a prevented `sc stop`.

**Validation.** Tuned SPL over Today (25,715 events in the two channels)
returned exactly 4 rows, all from the test: 1 `defender-config` and 3
`tamper-blocked` (two 1116 rows with different `Path` strings, one 1117).

**Lesson.** For defense-evasion rules, cover both the attempt and the result.
Command lines are controlled by the attacker and may never contain the
cmdlet. Prevention removes the Sysmon row completely. Defender's own audit
and tamper events fill both gaps. Filter noisy audit channels on the value,
not only the event ID.

---

## 2026-12-21 - DE-007: alert fire and the 22:30 flush miss

**Context.** DE-007 was deployed as a scheduled alert (`*/15 * * * *`,
`dispatch.earliest_time = -15m`, `dispatch.latest_time = now`,
`result_count > 0`, trigger once, throttle 60m, High, `alert.expires = 365d`,
Shared in App) and live-fired by launching an elevated child
`powershell.exe -NoProfile -Command "Add-MpPreference -ExclusionPath
'C:\Windows\Temp\de007-test'"` and then removing the exclusion in the same
elevated session.

**Observations.**

1. Live fire at 22:20:51/22:20:58 produced the expected Sysmon Event 1
   (`tamper-command`) and Defender 5007 (`defender-config`). The 22:30:30
   scheduled run returned `result_count=0`. Its search.log shows only 83
   events / 188 KB scanned, covering data flushed up to 22:15:30 — the hot
   bucket had not yet flushed the 22:20 events when the search ran.
2. The same SPL run from the UI at 22:31:52 returned 6 rows (the 4
   pre-deployment rows plus the 2 new ones). The bucket slice covering
   22:15:28–22:32:17 was written at 22:32:19. So the rule and alert were
   correct; the timing of the scheduled run relative to the bucket flush was
   the cause.
3. The live fire was repeated at 22:45:14/22:45:22. The slice flushed within
   seconds, and the 23:00 run reported `result_count=2, condition=1` (fired).
   Triggered Alerts shows `DE-007 Windows Defender Tampering` at 23:00:05,
   High; View Results shows 2 rows (`defender-config` 5007, `tamper-command`
   Event 1 with `Add-MpPreference -ExclusionPath` in `CommandLine`).
4. Cleanup on both rounds: `exclusions_after_remove=` empty, `WinDefend`
   Running. `Remove-MpPreference` wrote a second 5007 with the path in
   `Old_Value` only, which the rule ignores by design, so the alert result
   was exactly 2 rows.

**Change.** No rule change. Process lesson: after a live test, either wait a
full schedule cycle or run the SPL once in the UI (which forces the hot bucket
to flush) before concluding the alert did not work. Check the dispatch
`search.log` / `info.csv` `_bytes_read` and `_scan_count` to see whether a
zero-result run actually searched the time window.

---

## 2026-12-22 - DE-008: WMI execution needs the caller and the child

**Design.** T1047 on Windows 11 26H2 has no `wmic.exe`; the modern interface
is PowerShell CIM/WMI (`Invoke-CimMethod -ClassName Win32_Process -MethodName
Create ...` or `Invoke-WmiMethod ... win32_process ... create`). One SPL and
one Sigma rule (Sysmon Event 1 only) carry two branches:

- `wmi-command` - caller command line contains `Invoke-CimMethod` /
  `Invoke-WmiMethod` + `Win32_Process` + `Create`, or `wmic` + `process` +
  `call` + `create`, or `[wmiclass]` + `Win32_Process` + `Create`.
- `wmi-child` - a process whose `ParentImage` ends in `\WmiPrvSE.exe`,
  excluding the small system allowlist (`WmiPrvSE.exe`, `WmiApSrv.exe`,
  `WerFault.exe`, `conhost.exe`, `taskhostw.exe`, `dllhost.exe`).

`wmi-command` records the attempt at launch time and fires even if the WMI
call fails; it depends on the cmdlet string being visible on the caller's
command line (missed when typed into an existing shell, placed in a script,
or encoded). `wmi-child` records the result regardless of how WMI was called,
and is the branch administrators and management software can also trigger.

**Baseline.** Tuned SPL over Last 7 days on 2026-12-22 returned 0 rows. No
benign `WmiPrvSE.exe` children were present; the allowlist was not exercised
by real management tooling on this single host.

**Live test (manual equivalent of Atomic T1047 #5).** `wmic.exe` is not
installed, so `Win32_Process.Create` was called through a non-elevated
`powershell.exe -NoProfile -Command "Invoke-CimMethod ..."` at about 13:56
IST. Splunk returned 2 rows: `wmi-child`
(`src=C:\Windows\System32\wbem\WmiPrvSE.exe`,
`detail=cmd.exe /c whoami > ...\de008-test.txt`) and `wmi-command` (caller
`powershell.exe`). The command created `de008-test.txt` containing
`lab-host\analyst`.

**Alert deployment and fire.** `DE-008 Windows WMI Execution` saved on
2026-12-22 (created 14:05:56, updated 14:07:35 IST): Scheduled `*/15 * * * *`,
Last 15 minutes, Number of Results > 0, Trigger Once, throttle 60m,
`alert.track=1`, High, `alert.expires=365d`, Shared in App.

| Step | Time (IST) | Result |
|---|---|---|
| Scheduled run 1 | 14:15:28 | `result_count=1`, `condition=1`, Digest, High; Triggered Alerts row 14:15:28 |
| View Results (14:00-14:15) | 14:18 | 1 row: `wmi-command` (caller `powershell.exe`) |
| Scheduled run 2 | 14:30:08 | `result_count=1`, `condition=1`, `suppressed=1` (60m throttle) |
| Scheduled run 3 | 14:45:21 | `result_count=1`, `condition=1`, `suppressed=1` (60m throttle) |

**Finding: the 14:15 firing captured only `wmi-command`, not `wmi-child`.**
Recheck over 14:45-14:55 after the alert was live showed each full execution
producing both rows again, with the child 1.3-1.6 s after the caller:

| Caller `wmi-command` (IST) | Child `wmi-child` (IST) | Gap |
|---|---|---|
| 14:47:20.326 (outer PowerShell) and 14:47:22.012 (inner `powershell.exe`) | 14:47:23.649 | 1.637 s from inner caller |
| 14:49:54.949 | 14:49:56.515 | 1.566 s |
| 14:50:14.308 | 14:50:15.803 | 1.495 s |
| 14:51:56.349 | 14:51:57.692 | 1.343 s |

This makes the 14:15 single-row result a window-boundary artifact: the caller
`powershell.exe` Event 1 is written when the test starts, while the
`WmiPrvSE.exe` child is not created until PowerShell has started and the CIM
call completes ~1.5 s later. A test launched in the last ~2 s of a 15-minute
window puts the caller inside the window and the child just after the end
(the 13:56 validation had both rows in one 15-minute range). The 14:30 and
14:45 scheduled runs also fired on caller rows at 14:28:36 and 14:31:57, but
added no Triggered Alerts entry because of the 60m throttle. Operational
calibration: launch live tests at least ~3 s before a window boundary, or
mid-window, so caller and child fall inside the same scheduled search.

**Second finding: substring matches can duplicate `wmi-command`.** My probe
ran through a wrapper PowerShell whose own command line contained the nested
`Invoke-CimMethod ... Win32_Process ... Create` text, so both the wrapper
process (14:47:20.326) and the inner `powershell.exe` (14:47:22.012) matched
`wmi-command`, plus the child. That is normal with substring matching because
the wrapper really did launch the command, but on busy launchers expect two
`wmi-command` rows. `target_key` is kept for grouping, not deduplication.

**Change.** No rule change. The 14:45-14:55 recheck produced 9 rows across 4
executions (4 `wmi-child` + 5 `wmi-command`), confirming both branches and
closing DE-008.

---

## 2026-12-22 - DE-009: ransomware file artifacts without real encryption

**Context.** T1486 (Data Encrypted for Impact) encrypts files and leaves a
ransom note. Detecting the encryption itself would need file-content or
entropy inspection, which Sysmon FileCreate (Event ID 11) does not provide.
The detection uses the visible artifacts instead: a sudden volume of files
written with known ransomware extensions, and ransom-note filenames.

**Rule design.** One Sigma rule (`T1486_ransomware_file_artifacts.yml`,
`file_event` / Sysmon EID 11) and one Splunk SPL
(`T1486_ransomware_encryption.spl`) with two branches:

- `mass-ransom-extension`: at least 20 distinct `TargetFilename` values per
  creating `Image` in the 15-minute alert window, ending in one of 31
  documented ransomware extensions (`.akira`, `.locked`, `.lockbit`,
  `.encrypted`, `.enc`, `.crypt`, ...).
- `ransom-note`: a single `.txt`, `.hta`, `.html` or `.htm` file whose
  basename contains `decrypt`, `ransom`, `recover`, `restore`, `your_files`,
  or `readme` together with `akira`/`decrypt`/`recover`/`restore`.

A single renamed file is a weak signal, so the extension branch is aggregated
with `stats count as events dc(TargetFilename) as files ... by reason, Image`
and thresholded on `files >= 20`. Ransom notes are much rarer, so one match
alerts. The Sigma rule emits one event per file; the SPL performs the
aggregation and threshold.

**Validation (Test 2).** Sysmon EID 11 baseline over Last 7 days: 1,779
events, 1,676 distinct targets, 45 images, 3 users. The targeted match query
returned 0 rows, so no listed extension or note name existed in retained data
before testing. Atomic T1486 #10 (Akira: 100 x 1 MB files in `C:\` plus a
Desktop note) needs elevation and would fill the system drive, so it was
adapted: 25 x 1 KB dummy files `dummy_01.akira` ... `dummy_25.akira` plus
`akira_readme.txt` in `Downloads\de009-test` (inside the `\Downloads\` include
of the SwiftOnSecurity Sysmon config). No real encryption, no UAC. The SPL
returned 26 events and 2 rows at 19:34:39 (`17-detection-ransomware.png`); the
test folder was removed.

**Alert deployment and fire.** `DE-009 Ransomware File Encryption` was saved
on 2026-12-22 at 19:45:27 IST (`create_saved_search` in `audit.log`):
Scheduled `*/15 * * * *`, Last 15 minutes (`dispatch.earliest_time = -15m`,
`dispatch.latest_time = now`), Number of Results > 0, Trigger Once, throttle
60m, `alert.track = 1`, High, `alert.expires = 365d`, Shared in App.

| Step | Time (IST) | Result |
|---|---|---|
| Live test | 19:46:37 | 26 EID 11 events (25 `.akira` + `akira_readme.txt`) inside the 19:45-20:00 window |
| Scheduled run (20:00 slot) | granted 20:00:00.686, fired 20:01:14 | `result_count=2`, `condition=1`, `suppressed=0`, `run_time=66.9` s, Digest, High; Triggered Alerts row 20:01:14 (`08b-alert-triggered.png`) |
| View Results (19:45-20:00) | ~20:02 | 2 rows: `mass-ransom-extension` (25 files / 25 events), `ransom-note` (1 file / 1 event), both `first_seen`/`last_seen` 19:46:37, `Image=powershell.exe`, `actors=LAB-HOST\analyst` (`17b-alert-ransomware-results.png`) |

The test folder was removed after the live test (confirmed absent).

**Observations.** (1) Both branches were written in the same second, so the
15-minute window captured the pair without the boundary problem seen in DE-008
(where the child arrived ~1.5 s after the caller). (2) The 20:00 slot took
66.9 s for DE-009 and 62.6 s for DE-008 (vs ~3-6 s when the host is idle),
while the 19:45 slot took ~6 s for DE-008; most likely scheduler/indexer
contention when all eight alerts start together. The alert still fired inside
the slot, and the 15-minute cadence has ample headroom. (3) The threshold uses
`files` (distinct `TargetFilename`), not `events`, so repeatedly writing the
same file cannot reach 20. (4) `16b`/`17b` View Results screenshots are
snapshots of the scheduled job's results; no ad-hoc rerun was needed.

**Change.** No rule change after testing. Coverage limits are recorded in the
test doc: FileCreate only logs configured paths/extensions (`\Downloads\` is
included, most user folders are not), the extension list is finite, the
threshold is 20 distinct files per 15 minutes per image, and T1490
(shadow-copy deletion / backup destruction) is not covered.

---

## 2026-12-22 - DE-010: outbound RDP client detection on a host without an RDP server

**Context.** The final stretch scenario is T1021.001 Remote Services: Remote
Desktop Protocol (lateral movement). The lab host is Windows 11 Home with the
RDP server disabled (`fDenyTSConnections = 1`, no listener on 3389), so inbound
RDP logons cannot be generated. The outbound/client side matches Atomic
T1021.001 #1 behaviour (an attacker on a compromised host launching `mstsc.exe`
towards another machine over TCP 3389) and is testable locally.

**Rule design.** Two Sigma rules because the signals come from different
Sysmon event types: `T1021.001_rdp_client.yml` (`process_creation`, EID 1,
image basename in `mstsc.exe`, `msrdc.exe`, `wfreerdp.exe`, `xfreerdp.exe`,
`rdesktop.exe`) and `T1021.001_rdp_network.yml` (`network_connection`, EID 3,
`DestinationPort: 3389`, `Initiated: 'true'`). One Splunk SPL
(`T1021.001_rdp_activity.spl`) unions them into reasons `rdp-client` and
`rdp-network`, with `detail` holding the full command line for client rows or
`DestinationIp:DestinationPort initiated=<bool>` for network rows. Severity is
Medium because RDP is common administration traffic; this host's 7-day
baseline had 0 matches.

**Validation (Test 2).** Sysmon EID 3 telemetry over Last 7 days showed
multiple destination ports/IPs and both `Initiated` values populated; the
targeted baseline query returned 0 rows. Atomic T1021.001 #1 uses `cmdkey`
for a stored credential then `mstsc /v:<host>`; the lab kept only the `mstsc`
launch toward localhost (no `cmdkey`, no credentials, no remote target).
Three rounds were needed:

1. `mstsc /v:127.0.0.1` with nothing listening -> EID 1 only; a refused TCP
   connection produced no EID 3.
2. A PowerShell `TcpListener` on `127.0.0.1:3389` accepted the connection
   (`connection accepted`), but Sysmon still wrote no EID 3 because the
   SwiftOnSecurity config excludes `DestinationIp 127.0.0.1` in the
   NetworkConnect exclude block.
3. A listener on IPv6 loopback `[::1]:3389` plus `mstsc /v:[::1]` succeeded:
   EID 1 at 20:31:51.286 and EID 3 at 20:31:54.142 (`mstsc.exe` to
   `0:0:0:0:0:0:0:1:3389`, `Initiated=true`). `::1` is not in the exclude list
   (`fe80:0:0:0...` is).

The raw query returned 5 events; the extra row was `powershell.exe` (the
listener accepting the connection) with `Initiated=false`. Adding
`Initiated = true` removed it: the final SPL returned 4 rows (3 `rdp-client` +
1 `rdp-network`) at 20:37 (`18-detection-rdp.png`). This mirrors the DE-008
finding that one action can create a caller-side and a child/server-side event;
the rule keeps the client side only.

**Alert deployment and fire.** `DE-010 RDP Client Activity` was saved on
2026-12-22 at 20:46:22 IST (`create_saved_search`), sharing/metadata updated
at 20:47:43 (`update_saved_search`, owner `admin`): Scheduled `*/15 * * * *`,
Last 15 minutes (`dispatch.earliest_time = -15m`, `dispatch.latest_time = now`),
Number of Results > 0, Digest mode, throttle 60m, `alert.track = 1`, Medium,
`alert.expires = 365d`, Shared in App.

| Step | Time (IST) | Result |
|---|---|---|
| Live test | between 20:47 and 21:00 | IPv6 loopback `mstsc /v:[::1]` + listener; 2 events (EID 1 + EID 3) inside the 20:45-21:00 window |
| Scheduled run (21:00 slot) | granted 21:00:00.731, fired 21:00:11.424 | `condition=1` at 21:00:11.324, `result_count=2`, `suppressed=0`, `run_time=9.520` s, Digest, Medium; audit completion 21:00:20.612 (`total_run_time=9.67`, `event_count=2`) |
| Triggered Alerts | 21:00:11 | `DE-010 RDP Client Activity` row, Medium, Digest, Scheduled; list 10 rows (`08b-alert-triggered.png`) |
| View Results (20:45-21:00) | after 21:00 | 2 rows: `rdp-network` (EID 3) and `rdp-client` (EID 1), both `mstsc.exe`, actor `LAB-HOST\analyst` (`18b-alert-rdp-results.png`) |

**Observations.** (1) Medium and Digest are Splunk's defaults, so the stanza
does not store `alert.severity` / `alert.digest_mode` keys for DE-010; the
`alert_fired` audit (`severity=3`, `digest_mode=1`, `triggered_alerts=1`) and
Triggered Alerts confirm the effective values. (2) The IPv6 loopback trick
validated the EID 3 branch without editing Sysmon or listening on a non-loopback
interface; on a real network a remote target on TCP 3389 is not excluded by the
config. (3) Both events fell in the same 15-minute window; the alert fired on
the first scheduled slot after deployment. (4) The 60m alert-level throttle now
suppresses DE-010 until ~22:00; no further test launches are needed.

**Change.** No rule change after testing. Coverage limits are recorded in the
test doc: outbound/client side only (inbound RDP logon events need an RDP
server host), fixed port 3389 for `rdp-network` (non-default RDP ports and RD
Gateway are not covered), five known client process names for `rdp-client`,
Sysmon config loopback/filter exclusions, no session/credential outcome, and
legitimate administrator RDP use will alert (allowlist by user/parent/schedule
in production).

---

## 2026-12-23 - DE-003 and DE-004: Microsoft Office Click-to-Run false positives

**Context.** Two alerts fired during routine host maintenance with no
attacker activity: `DE-004 Registry Run Key Persistence` at 14:30:41 IST
(`result_count=2`) and `DE-003 Suspicious Scheduled Task Creation` at
14:30:53 IST (`result_count=9`). Both scheduled runs evaluated 14:15-14:30.
The Triggered Alerts history showed both as Medium/Digest scheduled fires.

**Observation.** Host telemetry placed a Microsoft Office Click-to-Run update
at 14:19-14:31 IST: Office wrote `FrequentOfficeUpdateSchedule.xml`,
`ServiceWatcherSchedule.xml` and `PushRegistrationTask.xml` under
`C:\Program Files\Common Files\Microsoft Shared\ClickToRun\` at 14:29:26-28,
and MsiInstaller logged VC++ Redistributable and Office 16 Click-to-Run
Extensibility Component transactions from 14:29 to 14:31.

The DE-003 scheduled job result file contained nine Sysmon Event ID 1 rows,
all `schtasks.exe /Create` registering Microsoft Office tasks with `/XML`
under `C:\ProgramData\Microsoft\ClickToRun\{9AC08E99-230B-47e8-9721-4577B7F124EA}\`:

```
schtasks.exe /Create /tn "Microsoft\Office\Office Feature Updates C2R Client Logon" /XML "C:\ProgramData\Microsoft\ClickToRun\{...}\Microsoft_Office_Office Feature Updates C2R Client Logon.xml"
schtasks.exe /Create /tn "Microsoft\Office\Office Feature Updates C2R Client" /XML "C:\ProgramData\Microsoft\ClickToRun\{...}\Microsoft_Office_Office Feature Updates C2R Client.xml"
schtasks.exe /Create /tn "Microsoft\Office\Office Startup Maintenance" /XML "C:\ProgramData\Microsoft\ClickToRun\{...}\Microsoft_Office_Office Startup Maintenance.xml"
schtasks.exe /Create /tn "Microsoft\Office\Office Actions Server" /XML "C:\ProgramData\Microsoft\ClickToRun\{...}\Microsoft_Office_Office Actions Server.xml"
schtasks.exe /Create /tn "Microsoft\Office\Office Performance Monitor" /XML "C:\ProgramData\Microsoft\ClickToRun\{...}\Microsoft_Office_Office Performance Monitor.xml"
schtasks.exe /Create /tn "Microsoft\Office\Office Feature Updates Logon" /XML "C:\ProgramData\Microsoft\ClickToRun\{...}\Microsoft_Office_Office Feature Updates Logon.xml"
schtasks.exe /Create /tn "Microsoft\Office\Office Feature Updates" /XML "C:\ProgramData\Microsoft\ClickToRun\{...}\Microsoft_Office_Office Feature Updates.xml"
```

The DE-004 scheduled job result file contained two Sysmon Event ID 13 rows
written by the Visual C++ Redistributable installer running as `SYSTEM` from
`C:\Windows\Temp\{...}\.be\`:

| Image | TargetObject | Details | writer_hit / value_hit |
|---|---|---|---|
| `VC_redist.x86.exe` | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce\{0e4ccf1b-d073-4cfe-8a24-e86185719b56}` | `"C:\ProgramData\Package Cache\{0e4ccf1b-...}\VC_redist.x86.exe" /burn.runonce` | 0 / 1 |
| `VC_redist.x64.exe` | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce\{91ee571b-0e8a-4c65-9eaf-2e2f5fc60c00}` | `"C:\ProgramData\Package Cache\{91ee571b-...}\VC_redist.x64.exe" /burn.runonce` | 0 / 1 |

**Analysis.**

1. DE-003: the `schtasks.exe` branch tests the whole command line for the
   `programdata` location token. `/XML` names the task definition file, not a
   task action, so the Office Click-to-Run definition path matched even though
   the registered tasks were ordinary signed Office maintenance tasks.
2. DE-004: the 12/18 tuning already added the Package Cache exclusion, but
   only to the repository SPL and Sigma rule. The live saved search still
   contained `| where writer_hit = 1 OR value_hit = 1`, so `value_hit=1` on the
   installer cache path alerted again. This was the same false positive as
   12/17, not a new rule defect.
3. Comparing the `search` values in
   `Splunk\etc\apps\search\local\savedsearches.conf` with `rules\splunk\*.spl`
   exposed the drift: DE-003 (pre-fix) and DE-004 were stale on the live
   alerts, and DE-001, DE-002 and DE-005 ran older output variants than the
   repository SPL (table/columns only, not selection logic).

**Change.**

- DE-003: added `office_c2r` to the SPL. A `schtasks.exe /Create` row with
  `/XML`, task name under `\Microsoft\Office\`, XML path under
  `\ProgramData\Microsoft\ClickToRun\` and `.xml` is excluded from the Sysmon
  branch; the 4698 branch is unchanged. Sigma adds
  `filter_office_clicktorun` and excludes it in `condition`.
- DE-004: no repository rule change. The live saved search was replaced with
  the repository SPL (including the Package Cache exclusion) on 2026-12-23 at
  15:33:11 IST.
- DE-003: live saved search replaced with the tuned SPL on 2026-12-23 at
  15:33:29 IST.
- DE-001, DE-002 and DE-005: live saved searches replaced with the repository
  SPL at 15:39:18, 15:39:40 and 15:40:01 IST. No selection logic changed; the
  output tables now match the final repository rules. All 10 live saved
  searches were compared with `rules/splunk/*.spl` and match exactly.

**Verification.**

| Check | Time range | Result |
|---|---|---|
| Tuned DE-003 SPL | 2026-12-23 14:15-14:30 | 0 rows (nine Office rows excluded) |
| Tuned DE-003 SPL | 2026-12-16 20:45-21:05 | 2 rows: Sysmon EventCode 1 + Security 4698 for `SOCLAB-T1053-manual`, `task_cmd = powershell.exe` |
| Tuned DE-004 SPL | Last 7 days (2026-12-16 14:30 to 2026-12-23 15:29) | 3 rows, all 12/16 validation writes: `socks5_powershell` (22:59:39 and 23:09:26) and `Atomic Red Team` (23:01:33); no rows from the 12/17 or 12/23 `VC_redist` writes |

Both live saved searches were saved successfully and their `search` values now
match the repository SPL. The DE-001, DE-002 and DE-005 updates followed the
same way; all 10 deployed alerts now match `rules/splunk/*.spl`. The few
expected-result screenshots were not stored in the repository; the validation
results were confirmed live in Splunk.

**Lesson.** Update the live alert in the same change as the rule, and check
`savedsearches.conf` against the repo SPL after every tune. A rule that only
exists in Git is not deployed. Also, a path token inside a command-line switch
(`/XML`) is not reliable on its own: the switch value may be a definition file
rather than a path that ran.
