# T1047 — Windows Management Instrumentation (WMI)

| Field | Value |
|---|---|
| Technique | T1047 Windows Management Instrumentation |
| Tactic | Execution |
| Rule | `rules/sigma/T1047_wmi_execution.yml` (Sysmon Event ID 1, YAML parsed OK) |
| SPL | `rules/splunk/T1047_wmi_execution.spl` |
| Splunk alert | `DE-008 Windows WMI Execution` |
| Severity | High |
| Data source | Sysmon Event ID 1 (process creation: `Image`, `CommandLine`, `ParentImage`) |
| Host | Single Windows 11 host (26H2), Splunk Enterprise 10.6, Splunk_TA_windows 12.0.0, Sysmon v15.22 with SwiftOnSecurity config |

## Attack in one paragraph

Windows Management Instrumentation (WMI) is a built-in management service. A
program can ask it to list processes, read the registry, change services — or
start a process through the `Win32_Process.Create` method. Attackers abuse that
last capability (MITRE T1047) to launch commands and payloads without running
them as a child of their own tool: Windows' own WMI provider host,
`WmiPrvSE.exe`, spawns the process instead. The same interface works over the
network (DCOM/RPC), so it is popular for lateral movement and "fileless"
execution. On this host `wmic.exe` has been removed (Windows 11 26H2), so the
modern interface is PowerShell CIM/WMI:
`Invoke-CimMethod -ClassName Win32_Process -MethodName Create ...` or
`Invoke-WmiMethod -Path win32_process -Name create ...`. What Sysmon Event ID 1
shows is either the caller's command line, the spawned process with
`ParentImage = C:\Windows\System32\WmiPrvSE.exe`, or both.

## Detection logic

| `reason` | Trigger (Sysmon Event ID 1) |
|---|---|
| `wmi-child` | `ParentImage` ends with `\WmiPrvSE.exe` and the child is not one of the allowlisted system images (`WmiPrvSE.exe`, `WmiApSrv.exe`, `WerFault.exe`, `conhost.exe`, `taskhostw.exe`, `dllhost.exe`) |
| `wmi-command` | command line contains `Invoke-CimMethod` / `Invoke-WmiMethod` **and** `Win32_Process` **and** `Create` anywhere; or `wmic` + `process` + `call` + `create`; or `[wmiclass]` + `Win32_Process` + `Create` |

Why both branches in one Sigma rule and one SPL alert: `wmi-command` sees the
caller at launch time, but the cmdlet disappears if it is typed into an
already-running shell, placed in a script file, or encoded (`-EncodedCommand`).
`wmi-child` sees the result — the payload under `WmiPrvSE.exe` — regardless of
how WMI was invoked. The cost is that administrators and management tools also
create processes through WMI, so benign system children are allowlisted and
production needs a tuned allowlist.

The result table is `_time reason EventCode actor src detail target_key`.

## Test 1 — validation against history (baseline)

The tuned SPL was run in Splunk over **Last 7 days**. Result: **0 rows**. No
WmiPrvSE child processes or WMI process-creation command lines existed in the
retained data before testing, so the allowlist and the two branches produced no
false positives.

## Test 2 — live test (manual equivalent of Atomic T1047 #5 on Windows 11 26H2)

Atomic Red Team `T1047` Test #5 (`WMI Execute Local Process`) is
`wmic process call create <process>`. `wmic.exe` is not installed on this host
(checked: `Get-Command wmic.exe` -> not found), so the same WMI method
(`Win32_Process.Create`) was called through PowerShell CIM instead, non-elevated,
on 2026-12-22 at about 13:57 IST:

```powershell
powershell.exe -NoProfile -Command "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c whoami > C:\Users\analyst\AppData\Local\Temp\de008-test.txt'}"
```

The wrapper starts a **new** `powershell.exe` with the cmdlet on its command
line, so the caller's Event ID 1 is recorded; `WmiPrvSE.exe` then spawns
`cmd.exe`. Observed: `de008-test.txt` contained `lab-host\analyst` and was
deleted afterwards.

Splunk result over the last 15 minutes: **2 events**.

| `_time` (IST) | `reason` | `EventCode` | `actor` | `src` | `detail` |
|---|---|---|---|---|---|
| ~13:57 | `wmi-child` | 1 | `LAB-HOST\analyst` | `C:\Windows\System32\wbem\WmiPrvSE.exe` | `cmd.exe /c whoami > C:\Users\analyst\AppData\Local\Temp\de008-test.txt` |
| ~13:57 | `wmi-command` | 1 | `LAB-HOST\analyst` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c whoami > C:\Users\analyst\AppData\Local\Temp\de008-test.txt'}"` |

Two rows from one execution is by design: one for the caller (`wmi-command`)
and one for the process WMI created (`wmi-child`).

## Test 3 — alert deployment and live fire

The alert `DE-008 Windows WMI Execution` was saved in Splunk on 2026-12-22
(created 14:05:56, updated 14:07:35 IST): Scheduled `*/15 * * * *`, Last 15
minutes (`dispatch.earliest_time = -15m`, `dispatch.latest_time = now`),
Number of Results > 0, Trigger Once, throttle 60m, `alert.track = 1`,
`alert.severity = 4` (High), `alert.expires = 365d`, Shared in App.

A live fire with the same non-elevated `Invoke-CimMethod` command as Test 2 was
run before the 14:15 scheduled search.

| Step | Time (IST) | Result |
|---|---|---|
| Scheduled alert run | 14:15:28 | `result_count=1`, `condition=1` (fired), Digest, High; row added to Triggered Alerts at 14:15:28 (`08b-alert-triggered.png`) |
| View Results | 14:00–14:15 window | **1 row** from the alert's View Results: `reason=wmi-command`, `src=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `detail` holds the `Invoke-CimMethod ... Win32_Process ... Create ...` command |

The `wmi-child` row was **not** in the 14:00–14:15 snapshot (findings #6 and
#7). Scheduled runs at 14:30:08 and 14:45:21 also returned `result_count=1`
and `condition=1` but `suppressed=1` by the 60m throttle, so no new Triggered
Alerts rows were created.

Evidence screenshots: `16-detection-wmi.png` (Test 2 validation, 2 rows:
`wmi-child` and `wmi-command`), `08b-alert-triggered.png` (Triggered Alerts
with DE-008 High at 14:15:28), `16b-alert-wmi-results.png` (DE-008 SPL over
14:15–14:45: 2 caller-only `wmi-command` rows at 14:28:36.371 and
14:31:57.468), `16c-wmi-recheck.png` (DE-008 SPL over 14:51–14:55:
`wmi-command` at 14:51:56.349 + `wmi-child` at 14:51:57.692).

## Test 4 — recheck of the WmiPrvSE child branch

After the 1-row firing I re-ran the SPL ad hoc over `14:45–14:55` (no rule
change). I ran one non-elevated probe (`de008-probe.txt`, deleted afterwards)
and repeated the Test 2 command three times. Every execution produced the
`wmi-child` row, with the child written 1.3–1.6 s after the caller:

| Run | Caller `wmi-command` (IST) | Child `wmi-child` (IST) | Gap |
|---|---|---|---|
| Manual probe | 14:47:20.326 (outer PowerShell) and 14:47:22.012 (inner `powershell.exe`) | 14:47:23.649 | 1.637 s from inner caller |
| Run 1 | 14:49:54.949 | 14:49:56.515 | 1.566 s |
| Run 2 | 14:50:14.308 | 14:50:15.803 | 1.495 s |
| Run 3 | 14:51:56.349 | 14:51:57.692 | 1.343 s |

Every `wmi-child` row had `src = C:\Windows\System32\wbem\WmiPrvSE.exe` and
`detail = cmd.exe /c whoami > C:\Users\analyst\AppData\Local\Temp\de008-*.txt`.
The combined 14:45–14:55 result was 9 rows: 4 `wmi-child` + 5 `wmi-command`
(the probe's outer wrapper added one extra `wmi-command`, finding #8).
Screenshot: `16c-wmi-recheck.png` (2 events in 14:51–14:55: `wmi-command`
14:51:56.349 and `wmi-child` 14:51:57.692).

## Findings

| # | Finding | Action |
|---|---|---|
| 1 | `wmic.exe` is not present on Windows 11 26H2, so Atomic T1047 tests built on `wmic process call create` (#5, #6, #9, #12) cannot run here | Used `Invoke-CimMethod -ClassName Win32_Process -MethodName Create` (the same WMI method) as the manual equivalent; rule keeps the `wmic` pattern for older hosts |
| 2 | Typing `Invoke-CimMethod` in an already-running PowerShell window does not produce an Event 1 for the cmdlet — the shell process was created earlier | Test launches a child `powershell.exe -NoProfile -Command "..."` so the caller command line is recorded by Event 1 |
| 3 | One WMI execution produced 2 rows (`wmi-command` for the caller, `wmi-child` for the `cmd.exe` spawned by `WmiPrvSE.exe`) | Expected; `View Results` should show both |
| 4 | Historical baseline over Last 7 days was 0 rows; no benign `WmiPrvSE.exe` children were observed on this host | Allowlist (`WmiPrvSE`, `WmiApSrv`, `WerFault`, `conhost`, `taskhostw`, `dllhost`) not yet exercised by real benign events; tune if management/monitoring software is installed |
| 5 | `wmi-child` uses `ParentImage` `C:\Windows\System32\WmiPrvSE.exe`; the child path stays in `Image` and the full command line in `CommandLine` | `src` = parent path on the child branch, caller `Image` on the command branch |
| 6 | `wmi-child` Event 1 is written ~1.3–1.6 s after `wmi-command` (PowerShell startup + CIM call) | A test launched in the last ~2 s of a 15-minute window puts the caller inside and the child just after the window end; start the test at least 3 s before the boundary or mid-window |
| 7 | First live fire (14:00–14:15 window) fired at 14:15:28 with `result_count=1`; View Results had only `wmi-command` | No rule change. Test 4 recheck (14:47–14:52) produced both rows on every run when the pair was inside one window; single-row firing was a window-boundary artifact, not a rule defect |
| 8 | A wrapper PowerShell whose command line embeds the nested `Invoke-CimMethod ... Win32_Process ... Create` text also matches `wmi-command` (probe: wrapper 14:47:20.326 + inner 14:47:22.012 + child 14:47:23.649) | Substring matching by design; the wrapper really did launch the command. `target_key` groups rows but no dedupe; expect an extra caller row from launchers |
| 9 | Scheduled runs at 14:30:08 and 14:45:21 returned `result_count=1`, `condition=1`, `suppressed=1`; Triggered Alerts kept only the 14:15:28 entry | Expected 60m alert-level throttle behavior; not a detection failure |

## Coverage limits

- Only Sysmon Event ID 1 (process creation). WMI activity that does not create
  a process — reconnaissance (`Get-CimInstance Win32_Process`, `wmic process
  get`, registry or service queries) and remote WMI connections seen from the
  source host — is not covered by this rule.
- `wmi-command` matches command lines containing `Invoke-CimMethod`,
  `Invoke-WmiMethod`, `wmic ... process ... call ... create`, or
  `[wmiclass]` + `Win32_Process` + `Create`. VBScript/COM callers
  (`GetObject("winmgmts:")`), C# `ManagementObject`, scripts and encoded
  commands do not show those strings; `wmi-child` still catches the spawned
  process.
- Atomic T1047 #8 (derived WMI class, `Win32_Atomic`) needs administrator rights
  and changes the WMI repository; not run. Its caller command line would not
  match `wmi-command` (`Invoke-WmiMethod -Path Win32_Atomic -Name create`), but
  `wmi-child` would see the child. Not verified on this host.
- Atomic T1047 #7 (PowerShell `-EncodedCommand` -> `Invoke-WmiMethod
  win32_process create notepad.exe`) would trip DE-001 on the encoded caller
  and `wmi-child` on the child; `wmi-command` would not match because the
  cmdlet is inside base64. Not yet run on this host.
- Remote execution *originating* from this host (`Invoke-CimMethod
  -ComputerName other`) creates the process on the remote target; this host's
  command line still contains `Invoke-CimMethod` + `Win32_Process` + `Create`,
  so `wmi-command` would alert on the source. The destination host needs the
  Sysmon rule/alert deployed separately.
- Legitimate administrators, endpoint-management tools, monitoring agents and
  installers that start processes through WMI will fire `wmi-child`. Production
  deployment needs an allowlist of known management activity/paths.
