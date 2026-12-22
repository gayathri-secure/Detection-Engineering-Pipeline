# T1486 - Data Encrypted for Impact (ransomware)

| Field | Value |
|---|---|
| Technique | T1486 Data Encrypted for Impact |
| Tactic | Impact |
| Rule | `rules/sigma/T1486_ransomware_file_artifacts.yml` (Sysmon Event ID 11, YAML parsed OK) |
| SPL | `rules/splunk/T1486_ransomware_encryption.spl` |
| Splunk alert | `DE-009 Ransomware File Encryption` |
| Severity | High |
| Data source | Sysmon Event ID 11 (file create: `TargetFilename`, `Image`, `User`) |
| Host | Single Windows 11 host (26H2), Splunk Enterprise 10.6, Splunk_TA_windows 12.0.0, Sysmon v15.22 with SwiftOnSecurity config |

## Attack in one paragraph

Ransomware encrypts a victim's files and demands payment for the key. The
encryption itself uses normal Windows cryptography, so the useful detection
signal is the **effect**: a process suddenly writes many files with a new
extension (`.akira`, `.locked`, `.encrypted`, ...) and drops a ransom note
(`akira_readme.txt`, `HOW_TO_DECRYPT.txt`, ...). The MITRE technique is T1486
Data Encrypted for Impact. The related precursor of deleting shadow copies or
backups is T1490 (Inhibit System Recovery); it is not covered by this rule.
Our SwiftOnSecurity Sysmon config logs Sysmon Event ID 11 (FileCreate) for
`\Downloads\` and for a set of risky extensions, so the safe lab simulation
runs in a folder under `Downloads` and never encrypts or changes real files.

## Detection logic

| `reason` | Trigger (Sysmon Event ID 11) |
|---|---|
| `ransom-note` | File with extension `.txt`, `.hta`, `.html` or `.htm` whose basename contains `decrypt`, `ransom`, `recover`, `restore`, `your_files`, or (`readme` + `akira`/`decrypt`/`recover`/`restore`) |
| `mass-ransom-extension` | At least **20 distinct files** written in the 15-minute alert window with a known ransomware extension (`.akira`, `.locked`, `.lockbit`, `.encrypted`, `.enc`, `.crypt`, `.crypted`, `.conti`, `.ryk`, `.dharma`, `.phobos`, `.wcry`, `.wncry`, `.zepto`, `.cerber`, `.locky`, `.revil`, `.sodinokibi`, `.maze`, `.ragnar`, `.avos`, `.mallox`, `.blackcat`, `.royal`, `.clop`, `.blackbasta`, `.rhysida`, `.babuk`, `.hive`, `.blackmatter`, `.darkside`), grouped by creating `Image` |

A single `.akira` file is a weak signal, so the extension branch is aggregated
and thresholded at 20 distinct files per `Image` in the search window. A
ransom note is much rarer, so the note branch alerts on one file. The Sigma
rule emits one event per matching file; the Splunk SPL applies the 20-file
threshold.

The result table is `reason Image files events first_seen last_seen actors
sample_target`.

## Test 1 - baseline against history (Last 7 days)

**1a. Sysmon Event 11 volume and field check.**

```spl
index=main sourcetype=XmlWinEventLog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| stats count as total_events dc(TargetFilename) as distinct_targets dc(Image) as distinct_images dc(User) as distinct_users
```

Result: `total_events = 1779`, `distinct_targets = 1676`,
`distinct_images = 45`, `distinct_users = 3`. Event ID 11 is present and
`TargetFilename`, `Image` and `User` are populated.

**1b. Targeted ransom-artifact match.** The same evaluation logic and lists
as the final SPL (without `stats`/threshold) was run over **Last 7 days**.
Result: **0 rows**. No `.akira` or other listed ransomware extension and no
ransom-note name existed in the retained data before testing.

## Test 2 - safe live test (adapted Atomic T1486 #10, no UAC)

Atomic Red Team `T1486` Test #10 (`Akira Ransomware drop Files with .akira
Extension and Ransomnote`) writes 100 x 1 MB random files to `C:\` and a note
to the Desktop; its command requires elevation and touches the system drive
root. It was adapted to a non-elevated lab simulation: 25 x 1 KB dummy
`.akira` files and one `akira_readme.txt` note in
`C:\Users\analyst\Downloads\de009-test`, with no real encryption.

```powershell
$dir = "$env:USERPROFILE\Downloads\de009-test"
if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
New-Item -ItemType Directory -Path $dir | Out-Null
1..25 | ForEach-Object {
  [IO.File]::WriteAllBytes((Join-Path $dir ("dummy_{0:D2}.akira" -f $_)), (New-Object byte[] 1024))
}
Set-Content -Path (Join-Path $dir 'akira_readme.txt') -Value 'T1486 lab simulation - dummy files only, no real encryption.'
(Get-ChildItem $dir).Count
```

Output: `26` (25 `.akira` + 1 `.txt`). Cleanup
(`Remove-Item $dir -Recurse -Force`) succeeded after the query.

The DE-009 SPL over **19:19:51-19:34:51 IST** on 2026-12-22 saw **26 events**
and returned **2 rows**:

| `reason` | `Image` | `files` | `events` | `first_seen` | `last_seen` | `actors` | `sample_target` |
|---|---|---|---|---|---|---|---|
| `mass-ransom-extension` | `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` | 25 | 25 | 2026-12-22 19:34:39 | 2026-12-22 19:34:39 | `LAB-HOST\analyst` | `C:\Users\analyst\Downloads\de009-test\dummy_25.akira` |
| `ransom-note` | `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` | 1 | 1 | 2026-12-22 19:34:39 | 2026-12-22 19:34:39 | `LAB-HOST\analyst` | `C:\Users\analyst\Downloads\de009-test\akira_readme.txt` |

Screenshot: `17-detection-ransomware.png` (26 events, 2 result rows).

## Test 3 - alert deployment and live fire

The alert `DE-009 Ransomware File Encryption` was saved in Splunk on
2026-12-22 at 19:45:27 IST (`create_saved_search` in `audit.log`): Scheduled
`*/15 * * * *`, Last 15 minutes (`dispatch.earliest_time = -15m`,
`dispatch.latest_time = now`), Number of Results > 0, Trigger Once, throttle
60m, `alert.track = 1`, `alert.severity = 4` (High), `alert.expires = 365d`,
Shared in App.

The safe test script from Test 2 was run again at **19:46:37** (26 new Event
ID 11 events) inside the 19:45-20:00 window.

| Step | Time (IST) | Result |
|---|---|---|
| Alert saved | 19:45:27 | `DE-009 Ransomware File Encryption`, Scheduled `*/15 * * * *`, High, Shared in App |
| Live test | 19:46:37 | 25 dummy `.akira` files + `akira_readme.txt` in `Downloads\de009-test`; 26 Event ID 11 events; test folder removed after the run (confirmed absent) |
| Scheduled alert run | 20:00:00 slot (audit `granted` 20:00:00.686), fired 20:01:14 | `result_count=2`, `condition=1` (fired), `suppressed=0`, Digest, High, `run_time=66.9` s; row added to Triggered Alerts at 20:01:14 (`08b-alert-triggered.png`) |
| View Results | 19:45-20:00 window | **2 rows** (`17b-alert-ransomware-results.png`): `mass-ransom-extension` (25 files / 25 events, `first_seen` = `last_seen` 2026-12-22 19:46:37) and `ransom-note` (1 file / 1 event, 19:46:37), both `Image = C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe`, `actors = LAB-HOST\analyst` |

## Findings

| # | Finding | Action |
|---|---|---|
| 1 | SwiftOnSecurity Sysmon config logs FileCreate only for listed paths/extensions; `\Downloads\` is included, while `AppData\Local\Temp` and Desktop are not general FileCreate hits | Test folder placed in `\Downloads\de009-test`; non-elevated and fully logged. Real encryption outside logged paths may be missed (coverage limit) |
| 2 | Atomic T1486 #10 writes 100 MB to `C:\` root and needs elevation; it would fill the system drive and is not safe as written | Adapted to 25 x 1 KB dummy files + `akira_readme.txt` in `Downloads\de009-test`; same extensions/artifacts, no real encryption, no UAC |
| 3 | One execution generated 26 Event ID 11 events; `stats` collapsed them into 2 rows (25 extension + 1 note) | Alert results show one row per `reason`/`Image`, with `files`, `events` and time bounds; threshold on `files >= 20` |
| 4 | Baseline: 1779 Event ID 11 events, 1676 distinct targets over 7 days; targeted match query 0 rows | Threshold kept at 20 distinct files for the extension branch; note branch single-file |
| 5 | `TargetFilename` paths use backslashes; SPL derives basename (`split(target,"\\")`) and extension (`split(base,".")`) instead of regex escaping | Deterministic case-insensitive (`lower`) basename/extension; no regex dependency |
| 6 | `events` equals `files` for this test because each file create is one Event ID 11; `dc(TargetFilename)` is the threshold field | Use `files >= 20`, not `events`, so repeated writes to the same file cannot reach the threshold |
| 7 | Sysmon attributes the created files to the writing process (`powershell.exe` in the test) and records `LAB-HOST\analyst` in `User` | Grouped by `reason, Image`; `actors` is `values(User)`; if ransomware runs from another process the row shows that image |
| 8 | Alert saved at 19:45:27; the live test at 19:46:37 landed inside the 19:45-20:00 scheduled window, so the first scheduled run (20:00:00) saw both rows with `suppressed=0` | Launch a live test mid-window after the alert is saved so both branches fall inside one scheduled search; the branch logic needs no time offset (all files are written within the same second) |
| 9 | The 20:00:00 slot completed at 20:01:14 (`run_time=66.9` s) while DE-008 completed at the same moment (`run_time=62.6` s); individual 19:45 runs took ~6 s | Expected scheduler contention when all 8 alerts start at `:00`; the 15-minute cadence has ample headroom. Triggered Alerts records the fire/completion time (20:01:14), not the scheduled slot (20:00:00) |

## Coverage limits

- **Sysmon FileCreate coverage only.** The SwiftOnSecurity config includes
  `\Downloads\`, and targeted extensions (`.exe`, `.dll`, `.ps1`, `.bat`,
  `.cmd`, `.hta`, ...) anywhere, but does not log every file create in
  Documents, Desktop, `AppData\Local\Temp` or other user directories. Files
  with non-listed extensions created there are invisible to Event ID 11; a
  production Sysmon config should add user-data directories and shadow-copy
  paths.
- **Extension list is finite.** Only the documented ransomware families are
  matched. Unknown/new extensions, double extensions with an unlisted final
  suffix, in-place encryption without renaming, or encryption of files whose
  extension is not listed are missed.
- **Threshold window.** `mass-ransom-extension` requires 20 distinct files per
  `Image` inside one 15-minute alert window. A slow ransomware encrypting fewer
  than 20 files in 15 minutes, or a burst straddling the window boundary
  (part before and part after the scheduled run), may not meet the threshold.
  Run more frequently with overlapping windows in production.
- **Ransom-note names are heuristic.** Notes that use images (`.bmp`, `.png`),
  `.lnk`, no extension, or unusual names are missed. A benign download named
  e.g. `HOW_TO_RECOVER_FILES.txt` can false-positive `ransom-note`; browser
  or path allowlisting is needed in production.
- **No content or entropy inspection.** Detection is filename/volume-based,
  not cryptographic. Legitimate backup/archive tools writing 20+ `.enc` or
  `.crypted` files in 15 minutes will fire and need an allowlist.
- **No T1490 coverage.** Shadow copy deletion, backup destruction, recovery
  disabling and remote-share encryption are separate techniques/branches not
  covered here.
- **Single host.** Only local Sysmon FileCreate on this host is queried; file
  encryption on remote SMB shares or other hosts requires the rule/agent on
  those systems.

## Evidence screenshots

- `17-detection-ransomware.png` - Test 2 validation SPL over 19:19:51-19:34:51
  IST: 26 events, 2 rows (`mass-ransom-extension` with `files=25` and
  `ransom-note` with `files=1`) at 19:34:39.
- `17b-alert-ransomware-results.png` - Test 3 live test / DE-009 View Results
  over 19:45-20:00 IST: 26 events, 2 rows at 19:46:37.
- `08b-alert-triggered.png` - Triggered Alerts refreshed after the DE-009 fire:
  top row `DE-009 Ransomware File Encryption`, 2026-12-22 20:01:14 IST, High,
  Digest, Scheduled (9 rows total).
