# T1105 — Ingress Tool Transfer via Built-in Download Utilities

| Field | Value |
|---|---|
| Technique | T1105 Ingress Tool Transfer |
| Tactic | Command and Control |
| Rule | `rules/sigma/T1105_ingress_tool_transfer.yml` |
| SPL | `rules/splunk/T1105_ingress_tool_transfer.spl` |
| Splunk alert | `DE-002 Ingress Tool Transfer` |
| Severity | Medium |
| Data sources | Sysmon Event ID 1 (process creation), 22 (DNS query), 11 (file create), 3 (network connect, when configured) |
| Host | Single Windows 11 host, Splunk Enterprise 10.6, Splunk_TA_windows 12.0.0, Sysmon v15.22 with SwiftOnSecurity config |

## Attack in one paragraph

Instead of shipping their own downloader, attackers use signed Microsoft
binaries that already exist on every Windows host — `certutil`, `curl`,
`bitsadmin`. These are LOLBins (living-off-the-land binaries): application
allow-listing trusts them, so they can fetch a payload from the internet without
introducing a suspicious executable. T1105 sits directly after execution and
before persistence: it is the step where the real payload arrives.

## Detection logic

1. Match a process-creation event for `certutil.exe`, `curl.exe` or
   `bitsadmin.exe`.
2. Require the download switch (`-urlcache`, `-o`, `--output`, `/transfer`, ...).
3. Require an HTTP or HTTPS URL in the same command line.
4. Correlate every event sharing that `ProcessGuid` — the DNS lookup, the file
   creation and, where available, the network connection — into one row.

The result is a single record: **tool, launch method, destination, file written.**

## Test 1 — certutil (blocked before execution)

Atomic test `T1105-7 certutil download (urlcache)`
GUID `dd3b61dd-7bbc-48cd-ab51-49ad1a776df0`

```powershell
Invoke-AtomicTest T1105 -TestNumbers 7 -PathToAtomicsFolder $atomics
```

Result: **the attack never ran.**

```
Executing test: T1105-7 certutil download (urlcache)
Exception calling "Start" with "0" argument(s): "Access is denied"
```

Windows Defender had already classified the command line:

```
ThreatID : 2147726914   Trojan:Win32/Ceprolad.A
Resource : CmdLine:_C:\Windows\System32\cmd.exe /c cmd /c certutil -urlcache -split -f
           https://www.example.com/ Atomic-license.txt
```

The same block occurred with the default URL and with an overridden URL, so the
signature is on the behaviour, not the destination. Reproduced from an
independent shell: any `certutil ... -urlcache ... http...` command line fails at
process creation with `os error 5`.

Conclusion: **endpoint protection prevented the technique, so no telemetry
existed to detect.** The certutil branch remains in the rule for environments
where Defender behaviour monitoring is absent or excluded.

## Test 2 — curl (executed, detected)

Atomic test `T1105-18 Curl Download File`
GUID `2b080b99-0deb-4d51-af0f-833d37c4ca6a`

The default payload is a DLL from the atomic repository, which Defender is
likely to quarantine. The URL was therefore overridden with a harmless file so
the transfer behaviour stays identical while the content stays benign:

```powershell
$atomics = 'D:\projects\SOC-Lab\Tools\AtomicRedTeam\atomic-red-team\atomics'

Invoke-AtomicTest T1105 -TestNumbers 18 -PathToAtomicsFolder $atomics `
  -InputArgs @{ file_download = 'https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/LICENSE.txt' }

Invoke-AtomicTest T1105 -TestNumbers 18 -PathToAtomicsFolder $atomics -Cleanup
```

Commands executed by the test:

```
C:\Windows\System32\Curl.exe -k <url> -o       c:\users\public\music\allthethingsx64.dll
C:\Windows\System32\Curl.exe -k <url> --output c:\users\public\music\allthethingsx64.dll
C:\Windows\System32\Curl.exe -k <url> -o       c:\programdata\allthethingsx64.dll
C:\Windows\System32\Curl.exe -k <url> -o       %Temp%\allthethingsx64.dll
```

### Observed telemetry (Last 15 minutes, `Image="*curl.exe"`)

| EventCode | Count | Meaning |
|---|---|---|
| 1 | 4 | four curl launches |
| 11 | 4 | four file creations |
| 22 | 2–4 | DNS lookups (`github.com`, `raw.githubusercontent.com`) |
| 3 | **0** | network connections not logged — see Finding 2 |

### Detection result

**4 rows**, one per curl invocation:

| Field | Observed |
|---|---|
| `Image` | `C:\Windows\System32\curl.exe` |
| `launched_with` | `... Curl.exe -k https://raw.githubusercontent.com/... -o c:\users\public\music\allthethingsx64.dll` |
| `dns_query` | `raw.githubusercontent.com` |
| `file_written` | `C:\Users\Public\music\allthethingsx64.dll`, `C:\ProgramData\allthethingsx64.dll`, `C:\Users\<user>\AppData\Local\Temp\allthethingsx64.dll` |
| `dest_ip`, `dest_port` | blank (Event 3 not logged) |

Repeat runs on 14 and 15 December produced the same 4 rows each time; the
24-hour view showed 38 underlying events collapsed into 14 detection rows,
which confirms the `ProcessGuid` grouping works across multiple executions.

### Deployed alert

```
2026-12-15 12:45:59 IST   DE-002 Ingress Tool Transfer   Scheduled   Medium
```

Evidence: `docs/Screenshots/09-detection-ingress-transfer.png`

## Test 3 — negative tests (must not fire)

```powershell
curl.exe --version
curl.exe -s -I https://example.com
bitsadmin.exe /list
certutil.exe -hashfile C:\Windows\win.ini SHA256
```

| Command | Result |
|---|---|
| `curl.exe --version` | no row — no URL, no output switch |
| `curl.exe -s -I https://example.com` | no row — headers only, no `-o` / `--output` |
| `bitsadmin.exe /list` | no row — no `/transfer` |
| `certutil.exe -hashfile ...` | no row — no `-urlcache` / `-verifyctl` |

Detection row count stayed at the 4 atomic rows. The output-switch requirement
is what separates "curl fetched a file" from "curl checked a header".

## Test 4 — bitsadmin (manual, partial)

```powershell
bitsadmin.exe /transfer soclabjob /download /priority normal http://127.0.0.1:8765/test.txt C:\...\bits-out.txt
```

Transfer completed. BITS performs the actual transfer inside the BITS service
(`svchost.exe`), not in `bitsadmin.exe`, so the network and file events carry a
different `ProcessGuid`. The rule therefore reports the **launch** for bitsadmin
and may not enrich it with network/file data. This is a known limitation of
process-based correlation for BITS jobs.

## Findings

| # | Finding | Action |
|---|---|---|
| 1 | Defender blocks `certutil -urlcache` at process creation (Trojan:Win32/Ceprolad.A) | certutil branch kept for hosts without behaviour monitoring; documented as untestable here |
| 2 | Sysmon logs no Event 3 for `curl.exe` | detection enriched with Event 22 (`QueryName`); optional Sysmon config change documented in the tuning log |
| 3 | DNS is cached, so repeat lookups produce no Event 22 | `dns_query` blank on later rows; analyst must not read a blank as "no network" |
| 4 | `curl.exe -I` (headers only) looks similar | rule requires an output switch, so header checks are ignored |
| 5 | Multiple downloads produce multiple alerts in one window | Trigger Once + 1-hour alert-level throttle (tuning log, 2026-12-18) |
| 6 | BITS transfers run in `svchost.exe` | bitsadmin correlation is launch-only; documented |

## Coverage limits

- The URL must appear in the command line. Downloads driven from a config file,
  a script variable, or a browser are not covered by this rule.
- `certutil -decode` (local file decoding) is not covered; only remote fetch.
- Legitimate package managers, installers and developer workflows use `curl`
  routinely. Expect tuning per environment; on this host it has only returned
  rows for manual tests.
- The rule does not inspect the downloaded file. Execution of the file is a
  separate detection (for example T1218 signed binary proxy execution).

## Evidence

- `docs/Screenshots/09-detection-ingress-transfer.png`
- `docs/Screenshots/08-alert-triggered.png` (DE-001 and DE-002 firing)

## Related observation

Defender's AMSI also flagged the AtomicTestHarnesses file
`T1003.001_DumpLSASS\DumpLSASS.ps1` during module installation. The LSASS
credential-access test (Detection 6) will be blocked on this host in the same
way as certutil and will need a different validation approach.
