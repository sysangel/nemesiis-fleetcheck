# NemesIIS fleet check

`Get-NemesiisFleetCheck.ps1` checks a Windows server for CVE-2026-142748 (NemesIIS). It answers three questions:

1. Does IIS serve ASP.NET on this server?
2. Is the fixed .NET build on disk, and is it the build the IIS workers have loaded?
3. Are there signs of an attack since a date you choose?

The script is read-only. The one exception is the optional Datto UDF write described below. All output is plain ASCII on stdout, and nothing is written to disk.

## Contents

- [Run it as a Datto RMM component](#run-it-as-a-datto-rmm-component)
- [Run it by hand](#run-it-by-hand)
- [How the verdict is decided](#how-the-verdict-is-decided)
- [Exposure check](#exposure-check)
- [Patch check](#patch-check)
- [Attack sign checks](#attack-sign-checks)
- [Output format](#output-format)
- [Scan budgets](#scan-budgets)
- [Limits](#limits)

## Run it as a Datto RMM component

Create a PowerShell component, paste the script in, and run it as SYSTEM. Add two component variables:

| Variable | Type | Default | Purpose |
| --- | --- | --- | --- |
| `SinceDate` | String | `2026-12-08` | Look for signs of attack on or after this date (`yyyy-MM-dd`). A value in any other format falls back to the default. |
| `UdfNumber` | String | `20` | Datto UDF (1 to 30) that receives the one-line verdict. Leave it blank to write nothing. |

The job shows as failed (exit code 1) when the server needs action. Any other result exits 0, so a filter on failed jobs gives you the list of servers to work.

## Run it by hand

From an elevated PowerShell prompt on the server:

```powershell
$env:SinceDate = '2026-12-08'
.\Get-NemesiisFleetCheck.ps1
```

Leave `$env:UdfNumber` unset and the script changes nothing on the machine.

## How the verdict is decided

The script sets two values, exposure and patch state, then combines them. The first matching row wins.

| Order | Condition | Verdict |
| --- | --- | --- |
| 1 | The `W3SVC` service is absent | `NOT EXPOSED (no IIS)` |
| 2 | IIS is present with no ASP.NET handlers or ISAPI entries | `NOT EXPOSED (IIS without ASP.NET)` |
| 3 | The OS build is below 14393 (older than Server 2016) | `NO FIX FOR THIS OS - EXPOSED` |
| 4 | `System.Web.dll` is below the fixed build | `UNPATCHED - EXPOSED`, with `(restart pending)` added when Windows reports one |
| 5 | The fixed build is on disk and a `w3wp` process has an older one loaded | `PATCHED - RESTART NEEDED (old code still loaded)` |
| 6 | The fixed build is on disk | `PATCHED` |
| 7 | Anything else | `UNKNOWN - CHECK BY HAND` |

Each strong attack sign adds to an indicator count. When that count is above zero, the verdict gains the suffix `+ N INDICATOR(S) - ESCALATE`.

Exit code 1 means the verdict is anything other than `PATCHED` or `NOT EXPOSED`, or the indicator count is above zero.

## Exposure check

The script reads `%windir%\System32\inetsrv\config\applicationHost.config` as XML. ASP.NET counts as registered when either of these is true:

- An `isapiCgiRestriction` entry points at `aspnet_isapi.dll` with `allowed="true"`.
- A handler has a `type` starting with `System.Web.` or a `scriptProcessor` pointing at `aspnet_isapi.dll`.

When IIS is installed and the config file cannot be read, the script treats ASP.NET as present and records a limit.

It also reports:

- Every site with its bindings and root path, plus the HTTP and HTTPS ports bound.
- Every app pool with its runtime version and identity. Pools running as `SpecificUser` or `LocalSystem` are listed, because injected code runs as the pool account. A pool running as `LocalSystem` or an account named `Administrator` raises a warning on an exposed server.

A binding shows what IIS listens on. Whether the internet can reach it is answered by the client address count in the log check.

## Patch check

The file version of `System.Web.dll` decides the result. The `Get-HotFix` list is shown for context only.

### .NET Framework 4.x

The branch comes from the `Release` value under `HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`. The file checked is `Microsoft.NET\Framework64\v4.0.30319\System.Web.dll`.

| Release value | Branch | Fixed `System.Web.dll` build |
| --- | --- | --- |
| 533320 or higher | 4.8.1 | 4.8.9366.0 |
| 528040 to 533319 | 4.8 | 4.8.4813.0 |
| 394802 to 528039 | 4.6.2 to 4.7.2 | 4.7.4152.0 |
| Below 394802 | Older than 4.6.2 | None known. The script warns and asks for a check by hand. |

### .NET Framework 3.5

The file checked is `Microsoft.NET\Framework64\v2.0.50727\System.Web.dll`. A low build counts as not fixed only when at least one app pool runs on `v2.0`.

| OS build | Fixed `System.Web.dll` build |
| --- | --- |
| 14393 (Server 2016) | 2.0.50727.8990 |
| 17763 (Server 2019) | 2.0.50727.9077 |
| 20348 or higher (Server 2022 and later) | 2.0.50727.9192 |

### Loaded code

A worker that started before the files were replaced still runs the old code. The script reads the module list of every `w3wp` process, finds `System.Web.dll` or `System.Web.ni.dll`, and compares its version with the fixed build. One stale worker is enough for the restart verdict.

### Fix packages

These KB numbers are looked up with `Get-HotFix`:

`KB5134786` `KB5137282` `KB5137284` `KB5137287` `KB5137289` `KB5137290` `KB5137295` `KB5139772` `KB5139776`

A pending restart is read from the `RebootPending` key under Component Based Servicing and the `RebootRequired` key under Windows Update. When a fix package or a pending restart is present and the fixed files are missing, the script says the fix is likely waiting on a restart.

## Attack sign checks

Every check looks at activity on or after `SinceDate`, with the exceptions noted. The last column shows how much each check adds to the indicator count.

| Check | What it looks for | Indicator count |
| --- | --- | --- |
| Marker files | `KB*.tmp` in `%windir%\Temp` | 1 per file |
| Command output files | `o_*.txt` in `%windir%\Temp` | 1 per file |
| Batch file | `%ProgramData%\b.bat`, whatever its date | 1 |
| Compiled ASP.NET files | An attack marker inside a recently compiled file | 1 per file |
| IIS and HTTP.sys logs | An attack request answered with a 2xx status | 1 |
| Programs started by the IIS worker | Any child process of `w3wp.exe` other than its own compilers | 1 |
| Web shell file name | `_vti_` plus six hex characters, `.aspx`, whatever its date | 1 |
| Defender | Any detection | 1 |

Two more findings are reported and leave the indicator count alone, because they are often legitimate:

- Program or script files (`.exe`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.dll`) written to the top level of `%windir%\Temp`, `%ProgramData%` or `%PUBLIC%`.
- Web page or script files changed under the web folders. This one is flagged as a warning to confirm with whoever maintains the site.

### Compiled ASP.NET files

ASP.NET compiles a page the first time it runs. The script walks the `Temporary ASP.NET Files` folders for v4.0.30319 and v2.0.50727, in both `Framework64` and `Framework`. It opens each `.dll` and `.compiled` file created or written since the date and searches the bytes for two markers, `aspnet_webadmin` and `NEMESIIS`, in both ASCII and UTF-16. Files over 8 MB are skipped.

### IIS and HTTP.sys logs

Log folders come from each site's `logFile` setting, the site defaults, `%SystemDrive%\inetpub\logs\LogFiles` and `%windir%\System32\LogFiles\HTTPERR`. Every `.log` file written since the date is read line by line, including files IIS still has open.

A line counts as an attack request when its `cs-uri-stem` and `cs-uri-query` fields match this pattern, case-insensitive:

```text
aspnet_webadmin|WinSxS|Shared\+Sub\+New|Sub\+R\(__ctrl\)|%E2%80%A8
```

The last three alternatives are the injected code itself and the line separator trick, so a variant that reaches a different page is still caught. A line that carries `nemesiis` only in the user agent while asking for an ordinary page is counted separately as a probe.

For attack requests the script reports:

- Counts by status code and the top six source addresses.
- How many arrived before and after the last restart, and how many of the later ones got a 2xx answer.
- Up to six of the 2xx lines, shortened to 420 characters.

It also counts client addresses across all requests as private or public. Public addresses are grouped by /24 network with a request count for each. Private means RFC 1918, loopback, link-local and IPv6 unique local ranges. A company network numbered outside those ranges is counted as public, so compare the networks with the client's own office and VPN ranges first.

### Programs started by the IIS worker

Two sources are used when available:

- Security event 4688 where `ParentProcessName` is `w3wp.exe`. This needs the Process Creation audit subcategory set to Success, which the script reads with `auditpol`.
- Sysmon event 1 where `ParentImage` is `w3wp.exe`.

Up to 400 events are read from each source. Starts of `csc.exe`, `vbc.exe`, `cvtres.exe`, `conhost.exe` and `WerFault.exe` are left out, because ASP.NET runs those itself. Starts of `vbc.exe` are counted and timed separately. The attack compiles Visual Basic code, so on a server whose sites are not written in VB those times are worth comparing with the attack requests in the logs.

When both sources are off, the check reports `NOT CHECKED` and records a limit. That is not a clean result.

### Web files changed

The web folders are `%SystemDrive%\inetpub\wwwroot` plus the physical path of every virtual directory in the IIS config. UNC paths are skipped, and so are reparse points during the walk.

- The web shell name pattern is `^_vti_[0-9a-f]{6}\.aspx$`. It is checked whatever the file date says, because an attacker can set the date back.
- Changed page and script files are those with these extensions: `.aspx` `.ashx` `.asmx` `.asp` `.ascx` `.asax` `.master` `.cshtml` `.vbhtml` `.php` `.jsp`.
- Changed `.dll` and `.config` files are counted and not flagged.

### Defender

`Get-MpThreatDetection` is filtered on `InitialDetectionTime`. The ten most recent detections are listed with the threat name and first resource. The check is skipped when the Defender cmdlets are absent.

## Output format

Output is 98 columns wide and ASCII only, so it reads cleanly in the Datto stdout view. Each line carries a status tag: `[ OK ]`, `[INFO]`, `[WARN]`, `[FAIL]` or `[SKIP]`. Every `[WARN]` and `[FAIL]` line is repeated in a numbered summary at the end. A section that throws is reported as `[FAIL]` and the remaining sections still run.

### Result block

The run ends with a `key=value` block for parsing:

```text
<-Start Result->
Host=WEB01
Findings=0
SectionErrors=0
LastBoot=2026-12-09 02:14
OsBuild=17763
...
Verdict=PATCHED
<-End Result->
```

| Key | Meaning |
| --- | --- |
| `Host` | Computer name |
| `Findings` | Number of `[WARN]` and `[FAIL]` lines |
| `SectionErrors` | Sections that threw an error |
| `LastBoot`, `OsBuild` | Last restart time and Windows build number |
| `Sites`, `Ports` | IIS site count and the HTTP and HTTPS ports bound |
| `PoolsNamedAccount` | App pools running as a named account or LocalSystem |
| `SystemWeb4`, `SystemWeb2` | `System.Web.dll` versions on disk, or `none` |
| `DroppedFiles` | Marker files, command output files and `b.bat` found |
| `CompiledHits` | Compiled files carrying an attack marker |
| `LogAttackLines`, `LogAttack2xx` | Attack requests in the logs, and those answered with 2xx |
| `LogAttackAfterBoot`, `LogAttack2xxAfterBoot` | The same two counts since the last restart |
| `LogScannerNameOnly` | Probe lines that name the scanner and ask for an ordinary page |
| `ClientsPrivate`, `ClientsPublic` | Distinct client addresses by type |
| `RequestsPublic`, `PublicNetworks` | Requests from public addresses, and the /24 networks they fall in |
| `ProcessAudit` | `audit`, `sysmon`, `audit+sysmon` or `off` |
| `W3wpChildren`, `VbcStarts` | Programs started by the IIS worker, and `vbc.exe` starts |
| `WebShellNames`, `WebScriptsChanged` | Files matching the web shell name, and changed page or script files |
| `Verdict`, `Exposure`, `Patch` | The verdict and the two values behind it |
| `Indicators` | Indicator count |
| `Limits` | Checks that could not fully run |

Some keys are absent when their section is skipped, for example on a server without IIS.

### Datto UDF

With `UdfNumber` set, the script writes one line to `HKLM:\SOFTWARE\CentraStage\Custom<N>`, which the Datto agent syncs to that UDF:

```text
NemesIIS PATCHED | Limits:0 | 2026-12-10 12:13
```

The line is cut at 255 characters. Sort or filter devices on that UDF to see the fleet at a glance.

## Scan budgets

The file and log scans are capped so the job finishes on a busy server. When a cap is hit, the output says coverage is partial and the limit count goes up.

| Scan | Caps |
| --- | --- |
| Compiled ASP.NET files, folder walk | 200,000 entries or 60 seconds |
| Compiled ASP.NET files, content scan | 800 files, or 100 seconds from the start of the walk |
| IIS and HTTP.sys logs | 150 seconds |
| Web folder walk | 5,000,000 entries or 120 seconds |
| Process events | 400 events per source |

## Limits

The script looks for known signs only, so a clean result does not prove a server is clean. Keep your EDR as the main detection. The fixed build numbers, KB list and attack signs are hard-coded from what was public on 2026-12-10, so check them against current vendor guidance before relying on an old copy.

When the verdict carries indicators, leave every file in place. Isolate the server before restarting it, so evidence in memory is kept. Patching does not remove an attacker who is already in, and public reports describe attackers taking ASP.NET machine keys, so plan to regenerate those keys.

## License

MIT. See [LICENSE](LICENSE).
