# NemesIIS fleet check

`Get-NemesiisFleetCheck.ps1` checks a Windows server for CVE-2026-142748 (NemesIIS). It answers three questions:

1. Does IIS serve ASP.NET on this server?
2. Is the fixed .NET build on disk, and is it the build the IIS workers have loaded?
3. Are there signs of an attack since a date you choose?

The script is read-only. The one exception is the optional Datto UDF write described below. All output is plain ASCII on stdout, and nothing is written to disk.

## Run it as a Datto RMM component

Create a PowerShell component, paste the script in, and run it as SYSTEM. Add two component variables:

| Variable | Type | Default | Purpose |
| --- | --- | --- | --- |
| `SinceDate` | String | `2026-12-08` | Look for signs of attack on or after this date (`yyyy-MM-dd`). |
| `UdfNumber` | String | `20` | Datto UDF (1 to 30) that receives the one-line verdict. Leave it blank to write nothing. |

The job shows as failed (exit code 1) when the server needs action: it is exposed and not fixed, workers still run the old code, or an indicator was found. Any other result exits 0.

## Run it by hand

From an elevated PowerShell prompt on the server:

```powershell
$env:SinceDate = '2026-12-08'
.\Get-NemesiisFleetCheck.ps1
```

## What it checks

- **Exposure.** Whether IIS is installed, whether ASP.NET is registered with it, the sites and ports bound, and which app pools run as a named account or LocalSystem.
- **Patch.** The `System.Web.dll` version for .NET 4.x and 3.5 against the fixed build, the version each running `w3wp` process has loaded, and the December 8 fix packages listed by `Get-HotFix`.
- **Dropped files.** `KB*.tmp` and `o_*.txt` in `Windows\Temp`, `ProgramData\b.bat`, and new program or script files in common drop folders.
- **Compiled ASP.NET files.** Recently compiled files that carry an attack marker.
- **IIS and HTTP.sys logs.** Requests that name the attack path, their status codes, and how many clients came from public addresses.
- **Programs started by the IIS worker.** Security event 4688 and Sysmon event 1, when either is turned on.
- **Web files changed.** Files named like the known web shell (`_vti_` plus six hex characters, `.aspx`) and web pages changed since the date.
- **Defender.** Detections since the date.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `NOT EXPOSED (no IIS)` | IIS is not installed. |
| `NOT EXPOSED (IIS without ASP.NET)` | IIS is installed and ASP.NET is not registered with it. |
| `PATCHED` | The fixed build is on disk and loaded. |
| `PATCHED - RESTART NEEDED` | The fixed build is on disk, and a worker still runs the old code. |
| `UNPATCHED - EXPOSED` | ASP.NET is served and the fixed build is missing. |
| `NO FIX FOR THIS OS - EXPOSED` | The Windows version is out of support and has no fix. |
| `UNKNOWN - CHECK BY HAND` | The script could not decide. |

A verdict ending in `+ N INDICATOR(S) - ESCALATE` means the script found signs of an attack. Leave the files in place, isolate the server before restarting it, and escalate.

## Limits

The script looks for known signs only, so a clean result does not prove a server is clean. Keep your EDR as the main detection. When process creation auditing and Sysmon are both off, the worker-process check cannot run and the output says so. Long scans stop on a time budget and report partial coverage.
