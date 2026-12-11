# IIS December 2026 CVE Checker

A PowerShell script that checks Windows hosts for the three IIS vulnerabilities published in December 2026. It reports each one **separately**: is the host patched, is it exposed, and, optionally, are there signs of exploitation?

| CVE | Name | Component | CVSS | Exploited | Fixed by |
|---|---|---|---|---|---|
| [CVE-2026-142748](https://www.cve.org/CVERecord?id=CVE-2026-142748) | NemesIIS | ASP.NET on .NET Framework | 9.8 | 🔴 Yes | .NET Framework update (8 Dec) |
| [CVE-2026-105519](https://www.cve.org/CVERecord?id=CVE-2026-105519) | IIS OOB | IIS (Windows) | 8.1 (MS: Critical) | 🔴 Yes | Windows **out-of-band** update (10 Dec) |
| [CVE-2026-145705](https://www.cve.org/CVERecord?id=CVE-2026-145705) | iis2bleed | HTTP.sys (Windows) | 7.5 | Not yet (details public) | Windows update (8 Dec) or the OOB update |

> **Safe to run:** All checks are read-only. The script does **not** send exploit payloads and does **not** change the system configuration. It writes files only when you ask for them: per-host CSV files with `-OutputPath`, and a report with `-ReportPath`, `-ComputerListFile` or `-MergeResults`.

> A fully protected IIS host needs **two** updates: the **.NET Framework** December update **and** the **Windows out-of-band** update of 10 December. Then a reboot. The 8 December Windows update alone fixes CVE-2026-145705 but **not** CVE-2026-105519.

## The vulnerabilities

### CVE-2026-142748: NemesIIS (ASP.NET code injection)

Crafted characters in the URL path inject code into the source that ASP.NET compiles. The exploit uses `.aspx` files that exist on every standard Windows install, so no custom application is needed.

**Exploitable when:** `System.Web.dll` of .NET Framework 3.5 or 4.x is unpatched **and** that ASP.NET version is reachable through IIS: IIS is running, `.aspx` pages are mapped to ASP.NET, and an application pool runs the matching CLR (`v4.0` for 4.x, `v2.0` for 3.5).
**Not affected:** .NET 5+ (.NET Core), ASP.NET Core, classic ASP.

### CVE-2026-105519: IIS access restriction bypass (out-of-band)

Improper resolution of path equivalence (CWE-41) lets an unauthenticated attacker bypass application access restrictions. Depending on the application, the result is information disclosure, access to protected functionality, denial of service, or remote code execution. Microsoft released the fix out-of-band because it is actively exploited.

**Exploitable when:** the OS build is below the fixed build **and** IIS runs ASP.NET **and** hosts an application that uses **ASP.NET Forms authentication** (`<authentication mode="Forms">`) **and** configuration-based access restrictions on a protected endpoint (`<authorization>` / `<deny>` rules in `web.config`).

### CVE-2026-145705: iis2bleed (HTTP.sys out-of-bounds read)

HTTP.sys mishandles HTTP/2 and HTTP/3 multi-range requests and returns memory beyond the end of a cached file.

| Level | Conditions | Impact |
|---|---|---|
| Base | Unpatched + HTTP/2 or HTTP/3 enabled + an HTTPS listener on HTTP.sys | Memory disclosure, host crash (BSOD) with one request |
| web.config leak | + `web.config` has an 8.3 short name (e.g. `WEB~1.CON`) + `runAllManagedModulesForAllRequests` is not `true` | Connection strings, passwords and other secrets leak |
| Code execution | + `web.config` holds an **explicit** `<machineKey>` | Code execution as the application pool identity |

HTTP/2 is enabled by default for HTTPS on IIS 10. Not only IIS is affected: any service that serves HTTP/2 through HTTP.sys can be, for example ADFS or apps that use `HttpListener`.

**Windows Server 2016** is not listed by Microsoft. The researchers did not examine it, so it should not be treated as cleared. No fix is available for it.

## What the script checks

| | CVE-2026-142748 | CVE-2026-105519 | CVE-2026-145705 |
|---|---|---|---|
| **Patched?** | `System.Web.dll` file version | OS build (`CurrentBuild.UBR`) or installed KB | OS build or installed KB |
| **Exposed?** | Per unpatched .NET family: IIS (`W3SVC`) **running** + a `*.aspx` handler for that CLR in `applicationHost.config` + an application pool used by a site/app that runs that CLR (`v4.0` → 4.x, `v2.0` → 3.5) | ASP.NET reachable in IIS (as for CVE-2026-142748) + `web.config` with Forms authentication **and** `<authorization>`/`<deny>` rules in the same application | An **IIS** HTTPS binding whose port HTTP.sys is **actually listening on** (System process, PID 4) **and** HTTP/2 or HTTP/3 enabled for that binding (global switch and per-binding `Disable HTTP2` / `Disable QUIC` flags) |
| **Impact detail** | – | Which applications meet the conditions | Which `web.config` files can leak, and whether an explicit `machineKey` makes code execution possible |
| **IoC hunt (`-Hunt`)** | URL patterns in IIS/HTTPERR logs, generated sources in `Temporary ASP.NET Files` | Microsoft Defender detections (`Exploit:Win32/IISMemLeak.BT`) | `404` on an 8.3 short name followed by `206` to the same client, bugcheck `0x3B`/`0x12E` events |

Every `web.config` under every IIS site and application folder is scanned. For each file the script records:
- Forms authentication
- `<authorization>`/`<deny>` rules
- an explicit `machineKey`
- connection strings
- `runAllManagedModulesForAllRequests`
- whether the file has an 8.3 short name

With `-Hunt`, the script also runs these checks, which are not tied to a single CVE:
- suspicious child processes of `w3wp.exe`
- `.aspx`, `.ashx`, `.asmx`, `.asax` and `.config` files recently created or changed in the web roots

## Fixed builds and KBs

### Windows (CVE-2026-105519 and CVE-2026-145705)

| OS | CVE-2026-145705, 8 Dec update | CVE-2026-105519, 10 Dec OOB update (fixes both) |
|---|---|---|
| Server 2016 / Windows 10 1607 | *not listed* | `14393.9784`, KB5143581 |
| Server 2019 / Windows 10 1809 | `17763.9623`, KB5134640 | `17763.9625`, KB5143582 |
| Server 2022 | `20348.6016`, KB5133464 | `20348.6019`, KB5143584 |
| Server 2025 | `26100.34029`, KB5134635 (Hotpatch KB5134633) | `26100.34034`, KB5143580 (Hotpatch KB5143588) |
| Windows 10 21H2 / 22H2 | `1904x.7940`, KB5134642 | `1904x.7943`, KB5143583 |
| Windows 11 24H2 / 25H2 / 26H2 | `26x00.10248`, KB5135566 (Hotpatch KB5135659) | `26x00.10251`, KB5143579 (Hotpatch KB5143587) |
| Windows 11 26H1 | `28000.3779`, KB5135564 | `28000.3782`, KB5143578 |

The OOB update is cumulative and also contains the 8 December fixes. Hotpatch hosts have different build numbers, so the script also accepts the installed hotpatch KB as proof of the fix.

### .NET Framework (CVE-2026-142748)

| .NET Framework | `System.Web.dll` fixed in |
|---|---|
| 4.8.1 | `4.8.9366.0` (Windows 11 26H2: `4.8.10011.0`) |
| 4.8 | `4.8.4813.0` |
| 4.6.2 – 4.7.2 | `4.7.4152.0` |
| 3.5 on Server 2016 / Windows 10 1607 | `2.0.50727.8990` |
| 3.5 on Server 2019 / Windows 10 1809 | `2.0.50727.9077` |
| 3.5 on all newer versions | `2.0.50727.9192` |

The KB depends on the OS and the installed .NET version. On Windows 10 1809, 21H2, 22H2 and Server 2019 / 2022, Windows Update and WSUS offer an OS-level "umbrella" KB. That KB installs the version-specific KB, which is the one listed as installed on the host.

| OS | Installed .NET | KB |
|---|---|---|
| Server 2016 / Windows 10 1607 | 3.5 + 4.6.2 – 4.7.2 | KB5134786 |
| Server 2016 / Windows 10 1607 | 4.8 | KB5137295 |
| Server 2019 / Windows 10 1809 (umbrella KB5139772) | 3.5 + 4.7.2 | KB5137290 |
| Server 2019 / Windows 10 1809 (umbrella KB5139772) | 3.5 + 4.8 | KB5137289 |
| Server 2022 (umbrella KB5139776) | 3.5 + 4.8 | KB5137287 |
| Server 2022 (umbrella KB5139776) | 3.5 + 4.8.1 | KB5137284 |
| Server 2025, Windows 11 24H2 / 25H2 | 3.5 + 4.8.1 | KB5137282 |
| Windows 10 21H2 / 22H2 (umbrella KB5139806 / KB5139773) | 3.5 + 4.8 | KB5137288 |
| Windows 10 21H2 / 22H2 (umbrella KB5139806 / KB5139773) | 3.5 + 4.8.1 | KB5137285 |
| Windows 11 26H1 | 3.5 / 4.8.1 | KB5138063 / KB5137297 |
| Windows 11 26H2 | 3.5 + 4.8.1 | KB5137299 |

Source: [December 2026 .NET Framework release notes](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update).

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- Administrator rights (or `SYSTEM`)
- WinRM access to the target hosts (only needed for `-ComputerName` / `-ComputerListFile`)
- For agent-based mass scans: a file share where `Domain Computers` can write (only needed for `-OutputPath` on a UNC path)

## Usage

```powershell
# Local host
.\Check-IIS-CVEs-2026-12.ps1

# Local host, only the OVERALL block (one line per CVE)
.\Check-IIS-CVEs-2026-12.ps1 -OverallOnly

# Local host plus IoC hunt over the last 14 days
.\Check-IIS-CVEs-2026-12.ps1 -Hunt -LogDays 14

# Remote hosts over WinRM, JSON output
.\Check-IIS-CVEs-2026-12.ps1 -ComputerName web01,web02 -Json

# ONE COMMAND: read the hosts from a file, scan them and write an Excel report
.\Check-IIS-CVEs-2026-12.ps1 -ComputerListFile .\hosts.txt -ReportPath .\IIS-CVE-Report.xlsx
```

If PowerShell blocks the script because of the execution policy:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Check-IIS-CVEs-2026-12.ps1
```

### Parameters

| Parameter | Description |
|---|---|
| `-ComputerName <string[]>` | Remote hosts to check through `Invoke-Command` (WinRM). Accepts an array or a comma-, semicolon- or space-separated list. If neither this nor `-ComputerListFile` is set, the local host is checked. |
| `-ComputerListFile <path>` | Read the remote hosts from a file (see [Host list file](#host-list-file)). Can be combined with `-ComputerName`. A report is written automatically. |
| `-ThrottleLimit <int>` | How many remote hosts are scanned in parallel (default `32`). |
| `-Hunt` | Also search logs, events, Defender detections, processes and files for signs of exploitation. |
| `-LogDays <int>` | How many days back the hunt looks (default `7`). |
| `-Json` | Print the full results as JSON, including every scanned `web.config`. |
| `-Summary` | Print one line per host. Useful for deployment tools that capture script output. |
| `-OverallOnly` | Print only the `OVERALL` block: one `OVERALL [host (IP)]` line, then one line per CVE with its status. Nothing else is printed (no fleet summary); a report requested with `-ReportPath` / `-ComputerListFile` is still written. Plain text, so it also works in deployment tool output and when redirected to a file. |
| `-DetailedExitCodes` | Return a different exit code for each status (see [Exit codes](#exit-codes)). |
| `-OutputPath <path>` | Write one CSV per host (`<HOST>.csv`, one row per CVE) to this folder or UNC share. |
| `-ReportPath <path>` | Write one combined report for all scanned hosts. `.xlsx` → Excel workbook, `.csv` → CSV files (see [Report](#report)). Works for scans and for `-MergeResults`. Default with `-ComputerListFile` or `-MergeResults`: `.\IIS-CVE-Report_<yyyyMMdd_HHmm>.xlsx`. |
| `-MergeResults <path>` | Merge mode: does not scan. Combines all per-host CSV files in this folder into one report and prints a fleet summary. A previous report in the same folder and CSV files from other tools are skipped. |

If several output switches are given, only one is used, in this order: `-OverallOnly`, `-Summary`, `-Json`, full console output.

## Mass scanning

### Option A (recommended): one command from an admin workstation over WinRM

Use this when WinRM is enabled on the targets and you have admin rights on them.

```powershell
# Excel report
.\Check-IIS-CVEs-2026-12.ps1 -ComputerListFile .\hosts.txt -ReportPath .\IIS-CVE-Report.xlsx

# CSV report, with the IoC hunt
.\Check-IIS-CVEs-2026-12.ps1 -ComputerListFile .\servers.csv -ReportPath .\IIS-CVE-Report.csv -Hunt -ThrottleLimit 50
```

The script reads the hosts, scans them in parallel and prints one line per host plus a fleet summary. Then it writes the report. Hosts that cannot be reached are reported as `UNREACHABLE` for every CVE, with the connection error in `Reason`.

```text
IIS-2026-12 | WEB01 (10.10.20.15) | OVERALL=VULNERABLE | CVE-2026-142748=PATCHED | CVE-2026-105519=VULNERABLE | CVE-2026-145705=PATCHED | Build=20348.6016 | IoC=0
IIS-2026-12 | WEB02 (10.10.20.16) | OVERALL=PATCHED | CVE-2026-142748=PATCHED | CVE-2026-105519=PATCHED | CVE-2026-145705=PATCHED | Build=20348.6019 | IoC=0

=== IIS December 2026 CVEs - Fleet summary ===
Hosts reported : 2

CVE             Name                                   VULNERABLE NOT EXPOSED NO FIX (EXPOSED) PATCHED / N/A UNREACHABLE / UNKNOWN
---             ----                                   ---------- ----------- ---------------- ------------- ---------------------
CVE-2026-142748 NemesIIS (ASP.NET RCE)                          0           0                0             2                     0
CVE-2026-105519 IIS access bypass / RCE (OOB)                   1           0                0             1                     0
CVE-2026-145705 iis2bleed (HTTP.sys memory disclosure)          0           0                0             2                     0

Exposed and vulnerable hosts : 1

Host  IPAddress   VulnerableCVEs  Build
----  ---------   --------------  -----
WEB01 10.10.20.15 CVE-2026-105519 20348.6016

Report written: C:\Reports\IIS-CVE-Report.xlsx
```

### Host list file

**Text file (`.txt` or any extension other than `.csv`):** one host per line. Empty lines and lines starting with `#` or `;` are ignored. Anything after the first space, comma or semicolon on a line is ignored, so you can add comments.

```text
# DMZ web servers
web01.corp.local
web02.corp.local   # payment portal
web03
```

Use host names rather than IP addresses. By default, WinRM authenticates with Kerberos, which needs a name. For IP addresses, the targets must be in the WinRM `TrustedHosts` list or reachable over WinRM HTTPS.

**CSV file (`.csv`):** the host name is taken from the first column named `ComputerName`, `Host`, `HostName`, `DNSHostName`, `Name` or `Server`. If none of these exists, the first column is used. Other columns are ignored, so a CMDB or Active Directory export can be used as-is:

```powershell
Get-ADComputer -Filter 'OperatingSystem -like "*Server*" -and Enabled -eq $true' -Properties OperatingSystem |
    Select-Object DNSHostName, OperatingSystem | Export-Csv .\servers.csv -NoTypeInformation
```

### Option B: run locally on each host with any deployment, RMM or EDR tool

Use this when WinRM is not available.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Check-IIS-CVEs-2026-12.ps1 -Summary -DetailedExitCodes -OutputPath \\fileserver\IISCheck$
```

- Deployment tools usually run scripts as `SYSTEM`, which uses the computer account on the network. Give `Domain Computers` write permission on the share.
- If the agent starts 32-bit PowerShell, the script restarts itself in 64-bit PowerShell automatically.
- `-Summary` prints one line per host, which most tools show in their output view.

When all hosts have reported, combine their CSV files into one report:

```powershell
.\Check-IIS-CVEs-2026-12.ps1 -MergeResults \\fileserver\IISCheck$ -ReportPath .\IIS-CVE-Report.xlsx
```

### Report

The same report is produced by a scan with `-ReportPath` / `-ComputerListFile` and by `-MergeResults`.

**Excel (`-ReportPath *.xlsx`).** Microsoft Excel and extra PowerShell modules are **not** required; the script writes the workbook itself. The workbook has three sheets. Each has a frozen header row and filters, and status cells are colored (red = vulnerable, yellow = not exposed / reboot pending, green = patched, gray = unreachable / not listed).

| Sheet | Content |
|---|---|
| **Summary** | One row per host: `Host, IPAddress, Overall, CVE-2026-142748, CVE-2026-105519, CVE-2026-145705, VulnerableCVEs, OS, Build, PendingReboot, IoCCount, ScanTime`. Sorted by IoC, then by severity. |
| **Details** | One row per host and CVE: `ScanTime, Host, IPAddress, Overall, OS, Build, CVE, Name, Status, Exposed, Installed, FixedIn, Details, PendingReboot, IoCCount, HostIoCCount, IoC, Reason`. |
| **Statistics** | Number of hosts per CVE and status. |

**CSV (`-ReportPath *.csv`).** Two files are written:
- `<name>.csv`: the **Details** table
- `<name>_summary.csv`: the **Summary** table

## Results

Each CVE gets its own status. The host's `OVERALL` status is the most severe of the three. In the console output, the `OVERALL` block lists every CVE on its own line with its status, followed by the list of vulnerable CVEs:

```text
OVERALL       : VULNERABLE (NOT EXPOSED)
  CVE-2026-142748  NemesIIS (ASP.NET RCE)                   : PATCHED
  CVE-2026-105519  IIS access bypass / RCE (OOB)            : VULNERABLE (NOT EXPOSED)
  CVE-2026-145705  iis2bleed (HTTP.sys memory disclosure)   : NOT LISTED (EXPOSED)
  Vulnerable    : CVE-2026-105519 (not exposed), CVE-2026-145705 (no fix, exposed)
```

The `VulnerableCVEs` column in the report uses the same format.

The host name is always shown with its IPv4 address(es): `WEB01 (10.10.20.15)`. Loopback (`127.x`) and APIPA (`169.254.x`) addresses are skipped, and several addresses are separated by commas. For `UNREACHABLE` hosts, the address comes from a DNS lookup; if the name does not resolve, only the name is shown. Reports have a separate `IPAddress` column.

With `-OverallOnly`, the script prints nothing but this block (without colors and without the `Vulnerable` line), one block per host:

```text
OVERALL [WEB01 (10.10.20.15)] : VULNERABLE
  CVE-2026-142748  NemesIIS (ASP.NET RCE)                   : PATCHED
  CVE-2026-105519  IIS access bypass / RCE (OOB)            : VULNERABLE
  CVE-2026-145705  iis2bleed (HTTP.sys memory disclosure)   : PATCHED
```

| Status | Meaning | Action |
|---|---|---|
| `VULNERABLE` | Unpatched and the exploitation conditions are met | **Patch and reboot right away.** Run with `-Hunt`. |
| `VULNERABLE (NOT EXPOSED)` | **The patch is missing**, but the exploitation conditions are not met on this host (for example IIS not installed or not running, ASP.NET not serving `.aspx`, no matching app pool, no Forms authentication, no IIS HTTPS port with HTTP/2 or HTTP/3) | Patch in the normal cycle. Counts as "vulnerable" for patch compliance (Microsoft, Tenable), not as exploitable. |
| `NOT LISTED (EXPOSED)` | The OS is not in the advisory (end-of-life, or Server 2016 for CVE-2026-145705), so no fix is available, and the exposure conditions are met | Upgrade or isolate the server. For CVE-2026-145705, consider disabling HTTP/2 and HTTP/3. |
| `NOT LISTED` | The OS is not in the advisory and not exposed | Monitor; plan an OS upgrade |
| `PATCHED (REBOOT PENDING)` | .NET files are patched but the server has not restarted (CVE-2026-142748) | Reboot |
| `PATCHED` | Fixed build, file version or KB present | None |
| `NOT AFFECTED` | Component not present (no .NET Framework `System.Web.dll`) | None |
| `UNREACHABLE` | Remote host could not be scanned (`-ComputerName` / `-ComputerListFile` only) | Fix the connection or use a deployment tool |

For Windows updates, the build number only changes after the restart. If a CVE shows `VULNERABLE` and `Reboot pend.` is `True`, restart and check again.

### Exit codes

| Default | `-DetailedExitCodes` | Meaning |
|---|---|---|
| `0` | `0` | All CVEs `PATCHED`, `NOT AFFECTED` or `NOT LISTED` |
| `1` | `10` | At least one CVE `VULNERABLE` |
| `1` | `11` | At least one CVE `VULNERABLE (NOT EXPOSED)`, none exposed |
| `0` | `12` | `PATCHED (REBOOT PENDING)` |
| `2` | `13` | `UNKNOWN` or `NOT LISTED (EXPOSED)` |
| `2` | `14` | `UNREACHABLE` |
| `3` | `20` | IoC found (only with `-Hunt`, overrides the others) |

When several hosts are scanned in one run, the most severe code is returned.

### Example output (single host)

```text
=== IIS December 2026 CVE check ===
Host          : WEB01 (10.10.20.15)
OS            : Windows Server 2022 Standard 21H2 (build 20348.5900)
IIS / ASP.NET : installed=True running=True / reachable 4.x=True 3.5=False (app pool CLR: v4.0)
NET 4.x / 3.5 : 4.8.1 (Release 533509) / False
HTTP/2 / 3    : On / Default   IIS HTTPS listening: 443   other HTTP.sys HTTPS: none
web.config    : 3 scanned
Reboot pend.  : False

CVE             Name                                   Status     Installed              FixedIn
---             ----                                   ------     ---------              -------
CVE-2026-142748 NemesIIS (ASP.NET RCE)                 VULNERABLE 4.x (4.8.1)=4.8.9344.0 4.x (4.8.1)=4.8.9366.0
CVE-2026-105519 IIS access bypass / RCE (OOB)          VULNERABLE 20348.5900             20348.6019 (KB5143584)
CVE-2026-145705 iis2bleed (HTTP.sys memory disclosure) VULNERABLE 20348.5900             20348.6016 (KB5133464)

[CVE-2026-105519] IIS access bypass / RCE (OOB): VULNERABLE
  Details: IIS installed=True running=True; ASP.NET in IIS=True; apps with Forms auth + authorization rules: 1 (D:\sites\app1)
  - Unpatched IIS + application(s) using ASP.NET Forms authentication with configuration-based access rules (exploitation conditions met). Actively exploited.
  - Fix: install the 10 December 2026 out-of-band update KB5143584 (cumulative, includes the 8 December fixes), then reboot.
[CVE-2026-145705] iis2bleed (HTTP.sys memory disclosure): VULNERABLE
  Details: HTTP/2=On HTTP/3=Default; IIS HTTPS ports listening with HTTP/2-3: 443; other HTTP.sys HTTPS ports: none; leakable web.config=1, with explicit machineKey=1; impact: CODE EXECUTION possible (explicit machineKey in leakable web.config)
  ...
OVERALL       : VULNERABLE
  CVE-2026-142748  NemesIIS (ASP.NET RCE)                   : VULNERABLE
  CVE-2026-105519  IIS access bypass / RCE (OOB)            : VULNERABLE
  CVE-2026-145705  iis2bleed (HTTP.sys memory disclosure)   : VULNERABLE
  Vulnerable    : CVE-2026-142748, CVE-2026-105519, CVE-2026-145705
```

## Remediation

1. Install the **.NET Framework** December 2026 cumulative update for the OS and the installed .NET version.
2. Install the **Windows out-of-band update of 10 December 2026** (see the table above). It also contains the 8 December fixes.
3. **Restart**, then run the script again and confirm `PATCHED` for all three CVEs.
4. Start with internet-facing IIS servers, then servers that host sensitive or business-critical applications.
5. On servers that were reachable from untrusted networks before patching:
   - look for compromise first: run `-Hunt`, check EDR alerts, web shells and child processes of `w3wp.exe`
   - then **rotate ASP.NET machine keys**, connection-string passwords and other secrets in `web.config`. A leaked key stays usable until it is replaced. On web farms, set the same new key on all nodes.
6. Interim measures (they do not replace the updates):
   - CVE-2026-142748: WAF rules. Remove ASP.NET from IIS where it is not needed.
   - CVE-2026-105519: Azure Front Door + WAF custom rule.
   - CVE-2026-145705: disable HTTP/2 and HTTP/3 (`EnableHttp2Tls=0`, `EnableHttp3=0` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, then reboot). This affects every HTTP.sys service on the host. Blocking `~` in URLs only closes the `web.config` route.

## Limitations

- **CVE-2026-105519 conditions:** detection is based on the `web.config` files in the IIS site and application folders. Applications whose configuration lives elsewhere, or that are configured in `applicationHost.config` `<location>` sections, may be missed. In that case the CVE is reported as `VULNERABLE (NOT EXPOSED)` even though it may be exploitable. Treat that status on IIS hosts as "verify", not "safe".
- **CVE-2026-145705 exposure:** the script checks the global HTTP.sys switches. Per-site "Disable HTTP/2" binding flags are not evaluated, so a host can be reported as exposed when HTTP/2 is turned off per site. HTTP/3 is reported as `Default` when the registry value is absent.
- **Exposure is strict, to avoid false positives.** It counts only conditions that make the CVE exploitable on that host:
  - **IIS must be running.** An installed but stopped `W3SVC` is `NOT EXPOSED`.
  - **ASP.NET must actually serve `.aspx` pages.** The ".NET Extensibility" feature alone does not count; many IIS roles install it. App pools set to "No Managed Code" do not count. An unpatched .NET 3.5 does not count if no app pool runs CLR `v2.0`.
  - **CVE-2026-145705 counts IIS HTTPS bindings only.** Registered bindings that nothing listens on are ignored: stale `netsh http show sslcert` entries, IIS Express ports 44300–44399, stopped sites. So are bindings with HTTP/2 and QUIC disabled. Non-IIS HTTP.sys HTTPS listeners, such as WinRM over HTTPS, are **reported in `Details`/`Reason` but not counted as exposed**. The researchers say any HTTP.sys service that serves files with range support can be affected, so review those hosts manually.
  - The per-binding `Disable HTTP2` / `Disable QUIC` flags are read from English `netsh` output. On localized Windows they may not be recognized, and the binding then counts as HTTP/2-enabled.
  - If `Get-NetTCPConnection` is not available, listening sockets are not checked, and every IIS HTTPS binding counts (`not checked` in `Details`).
- **Pending reboot:** the indicator also uses `PendingFileRenameOperations`, which other software sets as well. `Reboot pend. : True` does not always mean that an update is waiting.
- **8.3 short names:** if they cannot be determined, the file is counted as leakable (conservative). Short names show as `?` in the table.
- **Hotpatch hosts:** detection relies on the installed hotpatch KB, as reported by `Get-HotFix`.
- **Hunting:** the `w3wp.exe` child process check is point-in-time. The log and event patterns are leads, not confirmed indicators.
- **Version-based check:** a backported or custom build could be reported wrongly.

## References

- [CVE-2026-142748 – MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [CVE-2026-105519 – MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
- [CVE-2026-145705 – MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Microsoft – Customer guidance for the out-of-band IIS security update CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
- [CERT-EU Security Advisory 2026-024](https://cert.europa.eu/publications/security-advisories/2026-024/)
- [iis2bleed – researcher write-up](https://iis2bleed.com/)
- [December 2026 cumulative update – .NET Framework](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)

## Disclaimer

Use this tool only on systems you own or are authorized to assess. It is provided as-is, without any warranty.
