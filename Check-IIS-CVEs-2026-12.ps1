<#
.SYNOPSIS
    Checks Windows hosts for the December 2026 IIS vulnerabilities and reports each one separately:
      CVE-2026-142748  NemesIIS   - ASP.NET (.NET Framework) code injection, RCE
      CVE-2026-105519  IIS OOB    - IIS path equivalence / access restriction bypass, RCE (out-of-band, 10 Dec 2026)
      CVE-2026-145705  iis2bleed  - HTTP.sys out-of-bounds read (memory / web.config disclosure, DoS)

.DESCRIPTION
    Does NOT send any exploit and does NOT change the system. For every CVE it reports:
      - whether the host is patched (file version for .NET, OS build or KB for Windows)
      - whether the host is exposed (the conditions the CVE needs to be exploitable)
      - with -Hunt, indicators that the CVE may already have been exploited

    Sources: CVE records, MSRC Security Update Guide (fixed builds per KB), MSRC OOB guidance
    for CVE-2026-105519, CERT-EU advisory 2026-024 v1.1, iis2bleed.com.

.EXAMPLE
    .\Check-IIS-CVEs-2026-12.ps1
    .\Check-IIS-CVEs-2026-12.ps1 -OverallOnly
    .\Check-IIS-CVEs-2026-12.ps1 -Hunt -LogDays 14
    .\Check-IIS-CVEs-2026-12.ps1 -ComputerName web01,web02 -Json

    # ONE COMMAND: read hosts from a file, scan them over WinRM, write an Excel (or CSV) report
    .\Check-IIS-CVEs-2026-12.ps1 -ComputerListFile .\hosts.txt -ReportPath .\IIS-CVE-Report.xlsx
    .\Check-IIS-CVEs-2026-12.ps1 -ComputerListFile .\servers.csv -ReportPath .\IIS-CVE-Report.csv -Hunt

    # Bulk scan over WinRM, results also collected per host
    .\Check-IIS-CVEs-2026-12.ps1 -ComputerName (Get-Content .\hosts.txt) -Summary -DetailedExitCodes -OutputPath .\results

    # Agent-based mass deployment (any software deployment / RMM / EDR tool running as SYSTEM)
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Check-IIS-CVEs-2026-12.ps1 -Summary -DetailedExitCodes -OutputPath \\fileserver\IISCheck$

    # Merge the per-host CSV files into one Excel (or CSV) report (run once, after the scan)
    .\Check-IIS-CVEs-2026-12.ps1 -MergeResults \\fileserver\IISCheck$ -ReportPath .\IIS-CVE-Report.xlsx

.NOTES
    Run as Administrator (or SYSTEM).
    The overall result of a host is the most severe result of the three CVEs.
    Exit codes (default):
      0 = patched / not affected, 1 = VULNERABLE, 2 = unknown/error, 3 = IoC found
    Exit codes (-DetailedExitCodes):
      0  = PATCHED / NOT AFFECTED
      10 = VULNERABLE (at least one CVE exposed)
      11 = VULNERABLE (NOT EXPOSED)
      12 = PATCHED (REBOOT PENDING)
      13 = UNKNOWN / NOT LISTED (OS not in the advisory, and exposed)
      14 = UNREACHABLE (remote host could not be scanned, -ComputerName / -ComputerListFile only)
      20 = IoC found (only with -Hunt, overrides the others)
    Output switches, if several are given: -OverallOnly > -Summary > -Json > full console output.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ComputerListFile,
    [int]$ThrottleLimit = 32,
    [switch]$Hunt,
    [int]$LogDays = 7,
    [switch]$Json,
    [switch]$Summary,
    [switch]$OverallOnly,
    [switch]$DetailedExitCodes,
    [string]$OutputPath,
    [string]$MergeResults,
    [string]$ReportPath = ".\IIS-CVE-Report_$(Get-Date -Format 'yyyyMMdd_HHmm').xlsx"
)

$StatusRank = @{
    'VULNERABLE' = 0; 'VULNERABLE (NOT EXPOSED)' = 1; 'UNKNOWN' = 2; 'NOT LISTED (EXPOSED)' = 2; 'UNREACHABLE' = 3
    'PATCHED (REBOOT PENDING)' = 4; 'PATCHED' = 5; 'NOT LISTED' = 6; 'NOT AFFECTED' = 6
}
$CveIds = @('CVE-2026-142748', 'CVE-2026-105519', 'CVE-2026-145705')
$CveNames = @{ 'CVE-2026-142748' = 'NemesIIS (ASP.NET RCE)'; 'CVE-2026-105519' = 'IIS access bypass / RCE (OOB)'; 'CVE-2026-145705' = 'iis2bleed (HTTP.sys memory disclosure)' }

function Get-Rank([string]$Status) { $o = $StatusRank[$Status]; if ($null -eq $o) { 9 } else { $o } }

# One row per host: overall status plus one column per CVE
function ConvertTo-HostSummary($Rows) {
    foreach ($h in ($Rows | Group-Object Host | Sort-Object Name)) {
        $first = $h.Group[0]
        $worst = ($h.Group | Sort-Object { Get-Rank $_.Status } | Select-Object -First 1).Status
        $hostIoC = if ($first.PSObject.Properties['HostIoCCount']) { [int]$first.HostIoCCount } else { ($h.Group | Measure-Object -Property IoCCount -Maximum).Maximum }
        $ip = if ($first.PSObject.Properties['IPAddress']) { $first.IPAddress } else { '' }
        $o = [ordered]@{ Host = $h.Name; IPAddress = $ip; Overall = $worst }
        foreach ($id in $CveIds) { $o[$id] = ($h.Group | Where-Object CVE -eq $id | Select-Object -First 1).Status }
        $o.VulnerableCVEs = (($CveIds | ForEach-Object { $id = $_; $h.Group | Where-Object CVE -eq $id | Select-Object -First 1 } |
            Where-Object { $_.Status -like 'VULNERABLE*' -or $_.Status -eq 'NOT LISTED (EXPOSED)' } | ForEach-Object {
            $x = $_; switch ($x.Status) { 'VULNERABLE' { $x.CVE } 'VULNERABLE (NOT EXPOSED)' { "$($x.CVE) (not exposed)" } default { "$($x.CVE) (no fix, exposed)" } }
        }) -join ', ')
        $o.OS = $first.OS; $o.Build = $first.Build; $o.PendingReboot = $first.PendingReboot
        $o.IoCCount = $hostIoC; $o.ScanTime = $first.ScanTime
        [pscustomobject]$o
    }
}

# Minimal .xlsx writer (no Excel or extra module needed)
function Export-SimpleXlsx([string]$Path, [System.Collections.Specialized.OrderedDictionary]$Sheets) {
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $styleOf = @{ 'VULNERABLE' = 2; 'NOT LISTED (EXPOSED)' = 2; 'VULNERABLE (NOT EXPOSED)' = 3; 'UNKNOWN' = 3; 'PATCHED (REBOOT PENDING)' = 3
                  'PATCHED' = 4; 'NOT AFFECTED' = 4; 'UNREACHABLE' = 5; 'NOT LISTED' = 5 }
    function ColName([int]$i) { $n = ''; $i++; while ($i -gt 0) { $m = ($i - 1) % 26; $n = [char](65 + $m) + $n; $i = [int](($i - $m - 1) / 26) }; $n }
    function Cell([string]$ref, $value, [int]$style) {
        $s = "$value" -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', ''
        if ($s.Length -gt 32000) { $s = $s.Substring(0, 32000) }
        if ($s -match '^-?\d{1,9}$') { return "<c r=`"$ref`" s=`"$style`"><v>$s</v></c>" }
        "<c r=`"$ref`" t=`"inlineStr`" s=`"$style`"><is><t xml:space=`"preserve`">$([System.Security.SecurityElement]::Escape($s))</t></is></c>"
    }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (Test-Path $full) { Remove-Item $full -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($full, 'Create')
    try {
        $enc = New-Object System.Text.UTF8Encoding $false
        function AddEntry([string]$name, [string]$text) {
            $w = New-Object System.IO.StreamWriter(($zip.CreateEntry($name)).Open(), $enc); $w.Write($text); $w.Dispose()
        }
        $hdr = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        $ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
        $names = @($Sheets.Keys)
        $ct = (1..$names.Count | ForEach-Object { "<Override PartName=`"/xl/worksheets/sheet$_.xml`" ContentType=`"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml`"/>" }) -join ''
        AddEntry '[Content_Types].xml' "$hdr<Types xmlns=`"http://schemas.openxmlformats.org/package/2006/content-types`"><Default Extension=`"rels`" ContentType=`"application/vnd.openxmlformats-package.relationships+xml`"/><Default Extension=`"xml`" ContentType=`"application/xml`"/><Override PartName=`"/xl/workbook.xml`" ContentType=`"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml`"/><Override PartName=`"/xl/styles.xml`" ContentType=`"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml`"/>$ct</Types>"
        AddEntry '_rels/.rels' "$hdr<Relationships xmlns=`"http://schemas.openxmlformats.org/package/2006/relationships`"><Relationship Id=`"rId1`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument`" Target=`"xl/workbook.xml`"/></Relationships>"

        $sheetXml = ''; $rels = ''; $defs = ''
        for ($i = 0; $i -lt $names.Count; $i++) {
            $n = $i + 1
            $rows = @($Sheets[$names[$i]])
            $cols = if ($rows.Count) { @($rows[0].PSObject.Properties.Name) } else { @('(no data)') }
            $lastRef = "$(ColName ($cols.Count - 1))$($rows.Count + 1)"
            $sheetXml += "<sheet name=`"$($names[$i])`" sheetId=`"$n`" r:id=`"rId$n`"/>"
            $rels += "<Relationship Id=`"rId$n`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet`" Target=`"worksheets/sheet$n.xml`"/>"
            $defs += "<definedName name=`"_xlnm._FilterDatabase`" localSheetId=`"$i`" hidden=`"1`">'$($names[$i])'!`$A`$1:`$$(ColName ($cols.Count - 1))`$$($rows.Count + 1)</definedName>"

            $sb = New-Object System.Text.StringBuilder
            $widths = @($cols | ForEach-Object { [Math]::Max(10, $_.Length + 4) })
            [void]$sb.Append('<row r="1">')
            for ($c = 0; $c -lt $cols.Count; $c++) { [void]$sb.Append((Cell "$(ColName $c)1" $cols[$c] 1)) }
            [void]$sb.Append('</row>')
            for ($r = 0; $r -lt $rows.Count; $r++) {
                [void]$sb.Append("<row r=`"$($r + 2)`">")
                for ($c = 0; $c -lt $cols.Count; $c++) {
                    $v = "$($rows[$r].($cols[$c]))"
                    $st = $styleOf[$v]; if ($null -eq $st) { $st = 0 }
                    $widths[$c] = [Math]::Min(80, [Math]::Max($widths[$c], $v.Length + 2))
                    [void]$sb.Append((Cell "$(ColName $c)$($r + 2)" $v $st))
                }
                [void]$sb.Append('</row>')
            }
            $colXml = (1..$widths.Count | ForEach-Object { "<col min=`"$_`" max=`"$_`" width=`"$($widths[$_ - 1])`" customWidth=`"1`"/>" }) -join ''
            AddEntry "xl/worksheets/sheet$n.xml" "$hdr<worksheet $ns><sheetViews><sheetView workbookViewId=`"0`"$(if ($i -eq 0) { ' tabSelected="1"' })><pane ySplit=`"1`" topLeftCell=`"A2`" activePane=`"bottomLeft`" state=`"frozen`"/></sheetView></sheetViews><cols>$colXml</cols><sheetData>$($sb.ToString())</sheetData><autoFilter ref=`"A1:$lastRef`"/></worksheet>"
        }
        AddEntry 'xl/workbook.xml' "$hdr<workbook $ns xmlns:r=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships`"><sheets>$sheetXml</sheets><definedNames>$defs</definedNames></workbook>"
        AddEntry 'xl/_rels/workbook.xml.rels' "$hdr<Relationships xmlns=`"http://schemas.openxmlformats.org/package/2006/relationships`">$rels<Relationship Id=`"rId$($names.Count + 1)`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles`" Target=`"styles.xml`"/></Relationships>"
        $fill = { param($rgb) "<fill><patternFill patternType=`"solid`"><fgColor rgb=`"$rgb`"/><bgColor indexed=`"64`"/></patternFill></fill>" }
        AddEntry 'xl/styles.xml' ("$hdr<styleSheet $ns><fonts count=`"2`"><font><sz val=`"11`"/><name val=`"Calibri`"/></font><font><b/><sz val=`"11`"/><name val=`"Calibri`"/></font></fonts>" +
            "<fills count=`"7`"><fill><patternFill patternType=`"none`"/></fill><fill><patternFill patternType=`"gray125`"/></fill>$(& $fill 'FFD9D9D9')$(& $fill 'FFFFC7CE')$(& $fill 'FFFFEB9C')$(& $fill 'FFC6EFCE')$(& $fill 'FFEDEDED')</fills>" +
            "<borders count=`"1`"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count=`"1`"><xf numFmtId=`"0`" fontId=`"0`" fillId=`"0`" borderId=`"0`"/></cellStyleXfs>" +
            "<cellXfs count=`"6`"><xf numFmtId=`"0`" fontId=`"0`" fillId=`"0`" borderId=`"0`" xfId=`"0`"/><xf numFmtId=`"0`" fontId=`"1`" fillId=`"2`" borderId=`"0`" xfId=`"0`" applyFont=`"1`" applyFill=`"1`"/>" +
            "<xf numFmtId=`"0`" fontId=`"1`" fillId=`"3`" borderId=`"0`" xfId=`"0`" applyFont=`"1`" applyFill=`"1`"/><xf numFmtId=`"0`" fontId=`"0`" fillId=`"4`" borderId=`"0`" xfId=`"0`" applyFill=`"1`"/>" +
            "<xf numFmtId=`"0`" fontId=`"0`" fillId=`"5`" borderId=`"0`" xfId=`"0`" applyFill=`"1`"/><xf numFmtId=`"0`" fontId=`"0`" fillId=`"6`" borderId=`"0`" xfId=`"0`" applyFill=`"1`"/></cellXfs>" +
            "<cellStyles count=`"1`"><cellStyle name=`"Normal`" xfId=`"0`" builtinId=`"0`"/></cellStyles></styleSheet>")
    } finally { $zip.Dispose() }
    return $full
}

# Writes the fleet report: .xlsx (Summary / Details / Statistics sheets) or .csv (details + _summary.csv)
function Write-IISReport($Rows, [string]$Path) {
    $Rows = @($Rows | Sort-Object @{ Expression = { -[int]$_.IoCCount } }, @{ Expression = { Get-Rank $_.Status } }, CVE, Host)
    $hostRows = @(ConvertTo-HostSummary $Rows | Sort-Object @{ Expression = { -[int]$_.IoCCount } }, @{ Expression = { Get-Rank $_.Overall } }, Host)
    $stats = @($Rows | Group-Object CVE, Status | ForEach-Object {
        [pscustomobject][ordered]@{ CVE = $_.Group[0].CVE; Name = $_.Group[0].Name; Status = $_.Group[0].Status; Hosts = $_.Count }
    } | Sort-Object CVE, @{ Expression = { Get-Rank $_.Status } })
    try {
        if ($Path -match '\.xlsx$') {
            $sheets = [ordered]@{ Summary = $hostRows; Details = $Rows; Statistics = $stats }
            return (Export-SimpleXlsx -Path $Path -Sheets $sheets)
        }
        $csv = @{ Encoding = 'UTF8'; ErrorAction = 'Stop' }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }
        $Rows | Export-Csv -Path $Path @csv
        $sumPath = [IO.Path]::ChangeExtension($Path, $null).TrimEnd('.') + '_summary.csv'
        $hostRows | Export-Csv -Path $sumPath @csv
        return "$((Resolve-Path $Path).Path) + $((Resolve-Path $sumPath).Path)"
    } catch {
        Write-Warning "Could not write report '$Path': $($_.Exception.Message)"
        return $null
    }
}

function Show-FleetSummary($Rows) {
    $hostRows = @(ConvertTo-HostSummary $Rows)
    Write-Host "`n=== IIS December 2026 CVEs - Fleet summary ===" -ForegroundColor Cyan
    Write-Host ("Hosts reported : {0}" -f $hostRows.Count)
    $matrix = foreach ($id in $CveIds) {
        $g = @($Rows | Where-Object CVE -eq $id)
        [pscustomobject][ordered]@{
            CVE = $id; Name = $CveNames[$id]
            'VULNERABLE' = @($g | Where-Object Status -eq 'VULNERABLE').Count
            'NOT EXPOSED' = @($g | Where-Object Status -eq 'VULNERABLE (NOT EXPOSED)').Count
            'NO FIX (EXPOSED)' = @($g | Where-Object Status -eq 'NOT LISTED (EXPOSED)').Count
            'PATCHED / N/A' = @($g | Where-Object { $_.Status -like 'PATCHED*' -or $_.Status -in 'NOT AFFECTED', 'NOT LISTED' }).Count
            'UNREACHABLE / UNKNOWN' = @($g | Where-Object Status -in 'UNREACHABLE', 'UNKNOWN').Count
        }
    }
    $matrix | Format-Table -AutoSize | Out-String -Width 300 | Write-Host
    $ioc = @($hostRows | Where-Object { [int]$_.IoCCount -gt 0 })
    if ($ioc.Count) {
        Write-Host ("Hosts with IoC : {0}" -f $ioc.Count) -ForegroundColor Red
        $ioc | Format-Table Host, IPAddress, IoCCount, VulnerableCVEs -AutoSize -Wrap | Out-String -Width 300 | Write-Host
    }
    $vuln = @($hostRows | Where-Object Overall -eq 'VULNERABLE')
    if ($vuln.Count) {
        Write-Host ("Exposed and vulnerable hosts : {0}" -f $vuln.Count) -ForegroundColor Red
        $vuln | Format-Table Host, IPAddress, VulnerableCVEs, Build -AutoSize -Wrap | Out-String -Width 300 | Write-Host
    }
}

# --- Merge mode: combine per-host CSV files from -OutputPath into one report ---
if ($MergeResults) {
    $reportFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
    # Skip a previous report written into the same folder
    $files = Get-ChildItem -Path $MergeResults -Filter *.csv -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ne $reportFull -and $_.Name -notlike '*_summary.csv' }
    if (-not $files) { Write-Output "No CSV files found in '$MergeResults'"; exit 2 }
    # Only rows produced by this script (one row per host and CVE)
    $rows = @($files | ForEach-Object { Import-Csv $_.FullName } | Where-Object { $_.PSObject.Properties['CVE'] -and $_.CVE -in $CveIds })
    if (-not $rows) { Write-Output "No result rows of this script found in '$MergeResults'"; exit 2 }
    Show-FleetSummary $rows
    $out = Write-IISReport $rows $ReportPath
    if ($out) { Write-Host "Full report: $out" -ForegroundColor Green }
    exit 0
}

# Deployment agents often launch 32-bit PowerShell; registry
# redirection would then hide 64-bit keys, so re-launch in 64-bit PowerShell.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path $ps64) {
        $fwd = @()
        foreach ($k in $PSBoundParameters.Keys) {
            $v = $PSBoundParameters[$k]
            if ($v -is [switch]) { if ($v.IsPresent) { $fwd += "-$k" } }
            elseif ($v -is [array]) { $fwd += "-$k"; $fwd += ($v -join ',') }
            else { $fwd += "-$k"; $fwd += "$v" }
        }
        & $ps64 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @fwd
        exit $LASTEXITCODE
    }
}

$CheckBlock = {
    param([bool]$DoHunt, [int]$Days)

    $ErrorActionPreference = 'SilentlyContinue'
    $r = [ordered]@{
        Host = $env:COMPUTERNAME; IPAddress = $null; OS = $null; OSBuild = $null; UBR = $null; Build = $null; IsServer = $null
        IISInstalled = $false; IISRunning = $false; ASPNETEnabled = $false
        NetFx4Release = $null; NetFx4Product = $null; NetFx35Present = $false; Components = @()
        AppPoolRuntimes = ''; AspNet4Reachable = $false; AspNet2Reachable = $false
        Http2 = $null; Http3 = $null; IISHttpsBindings = 0; HttpSysSslBindings = 0; ListenerCheck = $false; ListeningTlsPorts = ''; OtherTlsPorts = ''
        WebConfigs = @(); PendingReboot = $false; InstalledKBs = @()
        CVEs = @(); IoC = @(); Overall = 'UNKNOWN'
    }

    function Get-FileVer([string]$Path) {
        if (-not (Test-Path $Path)) { return $null }
        $vi = (Get-Item $Path).VersionInfo
        return [version]("{0}.{1}.{2}.{3}" -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
    }
    function Get-CveTemplate([string]$Id, [string]$Name) {
        [ordered]@{ CVE = $Id; Name = $Name; Status = 'UNKNOWN'; Exposed = $null; Installed = $null; FixedIn = $null; Details = $null; Reason = @() }
    }

    # --- OS, build, pending reboot, installed KBs ---
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $r.OS       = "$($cv.ProductName) $($cv.DisplayVersion)".Trim()
    $r.OSBuild  = [int]$cv.CurrentBuildNumber
    $r.UBR      = [int]$cv.UBR
    $r.Build    = "$($r.OSBuild).$($r.UBR)"
    $r.IsServer = "$($cv.InstallationType)" -like 'Server*'

    # IPv4 addresses of the host (loopback and APIPA excluded)
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | ForEach-Object IPAddress)
    if (-not $ips) {
        try { $ips = @([System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and "$_" -notmatch '^(127\.|169\.254\.)' } | ForEach-Object { "$_" }) } catch {}
    }
    $r.IPAddress = ($ips | Select-Object -Unique) -join ', '
    $osKey = if ($r.OSBuild -eq 26100) { if ($r.IsServer) { '26100S' } else { '26100C' } } else { "$($r.OSBuild)" }

    $r.PendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                       (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                       [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations)
    $r.InstalledKBs = @(Get-HotFix | ForEach-Object { "$($_.HotFixID)".ToUpper() })

    # --- .NET Framework (CVE-2026-142748) ---
    $ndp4 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    $rel  = [int]$ndp4.Release
    $r.NetFx4Release = $rel
    $r.NetFx4Product = switch ($rel) {
        { $_ -ge 533320 } { '4.8.1'; break }
        { $_ -ge 528040 } { '4.8'; break }
        { $_ -ge 461808 } { '4.7.2'; break }
        { $_ -ge 461308 } { '4.7.1'; break }
        { $_ -ge 460798 } { '4.7'; break }
        { $_ -ge 394802 } { '4.6.2'; break }
        { $_ -gt 0 }      { '<4.6.2'; break }
        default           { $null }
    }
    $r.NetFx35Present = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5').Install -eq 1)

    $fixed4 = switch ($r.NetFx4Product) {
        '4.8.1' { [version]'4.8.9366.0' }
        '4.8'   { [version]'4.8.4813.0' }
        { $_ -in '4.6.2','4.7','4.7.1','4.7.2' } { [version]'4.7.4152.0' }
        default { $null }
    }
    $fixed35 = if ($r.OSBuild -eq 14393) { [version]'2.0.50727.8990' }
               elseif ($r.OSBuild -eq 17763) { [version]'2.0.50727.9077' }
               else { [version]'2.0.50727.9192' }

    $targets = @()
    if ($r.NetFx4Product) {
        foreach ($fw in 'Framework','Framework64') {
            $targets += [pscustomobject]@{ Family = "4.x ($($r.NetFx4Product))"; Path = "$env:WINDIR\Microsoft.NET\$fw\v4.0.30319\System.Web.dll"; Fixed = $fixed4 }
        }
    }
    if ($r.NetFx35Present) {
        foreach ($fw in 'Framework','Framework64') {
            $targets += [pscustomobject]@{ Family = '3.5 (2.0.50727)'; Path = "$env:WINDIR\Microsoft.NET\$fw\v2.0.50727\System.Web.dll"; Fixed = $fixed35 }
        }
    }
    foreach ($t in $targets) {
        $v = Get-FileVer $t.Path
        if (-not $v) { continue }
        $fixed = $t.Fixed
        # Windows 11 26H2 ships a separate 4.8.1 servicing branch (4.8.10xxx)
        if ($fixed -eq [version]'4.8.9366.0' -and $v.Build -ge 10000) { $fixed = [version]'4.8.10011.0' }
        $state = if (-not $fixed) { 'UNSUPPORTED' } elseif ($v -lt $fixed) { 'VULNERABLE' } else { 'PATCHED' }
        $r.Components += [pscustomobject]@{ Family = $t.Family; File = $t.Path; Version = "$v"; FixedIn = "$fixed"; State = $state }
    }

    # --- IIS / ASP.NET ---
    $svc = Get-Service W3SVC
    $r.IISInstalled = [bool]$svc
    $r.IISRunning   = [bool]($svc -and "$($svc.Status)" -eq 'Running')
    $comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components'
    # ".NET Extensibility" (NetFxExtensibility45) alone does not map .aspx pages and is not counted.
    $aspx4 = ($comp.ASPNET45 -eq 1); $aspx2 = ($comp.ASPNET -eq 1)
    $usedRuntimes = @()
    $iisHttpsPorts = @()

    $roots = @()
    $ahc = "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
    if (Test-Path $ahc) {
        try {
            $ahcText = Get-Content $ahc -Raw
            $x = [xml]$ahcText
            # .aspx handler mappings per CLR version (preCondition runtimeVersionv4.0 / v2.0; none = both)
            $aspx4 = $false; $aspx2 = $false
            foreach ($m in [regex]::Matches($ahcText, '<add\b[^>]*\bpath\s*=\s*"\*\.aspx"[^>]*>')) {
                if ($m.Value -match 'runtimeVersionv2\.0') { $aspx2 = $true }
                elseif ($m.Value -match 'runtimeVersionv4\.0') { $aspx4 = $true }
                else { $aspx2 = $true; $aspx4 = $true }
            }
            # CLR version of the application pools that sites/applications actually use ('' = No Managed Code)
            $pd = $x.SelectSingleNode('//applicationPools/applicationPoolDefaults')
            $defRt = if ($pd -and $pd.HasAttribute('managedRuntimeVersion')) { $pd.GetAttribute('managedRuntimeVersion') } else { 'v4.0' }
            $poolRt = @{}
            foreach ($pn in $x.SelectNodes('//applicationPools/add')) {
                $poolRt[$pn.GetAttribute('name')] = if ($pn.HasAttribute('managedRuntimeVersion')) { $pn.GetAttribute('managedRuntimeVersion') } else { $defRt }
            }
            $gd = $x.SelectSingleNode('//sites/applicationDefaults')
            $gPool = if ($gd -and $gd.HasAttribute('applicationPool')) { $gd.GetAttribute('applicationPool') } else { 'DefaultAppPool' }
            foreach ($site in $x.SelectNodes('//sites/site')) {
                $sd = $site.SelectSingleNode('applicationDefaults')
                $sPool = if ($sd -and $sd.HasAttribute('applicationPool')) { $sd.GetAttribute('applicationPool') } else { $gPool }
                foreach ($app in $site.SelectNodes('application')) {
                    $pool = if ($app.HasAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $sPool }
                    $rt = $poolRt[$pool]; if ($null -eq $rt) { $rt = $defRt }
                    $usedRuntimes += $rt
                }
            }
            foreach ($vd in $x.SelectNodes('//sites/site/application/virtualDirectory')) {
                $p = [Environment]::ExpandEnvironmentVariables("$($vd.physicalPath)")
                if ($p) { $roots += $p.TrimEnd('\', '/') }
            }
            $iisHttpsPorts = @($x.SelectNodes("//sites/site/bindings/binding[@protocol='https']") | ForEach-Object {
                if ("$($_.bindingInformation)" -match ':(\d+):[^:]*$') { [int]$Matches[1] } } | Select-Object -Unique)
            $r.IISHttpsBindings = @($x.SelectNodes("//sites/site/bindings/binding[@protocol='https']")).Count
        } catch {}
    } elseif ($r.IISInstalled) {
        $usedRuntimes = @('v4.0')   # config unreadable: assume the IIS default
    }
    $usedRuntimes = @($usedRuntimes | Select-Object -Unique)
    $r.AppPoolRuntimes = (@($usedRuntimes | ForEach-Object { if ($_) { $_ } else { 'NoManagedCode' } }) | Sort-Object -Unique) -join ','
    # ASP.NET is reachable for a CLR version when IIS runs, an .aspx handler exists for it and an app pool uses it
    $r.AspNet4Reachable = $r.IISRunning -and $aspx4 -and ($usedRuntimes -contains 'v4.0')
    $r.AspNet2Reachable = $r.IISRunning -and $aspx2 -and ($usedRuntimes -contains 'v2.0')
    $r.ASPNETEnabled = $aspx4 -or $aspx2
    # Drop nested roots (they are covered by the recursive scan of their parent)
    $uniqueRoots = @()
    foreach ($p in ($roots | Sort-Object Length -Unique)) {
        if (-not ($uniqueRoots | Where-Object { $p.StartsWith($_ + '\', 'OrdinalIgnoreCase') -or $p.StartsWith($_ + '/', 'OrdinalIgnoreCase') -or $p -eq $_ })) { $uniqueRoots += $p }
    }

    # --- HTTP.sys (CVE-2026-145705) ---
    $hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $r.Http2 = if ($null -ne $hp.EnableHttp2Tls -and [int]$hp.EnableHttp2Tls -eq 0) { 'Off' } else { 'On' }
    $r.Http3 = if ($null -eq $hp.EnableHttp3) { 'Default' } elseif ([int]$hp.EnableHttp3 -eq 0) { 'Off' } else { 'On' }
    # One block per registered HTTPS binding; per-binding "Disable HTTP2" / "Disable QUIC" flags (English netsh output)
    $blocks = @(); $b = $null
    try {
        foreach ($line in @(netsh http show sslcert 2>$null)) {
            if ($line -match ':\s+\[?[\w\.\-\*:]+\]?:(\d+)\s*$') { $b = [pscustomobject]@{ Port = [int]$Matches[1]; H2Off = $false; QuicOff = $false }; $blocks += $b }
            elseif ($b -and $line -match '(?i)Disable\s+HTTP2\s*:\s*Set\s*$') { $b.H2Off = $true }
            elseif ($b -and $line -match '(?i)Disable\s+QUIC\s*:\s*Set\s*$') { $b.QuicOff = $true }
        }
    } catch {}
    $r.HttpSysSslBindings = $blocks.Count
    function Test-PortH2H3([int]$Port) {
        $pb = @($blocks | Where-Object Port -eq $Port)
        $h2 = ($r.Http2 -eq 'On') -and ((-not $pb) -or ($pb | Where-Object { -not $_.H2Off }))
        $h3 = ($r.Http3 -eq 'On') -and ((-not $pb) -or ($pb | Where-Object { -not $_.QuicOff }))
        return [bool]($h2 -or $h3)
    }
    # Registered bindings can be stale (uninstalled software, IIS Express 44300-44399, stopped sites).
    # HTTP.sys listens in the kernel, so its sockets belong to the System process (PID 4).
    $r.ListenerCheck = [bool](Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)
    $sysListen = @()
    if ($r.ListenerCheck) {
        $sysListen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq 4 | ForEach-Object { [int]$_.LocalPort } | Select-Object -Unique)
    }
    $iisActive = @($iisHttpsPorts | Where-Object { ((-not $r.ListenerCheck) -or ($sysListen -contains $_)) -and $r.IISRunning -and (Test-PortH2H3 $_) } | Sort-Object -Unique)
    $otherActive = @($blocks.Port | Select-Object -Unique | Where-Object { $iisHttpsPorts -notcontains $_ -and $sysListen -contains $_ -and (Test-PortH2H3 $_) } | Sort-Object)
    $r.ListeningTlsPorts = $iisActive -join ','
    $r.OtherTlsPorts = $otherActive -join ','

    # --- web.config scan (CVE-2026-105519 conditions, CVE-2026-145705 leak/RCE conditions) ---
    $snType = 'IISCheck.ShortPath' -as [type]
    if (-not $snType) {
        try {
            Add-Type -Namespace IISCheck -Name ShortPath -ErrorAction Stop -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetShortPathName(string lpszLongPath, System.Text.StringBuilder lpszShortPath, uint cchBuffer);
'@
            $snType = 'IISCheck.ShortPath' -as [type]
        } catch {}
    }
    function Test-ShortName([string]$Path) {
        if (-not $snType) { return $null }
        try {
            $sb = New-Object System.Text.StringBuilder 1024
            if ($snType::GetShortPathName($Path, $sb, 1024) -eq 0) { return $null }
            return ((Split-Path $sb.ToString() -Leaf) -ne (Split-Path $Path -Leaf))
        } catch { return $null }
    }

    foreach ($root in $uniqueRoots) {
        if (-not (Test-Path $root)) { continue }
        Get-ChildItem -LiteralPath $root -Recurse -Filter web.config -File -ErrorAction SilentlyContinue | ForEach-Object {
            $t = Get-Content -LiteralPath $_.FullName -Raw
            $r.WebConfigs += [pscustomobject]@{
                Root               = $root
                Path               = $_.FullName
                FormsAuth          = $t -match '<authentication\b[^>]*mode\s*=\s*"Forms"'
                AuthzDeny          = $t -match '<authorization\b[^>]*>[\s\S]*?<deny\b'
                ExplicitMachineKey = ($t -match '<machineKey\b[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{16,}') -or ($t -match '<machineKey\b[^>]*configSource')
                RunAllManaged      = $t -match 'runAllManagedModulesForAllRequests\s*=\s*"true"'
                ConnStrings        = $t -match '<connectionStrings\b'
                ShortName          = Test-ShortName $_.FullName
            }
        }
    }

    # ================= CVE-2026-142748 (NemesIIS) =================
    $c = Get-CveTemplate 'CVE-2026-142748' 'NemesIIS (ASP.NET RCE)'
    $c.Installed = (($r.Components | ForEach-Object { "$($_.Family)=$($_.Version)" }) | Select-Object -Unique) -join '; '
    $c.FixedIn   = (($r.Components | ForEach-Object { "$($_.Family)=$($_.FixedIn)" }) | Select-Object -Unique) -join '; '
    # Exposed only if an UNPATCHED .NET family is reachable through IIS (4.x via v4.0 app pools, 3.5 via v2.0 app pools)
    $unpatched = @($r.Components | Where-Object State -ne 'PATCHED')
    $c.Exposed = if ($unpatched.Count) {
        [bool](@($unpatched | Where-Object { ($_.Family -like '4.x*' -and $r.AspNet4Reachable) -or ($_.Family -like '3.5*' -and $r.AspNet2Reachable) }).Count)
    } else { $r.AspNet4Reachable -or $r.AspNet2Reachable }
    $c.Details   = "IIS installed=$($r.IISInstalled) running=$($r.IISRunning); ASP.NET reachable: 4.x=$($r.AspNet4Reachable) 3.5=$($r.AspNet2Reachable); app pool CLR: $(if ($r.AppPoolRuntimes) { $r.AppPoolRuntimes } else { '-' })"
    if ($r.Components.Count -eq 0) {
        $c.Status = 'NOT AFFECTED'; $c.Reason += '.NET Framework 3.5/4.x System.Web.dll not found.'
    } elseif ($r.Components | Where-Object State -ne 'PATCHED') {
        if ($c.Exposed) { $c.Status = 'VULNERABLE'; $c.Reason += 'Unpatched System.Web.dll and that ASP.NET version is reachable through IIS (.aspx handler + running app pool): remotely exploitable.' }
        else {
            $c.Status = 'VULNERABLE (NOT EXPOSED)'
            $why = if (-not $r.IISInstalled) { 'IIS is not installed' } elseif (-not $r.IISRunning) { 'IIS (W3SVC) is not running' }
                   elseif (-not $r.ASPNETEnabled) { 'IIS has no ASP.NET .aspx handler' }
                   else { "no IIS application pool runs the unpatched .NET version (app pool CLR: $($r.AppPoolRuntimes))" }
            $c.Reason += "Unpatched .NET Framework present, but $why. Patch anyway."
        }
        if ($r.Components | Where-Object State -eq 'UNSUPPORTED') { $c.Reason += "Out-of-support .NET Framework 4.x ($($r.NetFx4Product)) receives no fix; upgrade to 4.8 or 4.8.1." }
        $c.Reason += 'Fix: December 2026 .NET Framework cumulative update for this OS, then reboot.'
        if ($r.PendingReboot) { $c.Reason += 'A reboot is pending. If the update was just installed, restart and run the check again.' }
    } else {
        $c.Status = 'PATCHED'; $c.Reason += 'All System.Web.dll versions are patched.'
        if ($r.PendingReboot) { $c.Status = 'PATCHED (REBOOT PENDING)'; $c.Reason += 'Reboot pending; w3wp may still be running the old DLL. Restart the server.' }
    }
    $r.CVEs += [pscustomobject]$c

    # --- OS fix tables (MSRC fixed build per KB). OOB updates are cumulative and also fix CVE-2026-145705. ---
    $client105519 = @{ UBR = 10251; KB = 'KB5143579'; Also = @('KB5143587') }
    $client145705 = @{ UBR = 10248; KB = 'KB5135566'; Also = @('KB5135659', 'KB5143579', 'KB5143587') }
    $T105519 = @{
        '14393'  = @{ UBR = 9784;  KB = 'KB5143581'; Also = @() }
        '17763'  = @{ UBR = 9625;  KB = 'KB5143582'; Also = @() }
        '19044'  = @{ UBR = 7943;  KB = 'KB5143583'; Also = @() }
        '19045'  = @{ UBR = 7943;  KB = 'KB5143583'; Also = @() }
        '20348'  = @{ UBR = 6019;  KB = 'KB5143584'; Also = @() }
        '26100S' = @{ UBR = 34034; KB = 'KB5143580'; Also = @('KB5143588') }
        '26100C' = $client105519; '26200' = $client105519; '26300' = $client105519
        '28000'  = @{ UBR = 3782;  KB = 'KB5143578'; Also = @() }
    }
    $T145705 = @{
        '17763'  = @{ UBR = 9623;  KB = 'KB5134640'; Also = @('KB5143582') }
        '19044'  = @{ UBR = 7940;  KB = 'KB5134642'; Also = @('KB5143583') }
        '19045'  = @{ UBR = 7940;  KB = 'KB5134642'; Also = @('KB5143583') }
        '20348'  = @{ UBR = 6016;  KB = 'KB5133464'; Also = @('KB5143584') }
        '26100S' = @{ UBR = 34029; KB = 'KB5134635'; Also = @('KB5134633', 'KB5143580', 'KB5143588') }
        '26100C' = $client145705; '26200' = $client145705; '26300' = $client145705
        '28000'  = @{ UBR = 3779;  KB = 'KB5135564'; Also = @('KB5143578') }
    }
    function Get-OsFix($Table) {
        $e = $Table[$osKey]
        if (-not $e) { return $null }
        $hit = @(@($e.KB) + $e.Also | Where-Object { $r.InstalledKBs -contains $_ })
        [pscustomobject]@{ Patched = ($r.UBR -ge $e.UBR) -or ($hit.Count -gt 0); FixedIn = "$($r.OSBuild).$($e.UBR)"; KB = $e.KB; KBHit = $hit -join ',' }
    }

    # ================= CVE-2026-105519 (IIS OOB) =================
    $c = Get-CveTemplate 'CVE-2026-105519' 'IIS access bypass / RCE (OOB)'
    $fx = Get-OsFix $T105519
    $c.Installed = $r.Build
    $formsRoots = @($r.WebConfigs | Group-Object Root | Where-Object {
        ($_.Group | Where-Object FormsAuth) -and ($_.Group | Where-Object AuthzDeny) } | ForEach-Object Name)
    # Forms authentication only works when ASP.NET runs in IIS (handler + managed app pool)
    $aspnetInIIS = $r.AspNet4Reachable -or $r.AspNet2Reachable
    $c.Exposed = $aspnetInIIS -and $formsRoots.Count -gt 0
    $c.Details = "IIS installed=$($r.IISInstalled) running=$($r.IISRunning); ASP.NET in IIS=$aspnetInIIS; apps with Forms auth + authorization rules: $($formsRoots.Count)"
    if ($formsRoots.Count) { $c.Details += " ($(($formsRoots | Select-Object -First 3) -join ', '))" }
    if (-not $fx) {
        $c.Status = if ($c.Exposed) { 'NOT LISTED (EXPOSED)' } else { 'NOT LISTED' }
        $c.Reason += "OS build $($r.OSBuild) is not listed in the advisory (end-of-life or not covered). No fix is available for this OS."
        if ($c.Exposed) { $c.Reason += 'Exploitation conditions are met: upgrade the OS or isolate the server.' }
    } else {
        $c.FixedIn = "$($fx.FixedIn) ($($fx.KB))"
        if ($fx.Patched) {
            $c.Status = 'PATCHED'; $c.Reason += "OS build/KB contains the out-of-band fix$(if ($fx.KBHit) { " ($($fx.KBHit))" })."
        } else {
            if ($c.Exposed) {
                $c.Status = 'VULNERABLE'
                $c.Reason += 'Unpatched IIS + application(s) using ASP.NET Forms authentication with configuration-based access rules (exploitation conditions met). Actively exploited.'
            } elseif ($aspnetInIIS) {
                $c.Status = 'VULNERABLE (NOT EXPOSED)'
                $c.Reason += 'Unpatched IIS, but no web.config with Forms authentication + authorization rules was found. Verify applications whose configuration lives outside the IIS site folders.'
            } elseif ($r.IISRunning) {
                $c.Status = 'VULNERABLE (NOT EXPOSED)'
                $c.Reason += 'Unpatched OS; IIS runs without ASP.NET (no .aspx handler or no managed app pool), so Forms authentication is not in use. Patch anyway.'
            } elseif ($r.IISInstalled) {
                $c.Status = 'VULNERABLE (NOT EXPOSED)'
                $c.Reason += 'Unpatched OS; IIS is installed but the W3SVC service is not running. Patch anyway.'
            } else {
                $c.Status = 'VULNERABLE (NOT EXPOSED)'
                $c.Reason += 'Unpatched OS but IIS is not installed. Patch anyway.'
            }
            $c.Reason += "Fix: install the 10 December 2026 out-of-band update $($fx.KB) (cumulative, includes the 8 December fixes), then reboot."
            if ($r.PendingReboot) { $c.Reason += 'A reboot is pending. If the update was just installed, the new build is applied at reboot: restart and run the check again.' }
        }
    }
    $r.CVEs += [pscustomobject]$c
    $oob = $fx

    # ================= CVE-2026-145705 (iis2bleed) =================
    $c = Get-CveTemplate 'CVE-2026-145705' 'iis2bleed (HTTP.sys memory disclosure)'
    $fx = Get-OsFix $T145705
    $c.Installed = $r.Build
    # Exposed only if IIS serves HTTPS with HTTP/2 or HTTP/3 on a port HTTP.sys is actually listening on
    $c.Exposed = [bool]$r.ListeningTlsPorts
    $listenText = if ($r.ListeningTlsPorts) { $r.ListeningTlsPorts } else { 'none' }
    if (-not $r.ListenerCheck) { $listenText += ' (listening sockets not checked)' }
    $leakable = @($r.WebConfigs | Where-Object { $_.ShortName -ne $false -and -not $_.RunAllManaged })
    # The leaked machineKey leads to code execution only if ASP.NET runs in IIS (ViewState / forms tickets)
    $rceCfg   = if ($r.AspNet4Reachable -or $r.AspNet2Reachable) { @($leakable | Where-Object ExplicitMachineKey) } else { @() }
    $impact = if (-not $c.Exposed) { 'none (no IIS HTTPS port with HTTP/2 or HTTP/3 is listening)' }
              elseif ($rceCfg.Count) { 'CODE EXECUTION possible (explicit machineKey in leakable web.config)' }
              elseif ($leakable | Where-Object ConnStrings) { 'web.config leak incl. connection strings' }
              elseif ($leakable.Count) { 'web.config leak' }
              else { 'memory disclosure + DoS (BSOD)' }
    $c.Details = "HTTP/2=$($r.Http2) HTTP/3=$($r.Http3); IIS HTTPS ports listening with HTTP/2-3: $listenText; other HTTP.sys HTTPS ports: $(if ($r.OtherTlsPorts) { $r.OtherTlsPorts } else { 'none' }); leakable web.config=$($leakable.Count), with explicit machineKey=$($rceCfg.Count); impact: $impact"
    if (-not $fx) {
        $c.Status = if ($c.Exposed) { 'NOT LISTED (EXPOSED)' } else { 'NOT LISTED' }
        if ($r.OSBuild -eq 14393) {
            $c.Reason += 'Windows Server 2016 / 10 1607 is not listed by Microsoft. The researchers did not examine it, so it is not cleared. No fix is available.'
        } else {
            $c.Reason += "OS build $($r.OSBuild) is not listed in the advisory. No fix is available for this OS."
        }
        if ($c.Exposed) { $c.Reason += 'IIS serves HTTPS with HTTP/2 or HTTP/3: consider disabling HTTP/2 and HTTP/3 (EnableHttp2Tls=0, EnableHttp3=0, reboot).' }
    } else {
        $c.FixedIn = "$($fx.FixedIn) ($($fx.KB))"
        if ($fx.Patched) {
            $c.Status = 'PATCHED'; $c.Reason += "OS build/KB contains the fix$(if ($fx.KBHit) { " ($($fx.KBHit))" })."
        } else {
            if ($c.Exposed) {
                $c.Status = 'VULNERABLE'
                $c.Reason += "Unpatched HTTP.sys and IIS serves HTTPS with HTTP/2 or HTTP/3 (port $listenText). Impact: $impact."
            } else {
                $c.Status = 'VULNERABLE (NOT EXPOSED)'
                $c.Reason += 'Unpatched HTTP.sys, but IIS does not serve HTTPS with HTTP/2 or HTTP/3 on a listening port (registered bindings can be stale). Patch anyway.'
                if ($r.OtherTlsPorts) { $c.Reason += "Non-IIS HTTP.sys HTTPS port(s) $($r.OtherTlsPorts) listen with HTTP/2-3. Not counted as exposed; the researchers note that any HTTP.sys service that serves files with range support can be affected, so verify that service." }
            }
            $c.Reason += "Fix: install $($fx.KB) (8 December) or the out-of-band update, then reboot. Interim: disable HTTP/2 and HTTP/3."
            if ($r.PendingReboot) { $c.Reason += 'A reboot is pending. If the update was just installed, the new build is applied at reboot: restart and run the check again.' }
        }
    }
    if ($rceCfg.Count -and $c.Exposed) {
        $c.Reason += 'Explicit machineKey in a leakable web.config: if the host was reachable before patching, rotate the machineKey and the secrets in web.config after patching.'
    }
    $r.CVEs += [pscustomobject]$c

    if ($fx -and $fx.Patched -and $oob -and -not $oob.Patched) {
        ($r.CVEs | Where-Object CVE -eq 'CVE-2026-105519').Reason += 'Only the 8 December update is installed: it fixes CVE-2026-145705 but NOT CVE-2026-105519.'
    }

    $r.Overall = ($r.CVEs | Sort-Object @{ Expression = {
        switch ($_.Status) { 'VULNERABLE' { 0 } 'VULNERABLE (NOT EXPOSED)' { 1 } 'NOT LISTED (EXPOSED)' { 2 } 'UNKNOWN' { 2 } 'PATCHED (REBOOT PENDING)' { 4 } 'PATCHED' { 5 } default { 6 } } } } |
        Select-Object -First 1).Status

    # ================= IoC hunt (optional) =================
    if ($DoHunt) {
        $since = (Get-Date).AddDays(-$Days)
        function Add-IoC($Cve, $Type, $Source, $Detail) {
            $d = "$Detail"; if ($d.Length -gt 400) { $d = $d.Substring(0, 400) }
            $r.IoC += [pscustomobject]@{ CVE = $Cve; Type = $Type; Source = $Source; Detail = $d }
        }

        $logRoot = "$env:SystemDrive\inetpub\logs\LogFiles"
        try {
            Import-Module WebAdministration -ErrorAction Stop
            $d = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name directory).Value
            if ($d) { $logRoot = [Environment]::ExpandEnvironmentVariables($d) }
        } catch {}
        $iisLogs = @()
        if (Test-Path $logRoot) { $iisLogs = @(Get-ChildItem $logRoot -Recurse -Include *.log -File | Where-Object LastWriteTime -ge $since) }
        $httperr = "$env:WINDIR\System32\LogFiles\HTTPERR"
        $errLogs = @()
        if (Test-Path $httperr) { $errLogs = @(Get-ChildItem $httperr -Filter *.log -File | Where-Object LastWriteTime -ge $since) }

        # CVE-2026-142748 - CERT-EU hunting leads: %E2%80%A8/%E2%80%A9 (line/paragraph separator),
        # encoded Unicode quotes, cookieless tokens (X(...)), /.../ or \..\ sequences
        $nemesisPattern = '(?i)%E2%80%A[89]|%E2%80%9[CDE]|%E2%80%9[89]|\(X\([^)]*\)\)|\(A\([^)]*\)\)|/\.\.\./|\\\.\.\\|%5C\.\.%5C'
        foreach ($lf in $iisLogs + $errLogs) {
            Select-String -Path $lf.FullName -Pattern $nemesisPattern | Select-Object -First 50 | ForEach-Object {
                Add-IoC 'CVE-2026-142748' 'URL pattern' $_.Path $_.Line
            }
        }

        # CVE-2026-145705 - 404 on an 8.3 short name (e.g. WEB~1.CON) followed by 206 to the same client
        foreach ($lf in $iisLogs) {
            $hdr = Select-String -Path $lf.FullName -Pattern '^#Fields:' | Select-Object -First 1
            if (-not $hdr) { continue }
            $fields = $hdr.Line.Substring(8).Trim() -split '\s+'
            $iIp = [array]::IndexOf($fields, 'c-ip'); $iUri = [array]::IndexOf($fields, 'cs-uri-stem'); $iSt = [array]::IndexOf($fields, 'sc-status')
            if ($iIp -lt 0 -or $iUri -lt 0 -or $iSt -lt 0) { continue }
            $shortHits = @{}
            Select-String -Path $lf.FullName -Pattern '~\d' | ForEach-Object {
                $col = $_.Line -split ' '
                if ($col.Count -gt $iSt -and $col[$iSt] -eq '404' -and $col[$iUri] -match '~\d+\.') { $shortHits[$col[$iIp]] = $col[$iUri] }
            }
            if ($shortHits.Count) {
                $n = 0
                Select-String -Path $lf.FullName -Pattern ' 206 ' | ForEach-Object {
                    $col = $_.Line -split ' '
                    if ($n -lt 20 -and $col.Count -gt $iSt -and $col[$iSt] -eq '206' -and $shortHits.ContainsKey($col[$iIp])) {
                        Add-IoC 'CVE-2026-145705' 'ShortName 404 -> 206' $lf.FullName "client $($col[$iIp]): 404 on $($shortHits[$col[$iIp]]), then 206 on $($col[$iUri])"
                        $n++
                    }
                }
            }
        }

        # CVE-2026-145705 - over-read can crash the host (bugcheck 0x3B / 0x12E)
        try {
            Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = $since } -ErrorAction Stop |
                Where-Object { $_.Message -match '0x0000003b|0x0000012e' } | Select-Object -First 10 | ForEach-Object {
                    Add-IoC 'CVE-2026-145705' 'BugCheck' "System log $($_.TimeCreated)" $_.Message
                }
        } catch {}

        # Microsoft Defender detections named in the CVE-2026-105519 guidance and generic web shell detections
        try {
            $names = @{}
            Get-MpThreat -ErrorAction Stop | ForEach-Object { $names["$($_.ThreatID)"] = $_.ThreatName }
            Get-MpThreatDetection -ErrorAction Stop | Where-Object InitialDetectionTime -ge $since | ForEach-Object {
                $tn = $names["$($_.ThreatID)"]
                if ($tn -match '(?i)IISMemLeak|WebShell|Backdoor:.*(ASP|IIS)|Exploit:.*(IIS|ASP)') {
                    $cve = if ($tn -match '(?i)IISMemLeak') { 'CVE-2026-105519' } else { 'Generic' }
                    Add-IoC $cve 'Defender' "$($_.InitialDetectionTime)" "$tn $(@($_.Resources) -join ', ')"
                }
            }
        } catch {}

        # Suspicious child processes of w3wp.exe (point-in-time)
        $procs = Get-CimInstance Win32_Process
        $w3 = $procs | Where-Object Name -eq 'w3wp.exe' | Select-Object -ExpandProperty ProcessId
        $susp = 'cmd.exe','powershell.exe','pwsh.exe','whoami.exe','net.exe','net1.exe','certutil.exe','rundll32.exe','regsvr32.exe','mshta.exe','bitsadmin.exe','wscript.exe','cscript.exe','csc.exe'
        $procs | Where-Object { $_.ParentProcessId -in $w3 -and $_.Name -in $susp } | ForEach-Object {
            Add-IoC 'Generic' 'w3wp-child' "PID $($_.ProcessId)" $_.CommandLine
        }

        # .aspx/.ashx/.asmx/.config written to the web roots in the last N days (possible web shell)
        $huntRoots = @($uniqueRoots)
        $defRoot = "$env:SystemDrive\inetpub\wwwroot"
        if (-not ($huntRoots | Where-Object { ($_ -replace '/', '\').TrimEnd('\') -ieq ($defRoot -replace '/', '\') })) { $huntRoots += $defRoot }
        foreach ($root in $huntRoots) {
            if (Test-Path $root) {
                Get-ChildItem $root -Recurse -Include *.aspx,*.ashx,*.asmx,*.asax,*.config -File |
                    Where-Object { $_.LastWriteTime -ge $since -or $_.CreationTime -ge $since } | Select-Object -First 50 | ForEach-Object {
                        Add-IoC 'Generic' 'RecentWebFile' $_.FullName "Modified $($_.LastWriteTime)"
                    }
            }
        }
        # Recently generated sources in Temporary ASP.NET Files
        foreach ($fw in 'Framework','Framework64') {
            $tmp = "$env:WINDIR\Microsoft.NET\$fw\v4.0.30319\Temporary ASP.NET Files"
            if (Test-Path $tmp) {
                Get-ChildItem $tmp -Recurse -Include *.cs,*.vb -File | Where-Object CreationTime -ge $since |
                    Select-String -Pattern '(?i)Process\.Start|cmd\.exe|powershell' -List | ForEach-Object {
                        Add-IoC 'CVE-2026-142748' 'TempAspNetSource' $_.Path $_.Line.Trim()
                    }
            }
        }
    }

    [pscustomobject]$r
}

# --- Run ---
if ($ComputerListFile) {
    if (-not (Test-Path $ComputerListFile)) { Write-Output "Computer list file not found: '$ComputerListFile'"; exit 2 }
    $listed = if ($ComputerListFile -match '\.csv$') {
        $csvRows = @(Import-Csv $ComputerListFile)
        $col = @('ComputerName', 'Host', 'HostName', 'DNSHostName', 'Name', 'Server') | Where-Object { $csvRows.Count -and $csvRows[0].PSObject.Properties[$_] } | Select-Object -First 1
        if (-not $col -and $csvRows.Count) { $col = @($csvRows[0].PSObject.Properties.Name)[0] }
        $csvRows | ForEach-Object { "$($_.$col)".Trim() }
    } else {
        # One host per line; empty lines and lines starting with # or ; are ignored, anything after the first space/comma is ignored
        Get-Content $ComputerListFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^[#;]' } | ForEach-Object { ($_ -split '[\s,;]+')[0] }
    }
    $ComputerName = @($ComputerName) + @($listed) | Where-Object { $_ }
    if (-not $ComputerName) { Write-Output "No host names found in '$ComputerListFile'"; exit 2 }
}
$WriteReport = $PSBoundParameters.ContainsKey('ReportPath') -or [bool]$ComputerListFile

if ($ComputerName) {
    $ComputerName = @($ComputerName | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ } | Select-Object -Unique)
    $remoteErrors = @()
    try {
        $results = @(Invoke-Command -ComputerName $ComputerName -ScriptBlock $CheckBlock -ArgumentList $Hunt.IsPresent, $LogDays `
            -ThrottleLimit $ThrottleLimit -ErrorAction SilentlyContinue -ErrorVariable remoteErrors)
    } catch {
        $results = @()
        $remoteErrors = @($_)
    }
    $scanned = @($results | ForEach-Object { $_.PSComputerName; $_.Host })
    foreach ($cn in $ComputerName) {
        if ($scanned -notcontains $cn -and $scanned -notcontains $cn.Split('.')[0]) {
            $err = $remoteErrors | Where-Object { "$($_.TargetObject)" -eq $cn -or "$($_.OriginInfo.PSComputerName)" -eq $cn } | Select-Object -First 1
            if (-not $err -and @($remoteErrors).Count -eq 1) { $err = $remoteErrors[0] }
            $msg = if ($err) { $err.Exception.Message } else { 'Remote scan failed (WinRM/credentials/firewall).' }
            $ip = try { (@([System.Net.Dns]::GetHostAddresses($cn) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object { "$_" }) | Select-Object -Unique) -join ', ' } catch { '' }
            $results += [pscustomobject]@{
                Host = $cn; IPAddress = $ip; OS = $null; Build = $null; IISInstalled = $null; IISRunning = $null; ASPNETEnabled = $null; AspNet4Reachable = $null; AspNet2Reachable = $null; AppPoolRuntimes = $null; ListenerCheck = $null; ListeningTlsPorts = $null; OtherTlsPorts = $null; NetFx4Product = $null; NetFx4Release = $null
                NetFx35Present = $null; Http2 = $null; Http3 = $null; IISHttpsBindings = $null; HttpSysSslBindings = $null
                Components = @(); WebConfigs = @(); PendingReboot = $null; IoC = @(); Overall = 'UNREACHABLE'
                CVEs = @($CveIds | ForEach-Object { [pscustomobject]@{ CVE = $_; Name = $CveNames[$_]; Status = 'UNREACHABLE'; Exposed = $null; Installed = $null; FixedIn = $null; Details = $null; Reason = @($msg) } })
            }
        }
    }
} else {
    $results = @(& $CheckBlock $Hunt.IsPresent $LogDays)
}

$scanTime = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$flat = foreach ($res in $results) {
    foreach ($c in $res.CVEs) {
        $ioc = @($res.IoC | Where-Object { $_.CVE -eq $c.CVE -or $_.CVE -eq 'Generic' })
        [pscustomobject][ordered]@{
            ScanTime      = $scanTime
            Host          = $res.Host
            IPAddress     = $res.IPAddress
            Overall       = $res.Overall
            OS            = $res.OS
            Build         = $res.Build
            CVE           = $c.CVE
            Name          = $c.Name
            Status        = $c.Status
            Exposed       = $c.Exposed
            Installed     = $c.Installed
            FixedIn       = $c.FixedIn
            Details       = $c.Details
            PendingReboot = $res.PendingReboot
            IoCCount      = $ioc.Count
            HostIoCCount  = @($res.IoC).Count
            IoC           = ($ioc | Select-Object -First 5 | ForEach-Object { "[$($_.Type)] $($_.Source)" }) -join '; '
            Reason        = $c.Reason -join ' '
        }
    }
}

if ($OutputPath) {
    foreach ($h in ($flat | Group-Object Host)) {
        try {
            if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop | Out-Null }
            $csv = @{ Path = (Join-Path $OutputPath "$($h.Name).csv"); Encoding = 'UTF8'; Force = $true; ErrorAction = 'Stop' }
            if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }
            $h.Group | Export-Csv @csv
        } catch {
            Write-Warning "Could not write result to '$OutputPath': $($_.Exception.Message)"
        }
    }
}

function Get-HostLabel($res) { if ($res.IPAddress) { "$($res.Host) ($($res.IPAddress))" } else { "$($res.Host)" } }

function Get-StatusColor([string]$s) {
    switch -Wildcard ($s) { 'VULNERABLE (NOT*' { 'Yellow' } 'VULNERABLE*' { 'Red' } 'NOT LISTED (EXPOSED)' { 'Red' } '*REBOOT*' { 'Yellow' } 'PATCHED' { 'Green' } 'NOT AFFECTED' { 'Green' } 'NOT LISTED' { 'Gray' } default { 'Yellow' } }
}

if ($WriteReport -and @($results).Count -gt 1 -and -not $Json -and -not $OverallOnly) { $Summary = [switch]$true }

if ($OverallOnly) {
    # Only the OVERALL block: one OVERALL line per host, then one line per CVE
    foreach ($res in $results) {
        Write-Output ("OVERALL [{0}] : {1}" -f (Get-HostLabel $res), $res.Overall)
        foreach ($c in $res.CVEs) { Write-Output ("  {0,-16} {1,-40} : {2}" -f $c.CVE, $c.Name, $c.Status) }
    }
} elseif ($Summary) {
    # Single line per host, suitable for deployment tool output / log columns
    foreach ($res in $results) {
        $parts = $res.CVEs | ForEach-Object { "$($_.CVE)=$($_.Status)" }
        Write-Output ("IIS-2026-12 | {0} | OVERALL={1} | {2} | Build={3} | IoC={4}" -f (Get-HostLabel $res), $res.Overall, ($parts -join ' | '), $res.Build, @($res.IoC).Count)
    }
} elseif ($Json) {
    $results | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName | ConvertTo-Json -Depth 6
} else {
    foreach ($res in $results) {
        Write-Host ''
        Write-Host '=== IIS December 2026 CVE check ===' -ForegroundColor Cyan
        Write-Host ("Host          : {0}" -f (Get-HostLabel $res))
        Write-Host ("OS            : {0} (build {1})" -f $res.OS, $res.Build)
        Write-Host ("IIS / ASP.NET : installed={0} running={1} / reachable 4.x={2} 3.5={3} (app pool CLR: {4})" -f $res.IISInstalled, $res.IISRunning, $res.AspNet4Reachable, $res.AspNet2Reachable, $res.AppPoolRuntimes)
        Write-Host ("NET 4.x / 3.5 : {0} (Release {1}) / {2}" -f $res.NetFx4Product, $res.NetFx4Release, $res.NetFx35Present)
        $lt = if ($res.ListeningTlsPorts) { $res.ListeningTlsPorts } else { 'none' }; if (-not $res.ListenerCheck) { $lt += ' (not checked)' }
        $ot = if ($res.OtherTlsPorts) { $res.OtherTlsPorts } else { 'none' }
        Write-Host ("HTTP/2 / 3    : {0} / {1}   IIS HTTPS listening: {2}   other HTTP.sys HTTPS: {3}" -f $res.Http2, $res.Http3, $lt, $ot)
        Write-Host ("web.config    : {0} scanned" -f @($res.WebConfigs).Count)
        Write-Host ("Reboot pend.  : {0}" -f $res.PendingReboot)

        $res.CVEs | Format-Table CVE, Name, Status, Installed, FixedIn -AutoSize | Out-String -Width 300 | Write-Host

        foreach ($c in $res.CVEs) {
            Write-Host ("[{0}] {1}: " -f $c.CVE, $c.Name) -NoNewline
            Write-Host $c.Status -ForegroundColor (Get-StatusColor $c.Status)
            if ($c.Details) { Write-Host "  Details: $($c.Details)" }
            $c.Reason | ForEach-Object { Write-Host "  - $_" }
        }

        if (@($res.Components).Count) {
            Write-Host "`n.NET Framework components (CVE-2026-142748):"
            $res.Components | Format-Table Family, Version, FixedIn, State, File -AutoSize | Out-String -Width 300 | Write-Host
        }
        $wcShow = @($res.WebConfigs | Where-Object { $_.FormsAuth -or $_.AuthzDeny -or $_.ExplicitMachineKey -or $_.ConnStrings })
        if ($wcShow.Count) {
            Write-Host 'Relevant web.config files (CVE-2026-105519 / CVE-2026-145705):'
            $wcShow | Format-Table @{ n = 'Forms'; e = { $_.FormsAuth } }, @{ n = 'AuthzDeny'; e = { $_.AuthzDeny } }, @{ n = 'MachineKey'; e = { $_.ExplicitMachineKey } },
                @{ n = 'ConnStr'; e = { $_.ConnStrings } }, @{ n = 'ShortName'; e = { if ($null -eq $_.ShortName) { '?' } else { $_.ShortName } } },
                @{ n = 'RunAllManaged'; e = { $_.RunAllManaged } }, Path -AutoSize | Out-String -Width 300 | Write-Host
        }

        Write-Host ("OVERALL       : {0}" -f $res.Overall) -ForegroundColor (Get-StatusColor $res.Overall)
        foreach ($c in $res.CVEs) {
            Write-Host ("  {0,-16} {1,-40} : " -f $c.CVE, $c.Name) -NoNewline
            Write-Host $c.Status -ForegroundColor (Get-StatusColor $c.Status)
        }
        $vulnList = @($res.CVEs | Where-Object { $_.Status -like 'VULNERABLE*' -or $_.Status -eq 'NOT LISTED (EXPOSED)' } | ForEach-Object {
            $x = $_; switch ($x.Status) { 'VULNERABLE' { $x.CVE } 'VULNERABLE (NOT EXPOSED)' { "$($x.CVE) (not exposed)" } default { "$($x.CVE) (no fix, exposed)" } }
        })
        if ($vulnList.Count) { Write-Host ("  Vulnerable    : {0}" -f ($vulnList -join ', ')) -ForegroundColor (Get-StatusColor $res.Overall) }
        else { Write-Host '  Vulnerable    : none' -ForegroundColor Green }
        if ($Hunt) {
            if (@($res.IoC).Count) {
                Write-Host ("IoC           : {0} suspicious record(s) (may be false positives, review manually)" -f @($res.IoC).Count) -ForegroundColor Red
                $res.IoC | Format-Table CVE, Type, Source, Detail -AutoSize -Wrap | Out-String -Width 300 | Write-Host
            } else {
                Write-Host 'IoC           : None found' -ForegroundColor Green
            }
        }
    }
}

if ($WriteReport) {
    if (@($results).Count -gt 1 -and -not $Json -and -not $OverallOnly) { Show-FleetSummary $flat }
    $out = Write-IISReport $flat $ReportPath
    if ($out -and -not $Json -and -not $OverallOnly) { Write-Host "Report written: $out" -ForegroundColor Green }
}

$allCve = @($results | ForEach-Object { $_.CVEs })
$anyIoC = @($results | Where-Object { @($_.IoC).Count -gt 0 }).Count -gt 0
if ($DetailedExitCodes) {
    if ($anyIoC) { exit 20 }
    if ($allCve | Where-Object { $_.Status -eq 'VULNERABLE' }) { exit 10 }
    if ($allCve | Where-Object { $_.Status -eq 'VULNERABLE (NOT EXPOSED)' }) { exit 11 }
    if ($allCve | Where-Object { $_.Status -in 'UNKNOWN', 'NOT LISTED (EXPOSED)' }) { exit 13 }
    if ($allCve | Where-Object { $_.Status -eq 'UNREACHABLE' }) { exit 14 }
    if ($allCve | Where-Object { $_.Status -eq 'PATCHED (REBOOT PENDING)' }) { exit 12 }
    exit 0
}
if ($anyIoC) { exit 3 }
if ($allCve | Where-Object { $_.Status -like 'VULNERABLE*' }) { exit 1 }
if ($allCve | Where-Object { $_.Status -in 'UNKNOWN', 'NOT LISTED (EXPOSED)', 'UNREACHABLE' }) { exit 2 }
exit 0
