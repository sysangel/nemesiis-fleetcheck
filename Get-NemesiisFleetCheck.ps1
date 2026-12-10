# Get-NemesiisFleetCheck.ps1
# Datto RMM component script. Run as SYSTEM on any Windows server.
# CVE-2026-142748 (NemesIIS) check: is ASP.NET exposed through IIS, is the fixed
# .NET build on disk and loaded, and are there signs of an attack since SinceDate.
# Changes nothing, unless UdfNumber is set: then it writes one summary line to that UDF.
# All output is plain ASCII on stdout. Nothing is written to disk.
#
# Component variables:
#   SinceDate | String | 2026-12-08 | Look for signs of attack on or after this date (yyyy-MM-dd)
#   UdfNumber | String | 20 | Datto UDF (1-30) for the one-line verdict. Blank writes nothing
#
# Exit code 1 (job shows failed) when the server needs action: exposed and not
# fixed, workers still running old code, or an indicator found. Otherwise 0.
#
# Interactive equivalent:  $env:SinceDate='2026-12-08'; .\Get-NemesiisFleetCheck.ps1

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

# --- inputs ---------------------------------------------------------------
$Since = [datetime]'2026-12-08'
if ($env:SinceDate -match '^\d{4}-\d{2}-\d{2}$') {
    try { $Since = [datetime]::ParseExact($env:SinceDate, 'yyyy-MM-dd', $null) } catch { $Since = [datetime]'2026-12-08' }
}
$UdfNumber = ''
if ($env:UdfNumber -match '^\d{1,2}$' -and [int]$env:UdfNumber -ge 1 -and [int]$env:UdfNumber -le 30) { $UdfNumber = $env:UdfNumber.Trim() }
$SinceUtc = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')

# --- ASCII stdout helpers (Datto standard; do not edit) -------------------
$script:W             = 98
$script:Findings      = New-Object System.Collections.Generic.List[string]
$script:SectionErrors = 0
$script:Result        = [ordered]@{}

function Write-Banner {
    param([string] $Task)
    $line = '=' * $script:W
    Write-Output $line
    Write-Output ("  {0}" -f $Task)
    Write-Output ("  Host: {0}   Time: {1}   Running as: {2}" -f $env:COMPUTERNAME,
        (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    Write-Output $line
}
function Write-Section {
    param([string] $Title)
    Write-Output ''
    Write-Output ("--- {0} {1}" -f $Title, ('-' * [Math]::Max(3, $script:W - 5 - $Title.Length)))
}
function Write-Step {
    # Status: OK | WARN | FAIL | SKIP | INFO.  WARN and FAIL are collected into the summary.
    param([string] $Status, [string] $Text)
    $tag = switch ($Status) {
        'OK'   { '[ OK ]' }
        'WARN' { '[WARN]' }
        'FAIL' { '[FAIL]' }
        'SKIP' { '[SKIP]' }
        default { '[INFO]' }
    }
    $parts = Format-Wrapped -Text $Text -Width ($script:W - 7)
    Write-Output ("{0} {1}" -f $tag, $parts[0])
    for ($i = 1; $i -lt $parts.Count; $i++) { Write-Output ("       {0}" -f $parts[$i]) }
    if ($Status -eq 'WARN' -or $Status -eq 'FAIL') { $script:Findings.Add(("{0} {1}" -f $tag, $Text)) }
}
function Format-Wrapped {
    # Greedy word wrap; tokens longer than a line (paths) are hard-broken.
    param([string] $Text, [int] $Width)
    $lines = New-Object System.Collections.Generic.List[string]
    $cur = ''
    foreach ($word in ($Text -split ' ')) {
        while ($word.Length -gt $Width) {
            if ($cur) { $lines.Add($cur); $cur = '' }
            $lines.Add($word.Substring(0, $Width)); $word = $word.Substring($Width)
        }
        if (-not $cur) { $cur = $word }
        elseif (($cur.Length + 1 + $word.Length) -le $Width) { $cur = $cur + ' ' + $word }
        else { $lines.Add($cur); $cur = $word }
    }
    if ($cur -or $lines.Count -eq 0) { $lines.Add($cur) }
    return ,$lines
}
function Write-Detail {
    param([string] $Text)
    foreach ($l in (Format-Wrapped -Text $Text -Width ($script:W - 7))) { Write-Output ("       {0}" -f $l) }
}
function Write-Table {
    param($Data, [string[]] $Property)
    $Data = @($Data)   # a generic List makes '$null -eq $Data' throw; normalise to an array first
    if ($Data.Count -eq 0) { Write-Detail '(none)'; return }
    $text = if ($Property) { $Data | Format-Table -Property $Property -AutoSize -Wrap | Out-String -Width ($script:W - 7) }
            else           { $Data | Format-Table -AutoSize -Wrap | Out-String -Width ($script:W - 7) }
    foreach ($l in ($text -split "`r?`n")) { if ($l.Trim()) { Write-Detail $l.TrimEnd() } }
}
function Invoke-Section {
    param([string] $Title, [scriptblock] $Body)
    Write-Section $Title
    try { & $Body }
    catch {
        $script:SectionErrors++
        Write-Step FAIL ("Section '{0}' aborted: {1}" -f $Title, (($_.Exception.Message -replace '\s+', ' ').Trim()))
    }
}
function Write-Summary {
    Write-Output ''
    Write-Output ('=' * $script:W)
    Write-Output '  SUMMARY'
    Write-Output ('=' * $script:W)
    if ($script:Findings.Count -eq 0) { Write-Output '  No findings flagged.' }
    else {
        Write-Output ("  Findings ({0}):" -f $script:Findings.Count)
        $i = 0
        foreach ($f in $script:Findings) {
            $i++
            $parts = Format-Wrapped -Text $f -Width ($script:W - 6)
            Write-Output ("  {0,2}. {1}" -f $i, $parts[0])
            for ($j = 1; $j -lt $parts.Count; $j++) { Write-Output ("      {0}" -f $parts[$j]) }
        }
    }
    Write-Output ("  Sections that errored: {0}" -f $script:SectionErrors)
    Write-Output ''
    Write-Output '<-Start Result->'
    Write-Output ("Host={0}" -f $env:COMPUTERNAME)
    Write-Output ("Findings={0}" -f $script:Findings.Count)
    Write-Output ("SectionErrors={0}" -f $script:SectionErrors)
    foreach ($k in $script:Result.Keys) { Write-Output ("{0}={1}" -f $k, $script:Result[$k]) }
    Write-Output '<-End Result->'
}

# --- shared state and small helpers -----------------------------------------
$script:Exposure    = 'UNKNOWN'   # NONE | IIS-NOASPNET | ASPNET | UNKNOWN
$script:Patch       = 'UNKNOWN'   # FIXED | NOTFIXED | NOFIX-OS | UNKNOWN
$script:StaleWorker = $false
$script:RebootPend  = $false
$script:Indicators  = 0           # strong signs only; these change the verdict
$script:Limits      = New-Object System.Collections.ArrayList   # checks that could not run
$script:Cfg         = $null       # applicationHost.config as XML
$script:V2Pools     = 0
$script:Fixed4      = $null
$script:Fixed2      = $null
$script:OsBuild     = 0
$script:BootUtc     = $null
$script:BootText    = ''

function Get-FileVer {
    param([string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $vi = (Get-Item -LiteralPath $Path).VersionInfo
        return New-Object Version($vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
    } catch { return $null }
}
function Add-Limit { param([string] $Text) [void]$script:Limits.Add($Text) }
function Get-Short { param([string] $Text, [int] $Max) if ($Text.Length -le $Max) { return $Text } return ($Text.Substring(0, $Max) + '...') }

# ===========================================================================
Write-Banner 'CVE-2026-142748 (NemesIIS) exposure, patch and attack-sign check (read-only)'
Write-Step INFO ("Inputs: SinceDate={0}  UdfNumber={1}" -f $Since.ToString('yyyy-MM-dd'), $(if ($UdfNumber) { $UdfNumber } else { '(none, no UDF write)' }))

Invoke-Section 'HOST' {
    $os = Get-CimInstance Win32_OperatingSystem
    $script:OsBuild = [int]$os.BuildNumber
    $boot = $(try { $os.LastBootUpTime } catch { $null })
    Write-Step INFO ("{0}, build {1}" -f $os.Caption, $os.BuildNumber)
    if ($boot) {
        Write-Step INFO ("Last boot: {0}" -f $boot.ToString('yyyy-MM-dd HH:mm'))
        $script:Result['LastBoot'] = $boot.ToString('yyyy-MM-dd HH:mm')
        $script:BootUtc  = $boot.ToUniversalTime()
        $script:BootText = $boot.ToString('yyyy-MM-dd HH:mm')
    }
    $script:Result['OsBuild'] = $os.BuildNumber
    $script:RebootPend = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                         (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($script:RebootPend) { Write-Step INFO 'Windows reports a restart is pending.' } else { Write-Step INFO 'No restart pending.' }
}

Invoke-Section 'EXPOSURE: IIS AND ASP.NET' {
    $svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    if (-not $svc) {
        $script:Exposure = 'NONE'
        Write-Step OK 'IIS (W3SVC) is not installed. This flaw is reached only through IIS.'
        return
    }
    Write-Step INFO ("IIS (W3SVC): {0}, start type {1}" -f $svc.Status, $svc.StartType)

    $ahc = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $ahc)) { $ahc = Join-Path $env:windir 'sysnative\inetsrv\config\applicationHost.config' }
    if (-not (Test-Path -LiteralPath $ahc)) {
        Write-Step WARN 'IIS is installed but applicationHost.config could not be read. Treating ASP.NET as present.'
        $script:Exposure = 'ASPNET'; Add-Limit 'IIS config unreadable'
        return
    }
    $script:Cfg = [xml](Get-Content -LiteralPath $ahc -Raw)

    $isapi = @($script:Cfg.SelectNodes('//isapiCgiRestriction/add') | Where-Object { $_.path -match '(?i)aspnet_isapi\.dll' -and $_.allowed -eq 'true' })
    $hand  = @($script:Cfg.SelectNodes('//handlers/add') | Where-Object { $_.type -match '^System\.Web\.' -or $_.scriptProcessor -match '(?i)aspnet_isapi\.dll' })
    if ($isapi.Count -gt 0 -or $hand.Count -gt 0) {
        $script:Exposure = 'ASPNET'
        Write-Step INFO ("ASP.NET is registered with IIS ({0} allowed ISAPI entries, {1} handlers). The server is in scope." -f $isapi.Count, $hand.Count)
    } else {
        $script:Exposure = 'IIS-NOASPNET'
        Write-Step OK 'IIS is installed but ASP.NET is not registered with it (no ASP.NET handlers or ISAPI entries). Not exposed.'
    }

    $siteRows = New-Object System.Collections.ArrayList
    $ports = @{}
    foreach ($s in @($script:Cfg.SelectNodes('//sites/site'))) {
        $bind = New-Object System.Collections.ArrayList
        foreach ($b in @($s.SelectNodes('bindings/binding'))) {
            $info = [string]$b.GetAttribute('bindingInformation'); $proto = [string]$b.GetAttribute('protocol')
            [void]$bind.Add(("{0} {1}" -f $proto, $info))
            if ($proto -match '^https?$') { $part = $info -split ':'; if ($part.Count -ge 2 -and $part[1]) { $ports[$part[1]] = 1 } }
        }
        $root = $s.SelectSingleNode("application[@path='/']/virtualDirectory[@path='/']")
        $rootPath = ''; if ($root) { $rootPath = [string]$root.GetAttribute('physicalPath') }
        [void]$siteRows.Add([pscustomobject]@{ Site = (Get-Short ([string]$s.GetAttribute('name')) 18); Bindings = (Get-Short ($bind -join ', ') 38); Path = (Get-Short $rootPath 24) })
    }
    $portList = (@($ports.Keys | Sort-Object { [int]$_ })) -join ','
    Write-Step INFO ("Sites: {0}. HTTP and HTTPS ports bound: {1}" -f $siteRows.Count, $(if ($portList) { $portList } else { 'none' }))
    if ($siteRows.Count -gt 0) { Write-Table ($siteRows | Select-Object -First 45) -Property Site, Bindings, Path }
    if ($siteRows.Count -gt 45) { Write-Detail ("{0} more site(s) not shown." -f ($siteRows.Count - 45)) }
    Write-Detail 'A binding shows what IIS listens on. It does not show whether the firewall lets the internet in. See the client address count in the log section.'
    $script:Result['Sites'] = $siteRows.Count
    $script:Result['Ports'] = $(if ($portList) { $portList } else { 'none' })

    $defRt = 'v4.0'
    $defNode = $script:Cfg.SelectSingleNode('//applicationPools/applicationPoolDefaults')
    if ($defNode -and $defNode.managedRuntimeVersion) { $defRt = $defNode.managedRuntimeVersion }
    $pools = New-Object System.Collections.ArrayList
    foreach ($p in @($script:Cfg.SelectNodes('//applicationPools/add'))) {
        $rt = $p.managedRuntimeVersion; if ($null -eq $rt) { $rt = $defRt }
        $idType = 'ApplicationPoolIdentity'; $user = ''
        if ($p.processModel) {
            if ($p.processModel.identityType) { $idType = $p.processModel.identityType }
            if ($p.processModel.userName)     { $user = $p.processModel.userName }
        }
        [void]$pools.Add([pscustomobject]@{ Pool = $p.name; Runtime = $(if ($rt) { $rt } else { 'none' }); Identity = $idType; User = $user })
    }
    $script:V2Pools = @($pools | Where-Object { $_.Runtime -eq 'v2.0' }).Count
    $named = @($pools | Where-Object { $_.Identity -eq 'SpecificUser' -or $_.Identity -eq 'LocalSystem' })
    Write-Step INFO ("App pools: {0} total, {1} on .NET 2.0/3.5, {2} running as a named account or LocalSystem" -f $pools.Count, $script:V2Pools, $named.Count)
    $script:Result['PoolsNamedAccount'] = $named.Count
    if ($named.Count -gt 0) {
        Write-Detail 'Code injected through this flaw runs as the pool account. These pools carry more than the default rights:'
        Write-Table ($named | Select-Object -First 25) -Property Pool, Runtime, Identity, User
        $admin = @($named | Where-Object { $_.Identity -eq 'LocalSystem' -or $_.User -match '(?i)(^|\\)administrator$' })
        if ($admin.Count -gt 0 -and $script:Exposure -eq 'ASPNET') {
            Write-Step WARN ("{0} app pool(s) run as Administrator or LocalSystem. An attack on those sites gets that account. Move them to a low-privilege account." -f $admin.Count)
        }
    }
}

Invoke-Section 'PATCH: FIXED .NET BUILD ON DISK AND IN MEMORY' {
    $rel = 0
    $ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    if ($ndp -and $ndp.Release) { $rel = [int]$ndp.Release }
    $branch = 'unknown'
    if     ($rel -ge 533320) { $branch = '4.8.1';       $script:Fixed4 = [version]'4.8.9366.0' }
    elseif ($rel -ge 528040) { $branch = '4.8';         $script:Fixed4 = [version]'4.8.4813.0' }
    elseif ($rel -ge 394802) { $branch = '4.6.2-4.7.2'; $script:Fixed4 = [version]'4.7.4152.0' }
    elseif ($rel -gt 0)      { $branch = 'older than 4.6.2' }
    Write-Step INFO (".NET Framework 4.x: {0} (release {1})" -f $branch, $rel)

    $fw = Join-Path $env:windir 'Microsoft.NET\Framework64'
    if (-not (Test-Path -LiteralPath $fw)) { $fw = Join-Path $env:windir 'Microsoft.NET\Framework' }
    $sw4 = Get-FileVer (Join-Path $fw 'v4.0.30319\System.Web.dll')
    $sw2 = Get-FileVer (Join-Path $fw 'v2.0.50727\System.Web.dll')
    $script:Result['SystemWeb4'] = $(if ($sw4) { $sw4.ToString() } else { 'none' })
    $script:Result['SystemWeb2'] = $(if ($sw2) { $sw2.ToString() } else { 'none' })

    $state4 = 'UNKNOWN'
    if (-not $sw4) { Write-Step INFO 'System.Web.dll for .NET 4.x not found.'; $state4 = 'ABSENT' }
    elseif (-not $script:Fixed4) { Write-Step WARN ("System.Web.dll is {0} but this .NET branch has no known fixed build. Check by hand." -f $sw4) }
    elseif ($sw4 -ge $script:Fixed4) { Write-Step OK ("System.Web.dll (.NET 4.x) is {0}. Fixed build is {1} or later." -f $sw4, $script:Fixed4); $state4 = 'FIXED' }
    elseif ($script:Exposure -eq 'NONE' -or $script:Exposure -eq 'IIS-NOASPNET') { Write-Step INFO ("System.Web.dll (.NET 4.x) is {0}, below the fixed build {1}. This server does not serve ASP.NET, so the flaw is not reachable. Normal patching will bring it up." -f $sw4, $script:Fixed4); $state4 = 'NOTFIXED' }
    else { Write-Step WARN ("System.Web.dll (.NET 4.x) is {0}. Fixed build is {1}. NOT FIXED." -f $sw4, $script:Fixed4); $state4 = 'NOTFIXED' }

    # .NET 3.5 matters only when a pool runs on it. Fixed build depends on the OS.
    $state2 = 'NA'
    if ($sw2) {
        if     ($script:OsBuild -eq 14393) { $script:Fixed2 = [version]'2.0.50727.8990' }
        elseif ($script:OsBuild -eq 17763) { $script:Fixed2 = [version]'2.0.50727.9077' }
        elseif ($script:OsBuild -ge 20348) { $script:Fixed2 = [version]'2.0.50727.9192' }
        if (-not $script:Fixed2) { Write-Step INFO ("System.Web.dll (.NET 3.5) is {0}. No fixed build known for this OS build." -f $sw2) }
        elseif ($sw2 -ge $script:Fixed2) { Write-Step OK ("System.Web.dll (.NET 3.5) is {0}. Fixed build is {1} or later." -f $sw2, $script:Fixed2); $state2 = 'FIXED' }
        elseif ($script:V2Pools -gt 0) { Write-Step WARN ("System.Web.dll (.NET 3.5) is {0}, fixed build is {1}, and {2} app pool(s) run on it. NOT FIXED." -f $sw2, $script:Fixed2, $script:V2Pools); $state2 = 'NOTFIXED' }
        else { Write-Step INFO ("System.Web.dll (.NET 3.5) is {0}, below the fixed build {1}. No app pool uses .NET 2.0/3.5, so it is not reachable." -f $sw2, $script:Fixed2) }
    }

    if ($script:OsBuild -gt 0 -and $script:OsBuild -lt 14393) {
        $script:Patch = 'NOFIX-OS'
        Write-Step WARN 'This Windows version is out of support and has no fix for this flaw. Take ASP.NET sites off the internet or replace the server.'
    }
    elseif ($state4 -eq 'NOTFIXED' -or $state2 -eq 'NOTFIXED') { $script:Patch = 'NOTFIXED' }
    elseif ($state4 -eq 'FIXED') { $script:Patch = 'FIXED' }
    else { $script:Patch = 'UNKNOWN' }

    # A worker started before the files were replaced still runs the old code.
    $workers = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)
    $stale = 0; $unread = 0
    foreach ($proc in $workers) {
        try {
            $mod = $proc.Modules | Where-Object { $_.ModuleName -ieq 'System.Web.dll' -or $_.ModuleName -ieq 'System.Web.ni.dll' } | Select-Object -First 1
            if (-not $mod) { continue }
            $mv = New-Object Version($mod.FileVersionInfo.FileMajorPart, $mod.FileVersionInfo.FileMinorPart, $mod.FileVersionInfo.FileBuildPart, $mod.FileVersionInfo.FilePrivatePart)
            $need = $script:Fixed4; if ($mv.Major -eq 2) { $need = $script:Fixed2 }
            if ($need -and $mv -lt $need) { $stale++; Write-Detail ("w3wp PID {0} has System.Web {1} loaded" -f $proc.Id, $mv) }
        } catch { $unread++ }
    }
    Write-Step INFO ("IIS worker processes running: {0}" -f $workers.Count)
    if ($stale -gt 0) {
        $script:StaleWorker = $true
        Write-Step WARN ("{0} worker process(es) still have the old System.Web loaded. Restart the server or recycle the pools." -f $stale)
    }
    if ($unread -gt 0) { Write-Detail ("{0} worker(s) could not be inspected." -f $unread) }

    $known = 'KB5137295', 'KB5134786', 'KB5137289', 'KB5137290', 'KB5139772', 'KB5137287', 'KB5137284', 'KB5139776', 'KB5137282'
    $hot = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $known -contains $_.HotFixID } | ForEach-Object { $_.HotFixID })
    if ($hot.Count -gt 0) { Write-Step INFO ("December 8 fix packages listed as installed: {0}" -f ($hot -join ', ')) }
    else { Write-Step INFO 'No December 8 fix package is listed by Get-HotFix. The file version above decides the result.' }
    if ($script:Patch -eq 'NOTFIXED' -and ($hot.Count -gt 0 -or $script:RebootPend)) {
        Write-Step WARN 'A fix package or a pending restart is present but the fixed files are not in place. The fix is likely waiting on a restart.'
    }
}

Invoke-Section 'ATTACK SIGNS: DROPPED FILES' {
    $hits = @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'Temp') -Filter 'KB*.tmp' -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since })
    foreach ($f in $hits) { $script:Indicators++; Write-Step WARN ("Marker file {0}, written {1}. Attackers wrote command output to files like this." -f $f.FullName, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) }
    $bat = Join-Path $env:ProgramData 'b.bat'
    if (Test-Path -LiteralPath $bat) { $script:Indicators++; Write-Step WARN ("{0} exists. This file name was used in a known attack." -f $bat) }
    $outs = @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'Temp') -Filter 'o_*.txt' -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since })
    foreach ($f in $outs) { $script:Indicators++; Write-Step WARN ("Command output file {0}, written {1}. Public reports say attackers run cmd.exe from the IIS worker and write its output to o_*.txt here." -f $f.FullName, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) }
    $script:Result['DroppedFiles'] = $hits.Count + $outs.Count + $(if (Test-Path -LiteralPath $bat) { 1 } else { 0 })
    if ($hits.Count -eq 0 -and $outs.Count -eq 0 -and -not (Test-Path -LiteralPath $bat)) { Write-Step OK 'No KB*.tmp or o_*.txt files in Windows\Temp and no ProgramData\b.bat' }

    $loose = New-Object System.Collections.ArrayList
    foreach ($dir in (Join-Path $env:windir 'Temp'), $env:ProgramData, $env:PUBLIC) {
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        Get-ChildItem -LiteralPath $dir -Force -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -match '(?i)^\.(exe|bat|cmd|ps1|vbs|js|dll)$' -and ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since) } |
            ForEach-Object { [void]$loose.Add([pscustomobject]@{ Written = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); File = $_.FullName }) }
    }
    if ($loose.Count -gt 0) {
        Write-Step INFO ("{0} program or script file(s) written to the top of Windows\Temp, ProgramData or Public since {1}. Often installers. Review:" -f $loose.Count, $Since.ToString('yyyy-MM-dd'))
        Write-Table ($loose | Select-Object -First 12)
    }
}

Invoke-Section 'ATTACK SIGNS: COMPILED ASP.NET FILES' {
    if ($script:Exposure -eq 'NONE') { Write-Step SKIP 'No IIS'; return }
    Write-Detail 'ASP.NET compiles a page the first time it runs. A compiled file naming the Windows web admin folder means injected code ran.'
    $marks = 'aspnet_webadmin', 'NEMESIIS'
    $wide  = @($marks | ForEach-Object { ($_.ToCharArray() -join [string][char]0) })
    $latin = [Text.Encoding]::GetEncoding(28591)
    $recent = New-Object System.Collections.ArrayList
    $seen = 0; $stopped = ''
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $stack = New-Object System.Collections.Stack
    foreach ($b in "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
                   "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
                   "$env:windir\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
                   "$env:windir\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files") {
        if (Test-Path -LiteralPath $b) { $stack.Push($b) }
    }
    while ($stack.Count -gt 0) {
        if ($seen -ge 200000) { $stopped = 'file cap'; break }
        if ($clock.Elapsed.TotalSeconds -gt 60) { $stopped = 'time budget'; break }
        $dir = [string]$stack.Pop()
        try {
            $di = New-Object IO.DirectoryInfo($dir)
            foreach ($e in $di.EnumerateFileSystemInfos()) {
                $seen++
                if ($e.Attributes -band [IO.FileAttributes]::Directory) {
                    if (-not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($e.FullName) }
                    continue
                }
                if ($e.Extension -notmatch '(?i)^\.(dll|compiled)$') { continue }
                if ($e.CreationTime -ge $Since -or $e.LastWriteTime -ge $Since) { [void]$recent.Add($e) }
            }
        } catch { }
    }
    $scanned = 0; $bad = New-Object System.Collections.ArrayList
    foreach ($f in $recent) {
        if ($scanned -ge 800 -or $clock.Elapsed.TotalSeconds -gt 100) { $stopped = 'scan budget'; break }
        if ($f.Length -gt 8MB) { continue }
        $scanned++
        try {
            $text = $latin.GetString([IO.File]::ReadAllBytes($f.FullName))
            $found = ''
            for ($n = 0; $n -lt $marks.Count; $n++) {
                if ($text.IndexOf($marks[$n], [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                    $text.IndexOf($wide[$n], [StringComparison]::OrdinalIgnoreCase) -ge 0) { $found = $marks[$n]; break }
            }
            if ($found) { [void]$bad.Add([pscustomobject]@{ Created = $f.CreationTime.ToString('yyyy-MM-dd HH:mm'); Marker = $found; File = $f.FullName }) }
        } catch { }
    }
    Write-Step INFO ("Compiled files created since {0}: {1}. Scanned {2} for the attack markers." -f $Since.ToString('yyyy-MM-dd'), $recent.Count, $scanned)
    if ($stopped) { Write-Step INFO ("Stopped early on the {0}. Coverage is partial." -f $stopped); Add-Limit 'compiled-file scan partial' }
    $script:Result['CompiledHits'] = $bad.Count
    if ($bad.Count -gt 0) {
        $script:Indicators += $bad.Count
        Write-Step WARN ("{0} compiled file(s) carry an attack marker. Injected code was compiled on this server. Do not delete them. Escalate." -f $bad.Count)
        Write-Table ($bad | Select-Object -First 10)
    } else { Write-Step OK 'No compiled file carries an attack marker' }
}

Invoke-Section 'ATTACK SIGNS: IIS AND HTTP.SYS LOGS' {
    if ($script:Exposure -eq 'NONE') { Write-Step SKIP 'No IIS'; return }
    $dirs = New-Object System.Collections.ArrayList
    if ($script:Cfg) {
        foreach ($node in @($script:Cfg.SelectNodes('//sites/site/logFile')) + @($script:Cfg.SelectNodes('//sites/siteDefaults/logFile'))) {
            if ($node -and $node.directory) { [void]$dirs.Add([Environment]::ExpandEnvironmentVariables($node.directory)) }
        }
    }
    [void]$dirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
    [void]$dirs.Add("$env:windir\System32\LogFiles\HTTPERR")
    $dirs = @($dirs | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })

    $rx = New-Object regex('(?i)aspnet_webadmin|WinSxS|nemesiis|Shared\+Sub\+New|Sub\+R\(__ctrl\)|%E2%80%A8', 'Compiled')
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $fileCount = 0; $lineCount = 0; $stopped = $false
    $byStatus = @{}; $byIp = @{}
    $after = 0; $after2xx = 0; $undated = 0; $uaOnly = 0
    # The injected code itself (Shared+Sub+New, Sub+R(__ctrl)) and the line separator trick
    # (%E2%80%A8) count too, so a variant that reaches a different page is still caught.
    $rxPath = New-Object regex('(?i)aspnet_webadmin|WinSxS|Shared\+Sub\+New|Sub\+R\(__ctrl\)|%E2%80%A8', 'Compiled')
    $pubIps = @{}; $privIps = @{}; $pubReq = 0
    $rxPriv = New-Object regex('^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|::1|fe80|f[cd][0-9a-f]{2}:)', 'IgnoreCase, Compiled')
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $utcStyle = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $okLines = New-Object System.Collections.ArrayList
    foreach ($d in $dirs) {
        $files = @(Get-ChildItem -LiteralPath $d -Filter '*.log' -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })
        foreach ($f in $files) {
            if ($clock.Elapsed.TotalSeconds -gt 150) { $stopped = $true; break }
            $fileCount++
            $iStatus = -1; $iIp = -1; $iDate = -1; $iTime = -1; $iStem = -1; $iQuery = -1
            $fs = $null; $sr = $null
            try {
                $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                $sr = New-Object IO.StreamReader($fs)
                while ($null -ne ($line = $sr.ReadLine())) {
                    if ($line.Length -eq 0) { continue }
                    if ($line[0] -eq '#') {
                        if ($line.StartsWith('#Fields:')) {
                            $fld = $line.Substring(8).Trim() -split ' '
                            $iStatus = [Array]::IndexOf($fld, 'sc-status'); $iIp = [Array]::IndexOf($fld, 'c-ip')
                            $iDate = [Array]::IndexOf($fld, 'date'); $iTime = [Array]::IndexOf($fld, 'time')
                            $iStem = [Array]::IndexOf($fld, 'cs-uri-stem'); $iQuery = [Array]::IndexOf($fld, 'cs-uri-query')
                            if ($iStem -lt 0) { $iStem = [Array]::IndexOf($fld, 'cs-uri') }
                        }
                        continue
                    }
                    $lineCount++
                    $hit = $rx.IsMatch($line)
                    if (-not $hit -and $iIp -lt 0) { continue }
                    $cols = $line.Split(' ')
                    if ($iIp -ge 0 -and $iIp -lt $cols.Length) {
                        $addr = $cols[$iIp]
                        if ($addr -and $addr -ne '-') {
                            if ($rxPriv.IsMatch($addr)) { $privIps[$addr] = 1 }
                            else { $pubReq++; $pubIps[$addr] = 1 + [int]$pubIps[$addr] }
                        }
                    }
                    if (-not $hit) { continue }
                    # Count a line only when the requested address names the attack path. A scanner
                    # that just carries the name in its user agent while asking for an ordinary page
                    # is not an attack request.
                    if ($iStem -ge 0 -and $iStem -lt $cols.Length) {
                        $uri = $cols[$iStem]
                        if ($iQuery -ge 0 -and $iQuery -lt $cols.Length) { $uri = $uri + '?' + $cols[$iQuery] }
                        if (-not $rxPath.IsMatch($uri)) { $uaOnly++; continue }
                    }
                    $st = '?'; if ($iStatus -ge 0 -and $iStatus -lt $cols.Count) { $st = $cols[$iStatus] }
                    $ip = '?'; if ($iIp -ge 0 -and $iIp -lt $cols.Count) { $ip = $cols[$iIp] }
                    $byStatus[$st] = 1 + [int]$byStatus[$st]
                    $byIp[$ip]     = 1 + [int]$byIp[$ip]
                    $when = $null
                    if ($script:BootUtc -and $iDate -ge 0 -and $iTime -ge 0 -and $iDate -lt $cols.Count -and $iTime -lt $cols.Count) {
                        try { $when = [datetime]::ParseExact(($cols[$iDate] + ' ' + $cols[$iTime]), 'yyyy-MM-dd HH:mm:ss', $inv, $utcStyle) } catch { $when = $null }
                    }
                    if ($null -eq $when) { $undated++ }
                    elseif ($when -ge $script:BootUtc) { $after++; if ($st -match '^2\d\d$') { $after2xx++ } }
                    if ($st -match '^2\d\d$' -and $okLines.Count -lt 6) { [void]$okLines.Add(("{0}: {1}" -f $f.Name, (Get-Short $line 420))) }
                }
            } catch { }
            finally { if ($sr) { $sr.Dispose() }; if ($fs) { $fs.Dispose() } }
        }
        if ($stopped) { break }
    }
    $total = 0; foreach ($k in $byStatus.Keys) { $total += $byStatus[$k] }
    $ok2xx = 0; foreach ($k in $byStatus.Keys) { if ($k -match '^2\d\d$') { $ok2xx += $byStatus[$k] } }
    Write-Step INFO ("Read {0} log file(s), {1} request lines, in {2} folder(s). Lines naming the attack path: {3}" -f $fileCount, $lineCount, $dirs.Count, $total)
    if ($stopped) { Write-Step INFO 'Log scan stopped on the time budget. Coverage is partial.'; Add-Limit 'log scan partial' }
    if ($fileCount -eq 0) { Write-Step INFO 'No IIS log files written since the date. Logging may be off for some sites.'; Add-Limit 'no IIS logs to read' }
    $script:Result['LogAttackLines'] = $total
    $script:Result['LogAttack2xx']   = $ok2xx
    $script:Result['LogAttackAfterBoot']    = $after
    $script:Result['LogAttack2xxAfterBoot'] = $after2xx
    $script:Result['ClientsPrivate'] = $privIps.Count
    $script:Result['ClientsPublic']  = $pubIps.Count
    $script:Result['RequestsPublic'] = $pubReq
    if ($lineCount -gt 0) {
        if ($pubIps.Count -gt 0) {
            Write-Step INFO ("Client addresses as logged: {0} private, {1} public ({2} request(s) from public addresses). The internet reaches IIS on this server, directly or through a proxy that passes the address on." -f $privIps.Count, $pubIps.Count, $pubReq)
            $nets = @{}
            foreach ($k in @($pubIps.Keys)) {
                $net = $k
                if ($k -match '^(\d+\.\d+\.\d+)\.\d+$') { $net = $Matches[1] + '.0/24' }
                $nets[$net] = [int]$nets[$net] + [int]$pubIps[$k]
            }
            Write-Detail ("Those addresses fall in {0} network(s). Requests by network: {1}" -f $nets.Count, ((@($nets.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 12 | ForEach-Object { "{0} x{1}" -f $_.Key, $_.Value })) -join ', '))
            Write-Detail 'A company network numbered outside the private ranges (for example 172.168.x.x) is counted as public here. Compare the networks with the client''s own office and VPN ranges before calling it internet traffic.'
            $script:Result['PublicNetworks'] = $nets.Count
        } else {
            Write-Step INFO ("Client addresses as logged: {0} private, 0 public. No request came from an internet address since {1}. A proxy or load balancer in front would also look like this." -f $privIps.Count, $Since.ToString('yyyy-MM-dd'))
        }
    }
    if ($total -gt 0) {
        Write-Detail ("By status: {0}" -f ((@($byStatus.Keys | Sort-Object | ForEach-Object { "{0} x{1}" -f $_, $byStatus[$_] })) -join ', '))
        Write-Detail ("Top sources: {0}" -f ((@($byIp.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 6 | ForEach-Object { "{0} x{1}" -f $_.Key, $_.Value })) -join ', '))
        if ($script:BootUtc) {
            Write-Detail ("Before the last restart ({0}): {1} line(s). After it: {2} line(s), {3} answered with success.{4}" -f $script:BootText, ($total - $after - $undated), $after, $after2xx, $(if ($undated -gt 0) { " $undated line(s) had no readable time." } else { '' }))
        }
    }
    $script:Result['LogScannerNameOnly'] = $uaOnly
    if ($uaOnly -gt 0) { Write-Detail ("{0} more line(s) carry the scanner's name but ask for an ordinary page, not the attack path. Those are probes and are not counted." -f $uaOnly) }
    if ($ok2xx -gt 0) {
        $script:Indicators++
        Write-Step WARN ("{0} attack request(s) were answered with success (2xx). The injected code likely ran. Escalate." -f $ok2xx)
        foreach ($l in $okLines) { Write-Detail ("> {0}" -f $l) }
    } elseif ($total -gt 0) {
        Write-Step INFO 'Attack requests reached this server and none was answered with success. That is scanning, common on any internet-facing site.'
    } else { Write-Step OK 'No request in the logs names the attack path' }
}

Invoke-Section 'ATTACK SIGNS: PROGRAMS STARTED BY THE IIS WORKER' {
    if ($script:Exposure -eq 'NONE') { Write-Step SKIP 'No IIS'; return }
    $paths = @("C:\Windows\System32\inetsrv\w3wp.exe", "C:\Windows\SysWOW64\inetsrv\w3wp.exe",
               "$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\SysWOW64\inetsrv\w3wp.exe") | Sort-Object -Unique
    $rows = New-Object System.Collections.ArrayList
    $compilers = 0
    $vbcStarts = 0
    $vbcTimes = New-Object System.Collections.ArrayList

    $auditOn = $false
    $pol = @(& auditpol.exe /get /subcategory:"Process Creation" 2>$null | Where-Object { $_ -match 'Process Creation' })
    if ($pol.Count -gt 0 -and ($pol -join ' ') -match '(?i)Success') { $auditOn = $true }
    $sysmon = $null -ne (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)

    if ($auditOn) {
        $cond = (@($paths | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" })) -join ' or '
        $xp = "*[System[(EventID=4688) and TimeCreated[@SystemTime>='$SinceUtc']]] and *[EventData[$cond]]"
        foreach ($ev in @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 400 -ErrorAction SilentlyContinue)) {
            $d = @{}; foreach ($node in ([xml]$ev.ToXml()).Event.EventData.Data) { $d[$node.Name] = $node.'#text' }
            $img = [string]$d['NewProcessName']
            if ($img -match '(?i)\\vbc\.exe$') { $vbcStarts++; if ($vbcTimes.Count -lt 6) { [void]$vbcTimes.Add($ev.TimeCreated.ToString('MM-dd HH:mm:ss')) } }
            if ($img -match '(?i)\\(csc|vbc|cvtres|conhost|WerFault)\.exe$') { $compilers++; continue }
            [void]$rows.Add([pscustomobject]@{ Time = $ev.TimeCreated.ToString('MM-dd HH:mm:ss'); Source = '4688'; Program = $img; Command = (Get-Short ([string]$d['CommandLine']) 160) })
        }
    }
    if ($sysmon) {
        $cond = (@($paths | ForEach-Object { "Data[@Name='ParentImage']='$_'" })) -join ' or '
        $xp = "*[System[(EventID=1) and TimeCreated[@SystemTime>='$SinceUtc']]] and *[EventData[$cond]]"
        foreach ($ev in @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $xp -MaxEvents 400 -ErrorAction SilentlyContinue)) {
            $d = @{}; foreach ($node in ([xml]$ev.ToXml()).Event.EventData.Data) { $d[$node.Name] = $node.'#text' }
            $img = [string]$d['Image']
            if ($img -match '(?i)\\vbc\.exe$' -and -not $auditOn) { $vbcStarts++; if ($vbcTimes.Count -lt 6) { [void]$vbcTimes.Add($ev.TimeCreated.ToString('MM-dd HH:mm:ss')) } }
            if ($img -match '(?i)\\(csc|vbc|cvtres|conhost|WerFault)\.exe$') { $compilers++; continue }
            [void]$rows.Add([pscustomobject]@{ Time = $ev.TimeCreated.ToString('MM-dd HH:mm:ss'); Source = 'Sysmon'; Program = $img; Command = (Get-Short ([string]$d['CommandLine']) 160) })
        }
    }
    $script:Result['ProcessAudit'] = $(if ($auditOn -and $sysmon) { 'audit+sysmon' } elseif ($auditOn) { 'audit' } elseif ($sysmon) { 'sysmon' } else { 'off' })
    $script:Result['W3wpChildren'] = $rows.Count
    if (-not $auditOn -and -not $sysmon) {
        Add-Limit 'process auditing off'
        Write-Step INFO 'NOT CHECKED. Process creation auditing and Sysmon are both off, so Windows kept no record of what the IIS worker started. This is not a clean result. Use Huntress for this server.'
        return
    }
    if ($compilers -gt 0) { Write-Detail ("{0} compiler or helper starts (csc, vbc, cvtres, conhost) left out. ASP.NET runs those itself." -f $compilers) }
    $script:Result['VbcStarts'] = $vbcStarts
    if ($vbcStarts -gt 0) {
        Write-Step INFO ("The Visual Basic compiler (vbc.exe) was started {0} time(s) by the IIS worker. Normal when a site is written in VB. The attack also compiles VB code, so on a server whose sites are not VB, compare these times with the attack requests in the log section: {1}" -f $vbcStarts, ($vbcTimes -join ', '))
    }
    if ($rows.Count -gt 0) {
        $script:Indicators++
        Write-Step WARN ("The IIS worker started {0} program(s) since {1}. Web sites rarely start programs. Review each line, then escalate if it is not the application's own." -f $rows.Count, $Since.ToString('yyyy-MM-dd'))
        Write-Table ($rows | Select-Object -First 15)
    } else { Write-Step OK 'No program was started by the IIS worker, apart from its own compilers' }
}

Invoke-Section 'ATTACK SIGNS: WEB FILES CHANGED' {
    if ($script:Exposure -eq 'NONE') { Write-Step SKIP 'No IIS'; return }
    $roots = New-Object System.Collections.ArrayList
    [void]$roots.Add("$env:SystemDrive\inetpub\wwwroot")
    if ($script:Cfg) {
        foreach ($vd in @($script:Cfg.SelectNodes('//sites/site/application/virtualDirectory'))) {
            $p = [Environment]::ExpandEnvironmentVariables([string]$vd.physicalPath).TrimEnd('\')
            if ($p -and -not $p.StartsWith('\\') -and (Test-Path -LiteralPath $p)) { [void]$roots.Add($p) }
        }
    }
    $roots = @($roots | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    $scripts = New-Object System.Collections.ArrayList
    $shells = New-Object System.Collections.ArrayList
    $other = 0; $seen = 0; $stopped = ''; $stoppedIn = ''
    $done = @{}
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $stack = New-Object System.Collections.Stack
    foreach ($r in $roots) { $stack.Push($r) }
    while ($stack.Count -gt 0) {
        if ($seen -ge 5000000) { $stopped = 'file cap'; break }
        if ($clock.Elapsed.TotalSeconds -gt 120) { $stopped = 'time budget'; break }
        $dir = [string]$stack.Pop()
        if ($done.ContainsKey($dir.ToLower())) { continue }
        $done[$dir.ToLower()] = 1
        try {
            $di = New-Object IO.DirectoryInfo($dir)
            foreach ($e in $di.EnumerateFileSystemInfos()) {
                $seen++
                if (($seen % 20000) -eq 0 -and $clock.Elapsed.TotalSeconds -gt 120) { $stopped = 'time budget'; $stoppedIn = $dir; break }
                if ($e.Attributes -band [IO.FileAttributes]::Directory) {
                    if (-not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($e.FullName) }
                    continue
                }
                # Web shell file name from public reports. Checked whatever the file date says,
                # because an attacker can set the date back.
                if ($e.Name -match '(?i)^_vti_[0-9a-f]{6}\.aspx$') {
                    if ($shells.Count -lt 50) { [void]$shells.Add([pscustomobject]@{ Written = $e.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); File = $e.FullName }) }
                }
                if ($e.LastWriteTime -lt $Since -and $e.CreationTime -lt $Since) { continue }
                if ($e.Extension -match '(?i)^\.(aspx|ashx|asmx|asp|ascx|asax|master|cshtml|vbhtml|php|jsp)$') {
                    if ($scripts.Count -lt 200) { [void]$scripts.Add([pscustomobject]@{ Written = $e.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); File = $e.FullName }) }
                } elseif ($e.Extension -match '(?i)^\.(dll|config)$') { $other++ }
            }
        } catch { }
    }
    Write-Step INFO ("Walked {0} entries under {1} web folder(s) in {2} seconds" -f $seen, $roots.Count, [int]$clock.Elapsed.TotalSeconds)
    if ($stopped) {
        Write-Step INFO ("Stopped early on the {0}. Coverage is partial.{1}" -f $stopped, $(if ($stoppedIn) { " It ran out inside $stoppedIn" } else { '' }))
        Add-Limit 'web folder walk partial'
    }
    $script:Result['WebShellNames'] = $shells.Count
    if ($shells.Count -gt 0) {
        $script:Indicators++
        Write-Step WARN ("{0} file(s) named like the web shell from public reports (_vti_ plus six hex characters, .aspx). Patching and restarting IIS does not remove these. Do not delete. Escalate." -f $shells.Count)
        Write-Table ($shells | Select-Object -First 15)
    } else { Write-Step OK 'No file named like the known web shell (_vti_xxxxxx.aspx)' }
    $script:Result['WebScriptsChanged'] = $scripts.Count
    if ($scripts.Count -gt 0) {
        Write-Step WARN ("{0} web page or script file(s) were created or changed since {1}. Could be a deployment or a web shell. Confirm with whoever maintains the site." -f $scripts.Count, $Since.ToString('yyyy-MM-dd'))
        Write-Table ($scripts | Sort-Object Written -Descending | Select-Object -First 15)
    } else { Write-Step OK 'No web page or script file changed in the web folders' }
    if ($other -gt 0) { Write-Step INFO ("{0} .dll or .config file(s) also changed. Normal after a deployment or a patch. Not counted." -f $other) }
}

Invoke-Section 'ATTACK SIGNS: DEFENDER' {
    if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) { Write-Step SKIP 'Defender cmdlets not present'; return }
    $det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Since })
    if ($det.Count -eq 0) { Write-Step OK 'No Defender detections since the date'; return }
    $names = @{}
    foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$t.ThreatID] = $t.ThreatName }
    $rows = @($det | Sort-Object InitialDetectionTime -Descending | Select-Object -First 10 | ForEach-Object {
        [pscustomobject]@{ Time = $_.InitialDetectionTime.ToString('MM-dd HH:mm'); Threat = $names[[string]$_.ThreatID]; Resource = (Get-Short (($_.Resources | Select-Object -First 1) -as [string]) 110) } })
    $script:Indicators++
    Write-Step WARN ("{0} Defender detection(s) since {1}" -f $det.Count, $Since.ToString('yyyy-MM-dd'))
    Write-Table $rows
}

# --- verdict ---------------------------------------------------------------
$Verdict = 'UNKNOWN - CHECK BY HAND'
if     ($script:Exposure -eq 'NONE')         { $Verdict = 'NOT EXPOSED (no IIS)' }
elseif ($script:Exposure -eq 'IIS-NOASPNET') { $Verdict = 'NOT EXPOSED (IIS without ASP.NET)' }
elseif ($script:Patch -eq 'NOFIX-OS')        { $Verdict = 'NO FIX FOR THIS OS - EXPOSED' }
elseif ($script:Patch -eq 'NOTFIXED') {
    $Verdict = 'UNPATCHED - EXPOSED'
    if ($script:RebootPend) { $Verdict = 'UNPATCHED - EXPOSED (restart pending)' }
}
elseif ($script:Patch -eq 'FIXED' -and $script:StaleWorker) { $Verdict = 'PATCHED - RESTART NEEDED (old code still loaded)' }
elseif ($script:Patch -eq 'FIXED')           { $Verdict = 'PATCHED' }
$ActionNeeded = ($Verdict -notlike 'NOT EXPOSED*' -and $Verdict -ne 'PATCHED') -or ($script:Indicators -gt 0)
if ($script:Indicators -gt 0) { $Verdict = "{0} + {1} INDICATOR(S) - ESCALATE" -f $Verdict, $script:Indicators }

Write-Section 'VERDICT'
if ($ActionNeeded) { Write-Step WARN ("VERDICT: {0}" -f $Verdict) } else { Write-Step OK ("VERDICT: {0}" -f $Verdict) }
if ($script:Limits.Count -gt 0) {
    Write-Step INFO ("Checks that could not fully run: {0}. A clean result here is weaker than it looks." -f ($script:Limits -join '; '))
}
Write-Detail 'This looks for known signs only. A clean result does not prove the server is clean. Huntress stays the main detection.'
if ($script:Exposure -eq 'ASPNET' -and $script:Patch -ne 'FIXED') { Write-Detail 'EXPOSED means ASP.NET answers through IIS on this server. Anything that can reach its web ports can try the attack. The public client count in the log section shows whether the internet does.' }
if ($script:Indicators -gt 0) {
    Write-Detail 'Do not clean up or delete anything. Patching does not remove an attacker who is already in.'
    Write-Detail 'Isolate the server before restarting it, so evidence in memory is not lost. Attackers have been taking ASP.NET machine keys, which let them back in after the patch. Plan to regenerate the machine keys on this server.'
}

$script:Result['Verdict']    = $Verdict
$script:Result['Exposure']   = $script:Exposure
$script:Result['Patch']      = $script:Patch
$script:Result['Indicators'] = $script:Indicators
$script:Result['Limits']     = $script:Limits.Count

if ($UdfNumber) {
    $line = "NemesIIS {0} | Limits:{1} | {2}" -f $Verdict, $script:Limits.Count, (Get-Date -Format 'yyyy-MM-dd HH:mm')
    if ($line.Length -gt 255) { $line = $line.Substring(0, 255) }
    try {
        New-ItemProperty -Path 'HKLM:\SOFTWARE\CentraStage' -Name ("Custom{0}" -f $UdfNumber) -Value $line -PropertyType String -Force -ErrorAction Stop | Out-Null
        Write-Step INFO ("Wrote the verdict to UDF {0}" -f $UdfNumber)
    } catch { Write-Step INFO ("Could not write UDF {0}: {1}" -f $UdfNumber, $_.Exception.Message) }
}

# --- wrap up -------------------------------------------------------------------
Write-Summary
if ($ActionNeeded) { exit 1 }
exit 0
