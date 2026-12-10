#Requires -RunAsAdministrator
[CmdletBinding()]
param([guid] $ReleaseAction = [guid]::Empty, [switch] $Dispatch)

$ErrorActionPreference = 'Stop'
$homeDir = Join-Path $env:ProgramData 'NDR-WindowsAdapter'
$journal = Join-Path $homeDir 'journal'
$inbox = Join-Path $homeDir 'inbox'
$config = Get-Content -LiteralPath (Join-Path $homeDir 'endpoint.json') -Raw | ConvertFrom-Json
$utf8 = New-Object System.Text.UTF8Encoding($false)

function ConvertTo-IPv4Number([string] $Address) {
    $ip = [Net.IPAddress]::Parse($Address)
    if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'Management address must be IPv4.' }
    $bytes = $ip.GetAddressBytes()
    [Array]::Reverse($bytes)
    return [BitConverter]::ToUInt32($bytes, 0)
}

function ConvertFrom-IPv4Number([uint32] $Address) {
    $bytes = [BitConverter]::GetBytes($Address)
    [Array]::Reverse($bytes)
    return [Net.IPAddress]::new($bytes).ToString()
}

function Get-BlockedAddresses([string] $ManagementAddress) {
    $number = ConvertTo-IPv4Number $ManagementAddress
    if ($number -eq 0 -or $number -ge [uint32]::MaxValue) { throw 'Invalid management address.' }
    return @(
        "0.0.0.0-$(ConvertFrom-IPv4Number ($number - 1))"
        "$(ConvertFrom-IPv4Number ($number + 1))-255.255.255.255"
        '::/1'
        '8000::/1'
    )
}

function Read-Record([guid] $Id) {
    $path = Join-Path $journal "$Id.json"
    if ([IO.File]::Exists($path)) { return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json) }
}

function Write-JsonFile([string] $Path, $Record) {
    $temp = "$Path.$([guid]::NewGuid()).tmp"
    $bytes = $utf8.GetBytes(($Record | ConvertTo-Json -Depth 5 -Compress))
    $file = [IO.File]::Open($temp, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    if ([IO.File]::Exists($path)) { [IO.File]::Replace($temp, $path, [NullString]::Value) }
    else { [IO.File]::Move($temp, $path) }
}

function Write-Record($Record) { Write-JsonFile (Join-Path $journal "$($Record.action_id).json") $Record }

function Assert-Endpoint {
    $mac = $config.adapter_mac.Replace('-', '')
    $adapter = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
        $_.GetPhysicalAddress().ToString() -eq $mac
    })
    if ($env:COMPUTERNAME -ne $config.hostname -or $adapter.Count -ne 1 -or $adapter[0].OperationalStatus -ne 'Up' -or
        -not ($adapter[0].GetIPProperties().UnicastAddresses | Where-Object {
            $_.Address.ToString() -eq $config.observed_ip -and $_.DuplicateAddressDetectionState -eq 'Preferred'
        })) {
        throw 'Windows adapter or endpoint identity does not match the configured asset.'
    }
    return $adapter[0]
}

function Get-RuleName([guid] $Id, [string] $Direction) { "NDR-WinIsolation-$Id-$Direction" }
function Get-TaskName([guid] $Id) { "NDR-WinRelease-$Id" }

function Remove-Isolation([guid] $Id) {
    $rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
    $names = @((Get-RuleName $Id 'Inbound'), (Get-RuleName $Id 'Outbound'))
    $owned = @(foreach ($rule in $rules) { if ($rule.Name -in $names) { $rule.Name } })
    foreach ($name in $owned) { [void] $rules.Remove($name) }
    $remaining = @(foreach ($rule in $rules) { if ($rule.Name -like 'NDR-WinIsolation-*') { $rule.Name } })
    if ($remaining | Where-Object { $_ -in $names }) { throw "Isolation rules for $Id are still present." }
    return $remaining.Count
}

function Register-Release([guid] $Id, [DateTimeOffset] $Expires) {
    $args = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ReleaseAction {1}' -f $PSCommandPath, $Id
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $folder = $scheduler.GetFolder('\')
    $definition = $scheduler.NewTask(0)
    $definition.Settings.StartWhenAvailable = $true
    $definition.Settings.DisallowStartIfOnBatteries = $false
    $definition.Settings.StopIfGoingOnBatteries = $false
    $definition.Settings.RestartCount = 3
    $definition.Settings.RestartInterval = 'PT1M'
    $definition.Settings.ExecutionTimeLimit = 'PT2M'
    $definition.Principal.RunLevel = 1 # Highest available.
    $action = $definition.Actions.Create(0) # Exec.
    $action.Path = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $action.Arguments = $args
    $once = $definition.Triggers.Create(1) # Time trigger.
    # Round up so the scheduler cannot start just before the saved deadline.
    $once.StartBoundary = $Expires.AddSeconds(1).ToString('yyyy-MM-ddTHH:mm:sszzz')
    $null = $definition.Triggers.Create(8) # Boot trigger.
    $taskName = Get-TaskName $Id
    $null = $folder.RegisterTaskDefinition($taskName, $definition, 2, 'SYSTEM', $null, 5, $null)
    if ($folder.GetTask($taskName).State -notin 3, 4) { throw 'Local release timer is unverified.' }
}

function Invoke-Isolation($Request) {
    $id = [guid] $Request.action_id
    $expires = [DateTimeOffset]::UtcNow.AddSeconds([Math]::Min([int] $Request.ttl, [int] $config.max_ttl))
    $report = [ordered]@{
        case_id = [string] [guid] $Request.case_id; action_id = [string] $id
        release_id = [string] [guid] $Request.release_id; action = 'Isolate'; endpoint = $config.asset_id
        target = $config.target; status = 'pending'; timestamp = [DateTimeOffset]::UtcNow.ToString('o')
        expires_at = $expires.ToString('o'); detail = 'Installing temporary firewall rules'
    }
    Write-Record $report
    try {
        $adapter = Assert-Endpoint
        $policy = New-Object -ComObject HNetCfg.FwPolicy2
        $activeProfiles = $policy.CurrentProfileTypes
        if ($activeProfiles -eq 0 -or $policy.LocalPolicyModifyState -ne 0) {
            throw 'The active Windows Firewall policy does not accept local response rules.'
        }
        foreach ($profile in 1, 2, 4) {
            if (($activeProfiles -band $profile) -and -not $policy.FirewallEnabled($profile)) {
                throw 'Windows Firewall is disabled on an active profile.'
            }
        }
        $blocked = (Get-BlockedAddresses $config.management_ip) -join ','
        Register-Release $id $expires
        foreach ($direction in 'Inbound', 'Outbound') {
            $name = Get-RuleName $id $direction
            $rule = New-Object -ComObject HNetCfg.FWRule
            $rule.Name = $name
            $rule.Protocol = 256 # Any protocol.
            $rule.Profiles = 2147483647 # All profiles.
            $rule.Interfaces = [object[]] @($adapter.Name)
            $rule.RemoteAddresses = $blocked
            $rule.Direction = if ($direction -eq 'Inbound') { 1 } else { 2 }
            $rule.Action = 0 # Block.
            $rule.Enabled = $true
            $policy.Rules.Add($rule)
            $live = $policy.Rules.Item($name)
            if (-not $live.Enabled -or $live.Action -ne 0 -or $live.Direction -ne $rule.Direction) {
                throw "Rule $name is unverified."
            }
        }
        $report.status = 'verified'
        $report.detail = "Temporary IPv4 and IPv6 firewall isolation; ELK $($config.management_ip) excepted; release due $($report.expires_at)"
    } catch {
        $report.status = 'failed'
        $report.detail = $_.Exception.Message
        try { $null = Remove-Isolation $id } catch { $report.detail += '; partial isolation left for scheduled cleanup' }
    } finally {
        $report.timestamp = [DateTimeOffset]::UtcNow.ToString('o')
        Write-Record $report
    }
}

function Invoke-Release([guid] $Id) {
    $prior = Read-Record $Id
    if (-not $prior -or $prior.action -ne 'Isolate' -or $prior.endpoint -ne $config.asset_id) {
        throw 'The scheduled release lacks its isolation record.'
    }
    if ([DateTimeOffset]::UtcNow -lt [DateTimeOffset]::Parse($prior.expires_at)) { return }
    $remaining = Remove-Isolation $Id
    Write-Record ([ordered]@{
        case_id = $prior.case_id; action_id = $prior.release_id; action = 'Release'; endpoint = $config.asset_id
        target = $prior.target; status = 'verified'; timestamp = [DateTimeOffset]::UtcNow.ToString('o')
        prior_action_id = $prior.action_id; detail = "Action rules removed; other active isolation rules: $remaining"
    })
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $scheduler.GetFolder('\').DeleteTask((Get-TaskName $Id), 0)
}

function Read-Request {
    $line = New-Object Text.StringBuilder
    while ($line.Length -lt 4096) {
        $code = [Console]::In.Read()
        if ($code -in -1, 10) { return ($line.ToString() | ConvertFrom-Json) }
        [void] $line.Append([char] $code)
    }
    throw 'Invalid response request size.'
}

function Test-FreshRequest($Request) {
    $remaining = [double] $Request.deadline - ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0)
    return $remaining -gt 0 -and $remaining -le 180
}

function Assert-Request($Request) {
    $id = [guid] $Request.action_id
    if ($Request.action -cne 'Isolate' -or $Request.target -cne $config.target -or
        $Request.operation -cnotin 'start', 'status' -or $id -eq [guid]::Empty -or
        [guid] $Request.case_id -eq [guid]::Empty -or [guid] $Request.release_id -in [guid]::Empty, $id -or
        $Request.ttl -isnot [int] -or $Request.ttl -lt 30 -or $Request.ttl -gt 600) {
        throw 'Request outside Windows automatic response policy.'
    }
}

function Assert-SameRequest($Request, $Prior) {
    if ($Prior -and ($Prior.action -ne 'Isolate' -or $Prior.case_id -ne [string] [guid] $Request.case_id -or
        $Prior.release_id -ne [string] [guid] $Request.release_id -or $Prior.target -ne $config.target)) {
        throw 'Request does not match the existing action.'
    }
}

function Invoke-Dispatch {
    foreach ($item in Get-ChildItem -LiteralPath $inbox -Filter '*.json' | Sort-Object CreationTimeUtc) {
        $request = Get-Content -LiteralPath $item.FullName -Raw | ConvertFrom-Json
        Assert-Request $request
        $prior = Read-Record ([guid] $request.action_id)
        Assert-SameRequest $request $prior
        if (-not $prior -and (Test-FreshRequest $request)) { Invoke-Isolation $request }
        Remove-Item -LiteralPath $item.FullName
    }
}

if ($Dispatch -or $ReleaseAction -ne [guid]::Empty) {
    if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { throw 'This operation is local to Task Scheduler.' }
    $mutex = New-Object Threading.Mutex($false, 'Global\NDR-WindowsAdapter')
    $locked = $false
    try {
        try { $locked = $mutex.WaitOne(15000) } catch [Threading.AbandonedMutexException] { $locked = $true }
        if (-not $locked) { throw 'Another response operation holds the endpoint lock.' }
        if ($Dispatch) { Invoke-Dispatch } else { Invoke-Release $ReleaseAction }
    } finally {
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
    return
}

$request = Read-Request
Assert-Request $request
$id = [guid] $request.action_id
$caseId = [guid] $request.case_id
$releaseId = [guid] $request.release_id
$prior = Read-Record $id
Assert-SameRequest $request $prior
if (-not $prior -and $request.operation -ceq 'start' -and (Test-FreshRequest $request)) {
    $queued = Join-Path $inbox "$id.json"
    if (-not [IO.File]::Exists($queued)) { Write-JsonFile $queued $request }
    else { Assert-SameRequest $request (Get-Content -LiteralPath $queued -Raw | ConvertFrom-Json) }
    $null = & "$env:SystemRoot\System32\schtasks.exe" /Run /TN 'NDR-WinResponseDispatch'
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the endpoint response task.' }
}
$reports = @(
    foreach ($reportId in $id, $releaseId) {
        $record = Read-Record $reportId
        if ($record -and $record.case_id -eq [string] $caseId -and $record.status -in 'verified', 'failed') {
            $record
        }
    }
)
@{ reports = $reports } | ConvertTo-Json -Depth 6 -Compress
