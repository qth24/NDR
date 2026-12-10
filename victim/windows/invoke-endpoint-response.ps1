#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Isolate', 'Release', 'StopProcess', 'QuarantineFile', 'RestoreFile', 'BlockPeerIP', 'UnblockPeerIP')]
    [string] $Action,
    [Parameter(Mandatory)] [guid] $CaseId,
    [guid] $ActionId = [guid]::NewGuid(),
    [guid] $PriorActionId,
    [string] $FilePath,
    [ValidatePattern('^[a-fA-F0-9]{64}$')] [string] $Sha256,
    [int] $ProcessId,
    [long] $ProcessStartUtcTicks,
    [string] $PeerIP,
    [switch] $Apply
)

$ErrorActionPreference = 'Stop'
$mac = '00-0C-29-56-8A-9C'
$address = '192.168.217.130'
$state = Join-Path $env:ProgramData 'NDR-EndpointResponse'
$samples = Join-Path $env:ProgramData 'NDR-ResponseSamples'
$isolationOwner = Join-Path $state 'isolation.owner'

function Get-LabAdapter {
    $adapters = @(Get-NetAdapter | Where-Object MacAddress -eq $mac)
    if ($adapters.Count -ne 1 -or $env:COMPUTERNAME -ne 'SANDBOX') {
        throw 'The response target must be the WindowsSandbox lab endpoint.'
    }
    return $adapters[0]
}

function Assert-PlainItem($Item) {
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Reparse points are outside the response scope: $($Item.FullName)"
    }
}

function Get-SamplePath([string] $Path, [switch] $AllowMissing) {
    if (-not $Path) { throw 'A sample path is required.' }
    $root = Get-Item -LiteralPath $samples
    Assert-PlainItem $root
    $absolute = [IO.Path]::GetFullPath($Path)
    if ([IO.Path]::GetDirectoryName($absolute) -ne $root.FullName -or
        [IO.Path]::GetFileName($absolute).Contains(':')) {
        throw 'The target must be a regular file directly inside NDR-ResponseSamples.'
    }
    if (Test-Path -LiteralPath $absolute) {
        $item = Get-Item -LiteralPath $absolute -Force
        Assert-PlainItem $item
        if ($item.PSIsContainer) { throw 'The target must be a file.' }
        $links = @(& "$env:SystemRoot\System32\fsutil.exe" hardlink list $absolute)
        if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw 'The file must have one NTFS hard link.' }
    } elseif (-not $AllowMissing) {
        throw 'The sample file is missing.'
    }
    return $absolute
}

function Assert-Hash([string] $Path, [string] $Expected) {
    if ($Expected -notmatch '^[A-Fa-f0-9]{64}$' -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) {
        throw 'The file SHA-256 does not match the approved target.'
    }
}

function Save-Result($Result) {
    $destination = Join-Path $state "$ActionId.json"
    $temporary = Join-Path $state "$ActionId.tmp"
    [IO.File]::WriteAllText($temporary, ($Result | ConvertTo-Json -Depth 4))
    if ([IO.File]::Exists($destination)) {
        [IO.File]::Replace($temporary, $destination, [NullString]::Value)
    } else {
        [IO.File]::Move($temporary, $destination)
    }
}

$adapter = Get-LabAdapter
$result = [ordered]@{
    case_id = $CaseId.ToString(); action_id = $ActionId.ToString(); action = $Action
    endpoint = $env:COMPUTERNAME; operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    timestamp = [datetime]::UtcNow.ToString('o'); target = $null; sha256 = $null
    prior_action_id = $null; status = 'preview'; detail = $null; file_acl = $null
}

$mutex = [Threading.Mutex]::new($false, 'Global\NDR-EndpointResponse')
$process = $null
$locked = $false
$recorded = $false
try {
    if ($Apply) {
        try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
        if (-not $locked) { throw 'Another NDR response action is running.' }
    }

    if ($Action -in 'Release', 'RestoreFile', 'UnblockPeerIP') {
        if ($PriorActionId -eq [guid]::Empty) { throw 'A prior action ID is required.' }
        Assert-PlainItem (Get-Item -LiteralPath $state)
        $prior = Get-Content -LiteralPath (Join-Path $state "$PriorActionId.json") -Raw | ConvertFrom-Json
        $expected = @{ Release = 'Isolate'; RestoreFile = 'QuarantineFile'; UnblockPeerIP = 'BlockPeerIP' }[$Action]
        if ($prior.case_id -ne $CaseId.ToString() -or $prior.action_id -ne $PriorActionId.ToString() -or
            $prior.action -ne $expected -or $prior.endpoint -ne $env:COMPUTERNAME) {
            throw 'The prior action does not match this case and endpoint.'
        }
        $result.prior_action_id = $PriorActionId.ToString()
        $result.target = $prior.target
        $result.sha256 = $prior.sha256
    }

    switch ($Action) {
        'Isolate' {
            if ($adapter.Status -ne 'Up') { throw 'The lab adapter must be up before isolation.' }
            $result.target = $mac
        }
        'StopProcess' {
            $result.target = Get-SamplePath $FilePath
            Assert-Hash $result.target $Sha256
            $result.sha256 = $Sha256.ToLowerInvariant()
            if ($ProcessId -le 4 -or $ProcessStartUtcTicks -le 0) { throw 'A PID and process start time are required.' }
            $process = Get-Process -Id $ProcessId
            $null = $process.Handle
            if ($process.Path -ne $result.target -or $process.StartTime.ToUniversalTime().Ticks -ne $ProcessStartUtcTicks) {
                throw 'The PID, executable and start time do not match the approved process.'
            }
            $result.detail = "Process ID $ProcessId"
        }
        'QuarantineFile' {
            $result.target = Get-SamplePath $FilePath
            Assert-Hash $result.target $Sha256
            $result.sha256 = $Sha256.ToLowerInvariant()
            $result.file_acl = (Get-Acl -LiteralPath $result.target).Sddl
        }
        'RestoreFile' { $result.target = Get-SamplePath $prior.target -AllowMissing }
        'BlockPeerIP' {
            if ($PeerIP -notmatch '^192\.168\.217\.([1-9][0-9]{0,2})$' -or
                [int] $Matches[1] -gt 254 -or $PeerIP -in '192.168.217.2', $address) {
                throw 'Select a single VMnet2 peer address outside the protected gateway and endpoint addresses.'
            }
            $result.target = $PeerIP
        }
    }
    if (-not $Apply) { $result | ConvertTo-Json -Depth 4; return }

    if (-not (Test-Path -LiteralPath $state)) { New-Item -ItemType Directory -Path $state | Out-Null }
    Assert-PlainItem (Get-Item -LiteralPath $state)
    $stateAcl = [Security.AccessControl.DirectorySecurity]::new()
    $stateAcl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    Set-Acl -LiteralPath $state -AclObject $stateAcl
    if (Test-Path -LiteralPath (Join-Path $state "$ActionId.json")) { throw 'The action ID is already recorded.' }
    $result.status = 'pending'
    Save-Result $result
    $recorded = $true

    switch ($Action) {
        'Isolate' {
            if (Test-Path -LiteralPath $isolationOwner) { throw 'The adapter already has an isolation owner.' }
            [IO.File]::WriteAllText($isolationOwner, $ActionId.ToString())
            Disable-NetAdapter -InputObject $adapter -Confirm:$false
            if ((Get-LabAdapter).Status -ne 'Disabled') { throw 'Adapter isolation is unverified.' }
        }
        'Release' {
            if ($adapter.Status -eq 'Disabled' -or (Test-Path -LiteralPath $isolationOwner)) {
                if (-not (Test-Path -LiteralPath $isolationOwner) -or
                    [IO.File]::ReadAllText($isolationOwner) -ne $PriorActionId.ToString()) {
                    throw 'This action does not own the current isolation.'
                }
            }
            if ($adapter.Status -eq 'Disabled') { Enable-NetAdapter -InputObject $adapter -Confirm:$false }
            if ((Get-LabAdapter).Status -eq 'Disabled') { throw 'The lab adapter is still disabled.' }
            if (Test-Path -LiteralPath $isolationOwner) { Remove-Item -LiteralPath $isolationOwner }
        }
        'StopProcess' {
            $process.Kill()
            if (-not $process.WaitForExit(5000)) { throw 'Process termination is unverified.' }
        }
        'QuarantineFile' {
            $copy = Join-Path $state "$ActionId.quarantine"
            [IO.File]::Move($result.target, $copy)
            # A same-volume move can preserve the original file ACL. Inherit from the protected store.
            $acl = [Security.AccessControl.FileSecurity]::new()
            $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
            Set-Acl -LiteralPath $copy -AclObject $acl
            Assert-Hash $copy $result.sha256
            if (Test-Path -LiteralPath $result.target) { throw 'The original sample path still exists.' }
        }
        'RestoreFile' {
            $copy = Join-Path $state "$PriorActionId.quarantine"
            if (Test-Path -LiteralPath $copy) {
                Assert-PlainItem (Get-Item -LiteralPath $copy -Force)
                Assert-Hash $copy $result.sha256
                [IO.File]::Move($copy, $result.target)
            }
            Assert-Hash $result.target $result.sha256
            $acl = [Security.AccessControl.FileSecurity]::new()
            $acl.SetSecurityDescriptorSddlForm($prior.file_acl)
            Set-Acl -LiteralPath $result.target -AclObject $acl
        }
        'BlockPeerIP' {
            foreach ($direction in 'Inbound', 'Outbound') {
                $name = "NDR-Endpoint-$ActionId-$direction"
                New-NetFirewallRule -Name $name -DisplayName $name -Direction $direction -Action Block `
                    -InterfaceAlias $adapter.Name -LocalAddress $address -RemoteAddress $result.target -Profile Any | Out-Null
                $live = Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
                if ($live.Enabled -ne 'True' -or $live.Action -ne 'Block') { throw "Rule $name is unverified." }
            }
        }
        'UnblockPeerIP' {
            foreach ($direction in 'Inbound', 'Outbound') {
                $name = "NDR-Endpoint-$PriorActionId-$direction"
                $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
                if ($rule) { $rule | Remove-NetFirewallRule }
                if (Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {
                    throw "Rule $name is still active."
                }
            }
        }
    }
    $result.status = 'verified'
    $result.timestamp = [datetime]::UtcNow.ToString('o')
    Save-Result $result
    $result | ConvertTo-Json -Depth 4
} catch {
    if ($recorded) {
        $result.status = 'failed'
        $result.timestamp = [datetime]::UtcNow.ToString('o')
        $result.detail = $_.Exception.Message
        Save-Result $result
    }
    throw
} finally {
    if ($process) { $process.Dispose() }
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
