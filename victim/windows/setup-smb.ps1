#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string] $Account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
)

$ErrorActionPreference = 'Stop'
$labAddress = '192.168.217.130'
$labSubnet = '192.168.217.0/24'
$shareName = 'NDR-SMB'
$sharePath = Join-Path $env:ProgramData 'NDR\SMB-Test'
$ruleName = 'NDR-SMB-VMnet2'

$adapters = @(Get-NetAdapter | Where-Object MacAddress -eq '00-0C-29-56-8A-9C')
if ($adapters.Count -ne 1 -or $adapters[0].Status -ne 'Up') {
    throw 'Run this on WindowsSandbox with its VMware network adapter connected to VMnet2.'
}
$adapter = $adapters[0]
$accountId = ([Security.Principal.NTAccount]::new($Account)).Translate([Security.Principal.SecurityIdentifier])
$share = Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue
if ($share) {
    $grants = @(Get-SmbShareAccess -Name $shareName)
    if ($share.Path -ne $sharePath -or $grants.Count -ne 1 -or
        $grants[0].AccessControlType -ne 'Allow' -or $grants[0].AccessRight -ne 'Read' -or
        ([Security.Principal.NTAccount]::new($grants[0].AccountName)).Translate([Security.Principal.SecurityIdentifier]) -ne $accountId) {
        throw 'The existing NDR-SMB share has a different path or access policy.'
    }
}

$allIPv4 = @(Get-NetIPAddress -AddressFamily IPv4)
$labIp = $allIPv4 | Where-Object IPAddress -eq $labAddress
if ($labIp -and ($labIp.InterfaceIndex -ne $adapter.ifIndex -or $labIp.PrefixLength -ne 24)) {
    throw 'The lab IP is already configured on a different interface or prefix.'
}
if ($allIPv4 | Where-Object {
        $_.InterfaceIndex -eq $adapter.ifIndex -and $_.PrefixOrigin -eq 'Manual' -and $_.IPAddress -ne $labAddress
    }) {
    throw 'The lab adapter already has a different static IPv4 address.'
}
if (-not $labIp) {
    New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $labAddress -PrefixLength 24 | Out-Null
}

New-Item -ItemType Directory -Path $sharePath -Force | Out-Null
$fixture = Join-Path $sharePath 'ndr-test.txt'
if (-not (Test-Path -LiteralPath $fixture)) {
    Set-Content -LiteralPath $fixture -Encoding ASCII -Value 'NDR lab SMB test file. This file contains synthetic data.'
}
$acl = Get-Acl -LiteralPath $sharePath
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $accountId, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl -LiteralPath $sharePath -AclObject $acl

Start-Service -Name LanmanServer
if (-not $share) {
    New-SmbShare -Name $shareName -Path $sharePath -ReadAccess $Account | Out-Null
}
$firewall = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
if ($firewall) {
    $firewall | Set-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -Profile Any `
        -InterfaceAlias $adapter.Name -Protocol TCP -LocalPort 445 -LocalAddress $labAddress -RemoteAddress $labSubnet
} else {
    New-NetFirewallRule -Name $ruleName -DisplayName 'NDR lab SMB (VMnet2)' `
        -Enabled True -Direction Inbound -Action Allow -Profile Any -InterfaceAlias $adapter.Name `
        -Protocol TCP -LocalPort 445 -LocalAddress $labAddress -RemoteAddress $labSubnet | Out-Null
}

[pscustomobject]@{
    Share = "\\$labAddress\$shareName"
    Account = $Account
    Fixture = $fixture
    Tcp445Listening = [bool](Get-NetTCPConnection -LocalPort 445 -State Listen -ErrorAction SilentlyContinue)
}
