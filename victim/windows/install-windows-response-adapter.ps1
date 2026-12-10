#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ControllerPublicKey,
    [string] $OpenSshMsi
)

$ErrorActionPreference = 'Stop'
$config = [ordered]@{
    asset_id = 'sandbox'; hostname = 'SANDBOX'; adapter_mac = '00-0C-29-56-8A-9C'
    target = 'sandbox-lan'; observed_ip = '192.168.217.130'; management_ip = '192.168.230.131'; max_ttl = 120
}
$user = 'ndr-response'
$homeDir = Join-Path $env:ProgramData 'NDR-WindowsAdapter'
$sshDir = Join-Path $env:ProgramData 'ssh'
$settingsPath = Join-Path $sshDir 'sshd_config'
$ruleName = 'NDR-WindowsAdapter-SSH'
$adminSid = [Security.Principal.SecurityIdentifier] 'S-1-5-32-544'

$key = (Get-Content -LiteralPath $ControllerPublicKey -Raw).Trim()
if ($key -notmatch '\Assh-ed25519 [A-Za-z0-9+/]+={0,2}( [^\r\n]+)?\z') { throw 'Expected one ED25519 public key.' }
$ifaces = @(Get-NetAdapter | Where-Object MacAddress -eq $config.adapter_mac)
if ($env:COMPUTERNAME -ne $config.hostname -or $ifaces.Count -ne 1 -or $ifaces[0].Status -ne 'Up' -or
    -not (Get-NetIPAddress -InterfaceIndex $ifaces[0].ifIndex -AddressFamily IPv4 |
        Where-Object IPAddress -eq $config.observed_ip)) {
    throw 'Run the installer on WindowsSandbox with its VMnet2 IP configured.'
}
$iface = $ifaces[0]
if ((Get-LocalUser -Name $user -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $homeDir)) {
    throw 'The dedicated account name is already in use.'
}

$systemSsh = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'
$packageSsh = Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe'
$installedForAdapter = -not (Get-Service sshd -ErrorAction SilentlyContinue)
if ($installedForAdapter) {
    if ($OpenSshMsi) {
        $msi = (Resolve-Path -LiteralPath $OpenSshMsi).Path
        $signature = Get-AuthenticodeSignature -LiteralPath $msi
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
            throw 'Expected a valid Microsoft-signed OpenSSH installer.'
        }
        $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" `
            -ArgumentList "/i `"$msi`" ADDLOCAL=Server /qn /norestart" -WindowStyle Hidden -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "OpenSSH MSI returned $($process.ExitCode)." }
    } else {
        Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
    }
    Stop-Service sshd
}
$sshd = if (Test-Path -LiteralPath $packageSsh) { $packageSsh } else { $systemSsh }
if (-not (Test-Path -LiteralPath $sshd)) { throw 'Install OpenSSH Server before enrolling.' }
if ((Get-Service sshd).Status -eq 'Running' -and
    (-not (Test-Path -LiteralPath $settingsPath) -or
     (Get-Content -LiteralPath $settingsPath -TotalCount 1) -ne '# Managed by NDR-WindowsAdapter')) {
    throw 'An unmanaged OpenSSH service is active.'
}

foreach ($directory in @($homeDir, (Join-Path $homeDir 'journal'), (Join-Path $homeDir 'inbox'))) {
    $item = New-Item -ItemType Directory -Path $directory -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Response folder cannot be a reparse point.' }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    Set-Acl -LiteralPath $directory -AclObject $acl
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows-response-adapter.ps1') -Destination $homeDir -Force
$config | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $homeDir 'endpoint.json') -Encoding ASCII
Set-Content -LiteralPath (Join-Path $homeDir 'authorized_keys') -Value $key -Encoding ASCII
$dispatchArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Dispatch' -f `
    (Join-Path $homeDir 'windows-response-adapter.ps1')
$dispatchAction = New-ScheduledTaskAction `
    -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $dispatchArgs
$dispatchSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 3)
Register-ScheduledTask -TaskName 'NDR-WinResponseDispatch' -Action $dispatchAction `
    -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $dispatchSettings -User 'SYSTEM' -RunLevel Highest -Force |
    Out-Null

if (-not (Get-LocalUser -Name $user -ErrorAction SilentlyContinue)) {
    $secret = 'Ndr!' + [guid]::NewGuid().ToString('N') + '?1'
    $password = ConvertTo-SecureString $secret -AsPlainText -Force
    New-LocalUser -Name $user -Password $password -PasswordNeverExpires -UserMayNotChangePassword |
        Add-LocalGroupMember -SID $adminSid
}

$sessionPath = "$homeDir\windows-response-adapter.ps1".Replace('\', '/')
$keysPath = "$homeDir\authorized_keys".Replace('\', '/')
$shell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe".Replace('\', '/')
$settings = @"
# Managed by NDR-WindowsAdapter
Port 22
ListenAddress $($config.observed_ip)
AllowUsers $user@$($config.management_ip)
AuthenticationMethods publickey
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile $keysPath
AllowAgentForwarding no
AllowTcpForwarding no
DisableForwarding yes
PermitTTY no
ForceCommand $shell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $sessionPath
"@
New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
if (Test-Path -LiteralPath $settingsPath) {
    $old = Get-Content -LiteralPath $settingsPath -TotalCount 1
    if ($old -ne '# Managed by NDR-WindowsAdapter') {
        $backup = Join-Path $sshDir 'sshd_config.before-ndr'
        if (-not (Test-Path -LiteralPath $backup)) { Copy-Item -LiteralPath $settingsPath -Destination $backup }
    }
}
& (Join-Path (Split-Path $sshd) 'ssh-keygen.exe') -A
if ($LASTEXITCODE -ne 0) { throw 'OpenSSH host key provisioning failed.' }
$candidate = Join-Path $sshDir 'sshd_config.ndr-candidate'
Set-Content -LiteralPath $candidate -Value $settings -Encoding ASCII
& $sshd -t -f $candidate
if ($LASTEXITCODE -ne 0) { throw 'OpenSSH rejected the dedicated endpoint configuration.' }
Move-Item -LiteralPath $candidate -Destination $settingsPath -Force

# WindowsSandbox has a static LAN address. Install only the route needed for ELK.
$destination = "$($config.management_ip)/32"
$routes = @(Get-NetRoute -DestinationPrefix $destination -ErrorAction SilentlyContinue)
if ($routes | Where-Object { $_.InterfaceIndex -ne $iface.ifIndex -or $_.NextHop -ne '192.168.217.2' }) {
    throw 'An unmanaged route to ELK already exists.'
}
if (-not $routes) {
    New-NetRoute -DestinationPrefix $destination -InterfaceIndex $iface.ifIndex -NextHop '192.168.217.2' | Out-Null
}
$baseRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
if ($baseRule) { $baseRule | Disable-NetFirewallRule }
$rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
if ($rule) { $rule | Remove-NetFirewallRule }
New-NetFirewallRule -Name $ruleName -DisplayName 'NDR lab OpenSSH from ELK' -Direction Inbound -Action Allow `
    -Protocol TCP -LocalPort 22 -InterfaceAlias $iface.Name -LocalAddress $config.observed_ip `
    -RemoteAddress $config.management_ip -Profile Any | Out-Null
Set-Service sshd -StartupType Automatic
Restart-Service sshd
if ((Get-Service sshd).Status -ne 'Running') { throw 'Endpoint SSH service failed to start.' }
Get-Content -LiteralPath (Join-Path $sshDir 'ssh_host_ed25519_key.pub')
