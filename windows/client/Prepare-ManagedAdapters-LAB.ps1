#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Mode,
    [Parameter(Mandatory)][guid]$ExpectedGuestSmbiosUuid,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]{1,64}$')][string]$OrganizationId,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]{1,64}$')][string]$MachineId,
    [Parameter(Mandatory)][guid]$EnrollmentId,
    [Parameter(Mandatory)][uri]$Endpoint,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ServerCertificateSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ClientCertificateSha256,
    [Parameter(Mandatory)][string]$AgentPath,
    [string]$EthernetBindingsPath
)
$ErrorActionPreference = 'Stop'
$system = Get-CimInstance Win32_ComputerSystem
$actual = [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID
if ($ExpectedGuestSmbiosUuid -eq [guid]::Empty -or $EnrollmentId -eq [guid]::Empty -or
    $actual -ne $ExpectedGuestSmbiosUuid -or $system.Manufacturer -ne 'Microsoft Corporation' -or
    $system.Model -ne 'Virtual Machine' -or !$system.HypervisorPresent -or $env:COMPUTERNAME -match '^(RDC-07|SRV-01|KERMARIA)') {
    throw 'VM Hyper-V de laboratoire et identité SMBIOS explicites requises.'
}
if (!$Endpoint.IsAbsoluteUri -or $Endpoint.Scheme -ne 'wss' -or $Endpoint.UserInfo -or $Endpoint.Fragment) {
    throw 'Point de gestion WSS absolu sans identifiant ni fragment requis.'
}
$agent = Get-Item -LiteralPath $AgentPath
if ($agent.Name -ne 'Kermaria.Agent.exe' -or ($agent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $agent.FullName.StartsWith('\\') -or (Get-Service KermariaVpnTunnel -ErrorAction SilentlyContinue).Status -eq 'Running') {
    throw 'Agent local attendu et service Tunnel arrêté requis avant provisionnement.'
}
$certificate = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object {
    $_.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -eq $ClientCertificateSha256
})
if ($certificate.Count -ne 1 -or !$certificate[0].HasPrivateKey -or $certificate[0].NotAfter -le (Get-Date) -or
    $certificate[0].NotBefore -gt (Get-Date)) { throw 'Certificat machine avec clé privée valide absent.' }
$root = Join-Path $env:ProgramData 'KermariaVpnL3Active\ManagedAdapters'
if (Test-Path -LiteralPath $root) { throw 'Gestion déjà provisionnée. Préserver le journal et effectuer une migration explicite.' }
for ($parent = Split-Path $root; $parent; $parent = Split-Path $parent) {
    if ((Test-Path -LiteralPath $parent) -and ((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Parent redirigé interdit.'
    }
}
$settings = [ordered]@{
    schema = 'kermaria-managed-adapters-v1'
    scope = @{ organization_id = $OrganizationId; machine_id = $MachineId; enrollment_id = $EnrollmentId.ToString('D') }
    endpoint = $Endpoint.AbsoluteUri
    server_certificate_sha256 = $ServerCertificateSha256.ToUpperInvariant()
    client_certificate_sha256 = $ClientCertificateSha256.ToUpperInvariant()
    lab_guest_smbios_uuid = $actual.ToString('D')
}
if ($EthernetBindingsPath) {
    $bindingsFile = Get-Item -LiteralPath $EthernetBindingsPath
    if ($bindingsFile.Length -gt 65536 -or ($bindingsFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Rattachements Ethernet invalides.' }
    $settings.lab_ethernet_bindings = @(Get-Content -LiteralPath $bindingsFile.FullName -Raw | ConvertFrom-Json)
}
if (!$PSCmdlet.ShouldProcess($root, 'Provisionner le canal et initialiser le journal LAB_ONLY')) { return }
New-Item -ItemType Directory -Path $root | Out-Null
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
Set-Acl -LiteralPath $root -AclObject $acl
$path = Join-Path $root 'managed-channel.json'
$settings | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $path -Encoding utf8
& $agent.FullName --initialize-managed-adapters
if ($LASTEXITCODE -ne 0) { throw 'Initialisation refusée. Conserver le dossier pour diagnostic ; ne pas démarrer le service.' }
[pscustomobject]@{ Mode = $Mode; State = 'Provisioned'; ServiceStarted = $false; Directory = $root }
