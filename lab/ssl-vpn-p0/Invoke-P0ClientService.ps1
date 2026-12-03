[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][ValidateSet('Status','Connect','Disconnect')][string]$Action,
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedProfileHash = 'C576100720AB9021B8F0280C62B786E6E73E24DA068246EDD65757EABC3A1707',
    [ValidateSet('Original','Rotated')][string]$CredentialVariant = 'Original',
    [switch]$ExpectDenied
)
$ErrorActionPreference = 'Stop'
function Assert-P0AdmissionDenied {
    param([Parameter(Mandatory)]$Result)
    if ($Result.operationResult -cne 'accepted' -or $Result.state -cne 'Faulted' -or $Result.transport) {
        throw 'Connexion non établie non confirmée.'
    }
    $version = $null
    if (-not [version]::TryParse([string]$Result.version, [ref]$version)) {
        throw 'Version client inconnue : cause du refus non établie.'
    }
    $reason = $Result.session.DisconnectReason
    if ($version -lt [version]'1.0.17' -and $reason -ceq 'authorization_denied_or_revoked') {
        throw 'Connexion refusée : statut historique ambigu entre TLS, authentification et autorisation ; révocation non prouvée.'
    }
    if ($version -ge [version]'1.0.17' -and $reason -ceq 'authentication_or_security_failure') {
        throw 'Connexion refusée : échec TLS ou authentification non distingué ; refus du compte ou révocation non prouvés.'
    }
    throw "Connexion non établie : aucun refus d’admission distinct et vérifiable dans ce statut."
}
$credential = $null
if ($Action -eq 'Connect') {
    $name = if ($CredentialVariant -eq 'Rotated') {'ProductPassword-Rotated.cred.xml'} else {'ProductPassword.cred.xml'}
    $root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
    $path = Join-Path $root $name
    if (-not (Get-Acl -LiteralPath (Split-Path -Parent $path)).AreAccessRulesProtected) { throw 'Stockage DPAPI P0 non protégé.' }
    $credential = Import-Clixml -LiteralPath $path
    if ($credential -isnot [pscredential] -or $credential.UserName -cne 'p0user') { throw 'Compte VPN P0 non reconnu.' }
}
$request = @{ action=$Action; credential=$credential; profileHash=$ExpectedProfileHash; credentialVariant=$CredentialVariant }
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Client -EvidenceDirectory $EvidenceDirectory -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -cne 'KVP-P0-CLIENT') { throw 'Client de qualification non reconnu.' }
    if (-not ('P0NativePipe' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class P0NativePipe
{
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}
'@
    }
    Add-Type -AssemblyName System.Security
    function Invoke-ClientPipe([string]$operation,[hashtable]$fields = @{}) {
        $rights = [IO.Pipes.PipeAccessRights]'ReadData, WriteData, ReadAttributes, ReadExtendedAttributes, ReadPermissions, Synchronize'
        $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'KermariaVpnClientControlV1', $rights,
            [IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Impersonation,[IO.HandleInheritability]::None)
        try {
            try { $pipe.Connect(10000) }
            catch { throw "Canal de contrôle indisponible pour $operation." }
            [uint32]$server = 0
            $service = Get-CimInstance Win32_Service -Filter "Name='KermariaVpnClientService'"
            if (-not [P0NativePipe]::GetNamedPipeServerProcessId($pipe.SafePipeHandle, [ref]$server) -or $server -eq 0 -or
                $service.ProcessId -ne $server -or $service.State -ne 'Running' -or $service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')) {
                throw 'Identité du service client non confirmée.'
            }
            $reader = [IO.StreamReader]::new($pipe,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
            $writer = [IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false,$true),4096,$true)
            try {
                $challengeTask = $reader.ReadLineAsync()
                if (-not $challengeTask.Wait(4000) -or $challengeTask.Result -notmatch '^[a-fA-F0-9]{64}$') {
                    throw "Défi du service non confirmé pour $operation."
                }
                $message = @{Version=1; Challenge=$challengeTask.Result; Operation=$operation} + $fields
                try { $writer.WriteLine(($message | ConvertTo-Json -Depth 10 -Compress)); $writer.Flush() }
                finally { $message = $null }
                $responseTask = $reader.ReadLineAsync()
                if (-not $responseTask.Wait(80000) -or $responseTask.Result.Length -gt 131072) { throw 'Réponse du service client indisponible.' }
                $response = $responseTask.Result | ConvertFrom-Json
                if ($response.Version -ne 1 -or $response.Mode -cne 'ACTIVE_CANDIDATE') { throw 'Contrat du service client différent.' }
                return $response
            } finally { $writer.Dispose(); $reader.Dispose() }
        } finally { $pipe.Dispose() }
    }
    $info = Invoke-ClientPipe 'ClientInfo'
    $profiles = @($info.Info.Profiles | Where-Object {$_.Name -ceq 'p0user' -and $_.ProfileHash -ieq $request.profileHash})
    if ($profiles.Count -ne 1 -or
        $profiles[0].Organization -cne 'ssl-p0-org' -or $profiles[0].Hub -cne 'ssl-p0-hub' -or
        $profiles[0].Authentication -cne 'DirectoryPassword' -or -not $profiles[0].EthernetDhcp) {
        throw 'Profil importé P0 non confirmé dans le service.'
    }
    $profile = $profiles[0]
    $adapter = Get-NetAdapter -Name 'OpenVPN TAP-Windows6'
    if ([guid]$adapter.InterfaceGuid -ne [guid]'699625BA-FA19-4967-A855-582999631D22') { throw 'Adaptateur de recette différent.' }
    $operationResult = $null
    if ($request.action -eq 'Connect') {
        if ($info.State -notin @('Idle','Faulted') -or ($adapter.MacAddress -replace '-') -cne '7E8D360DFFD7') { throw 'Client actif ou MAC TAP différente.' }
        $plain = [Text.Encoding]::UTF8.GetBytes($request.credential.GetNetworkCredential().Password)
        $protected = $null
        try {
            $protected = [Security.Cryptography.ProtectedData]::Protect($plain,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
            $operationResult = Invoke-ClientPipe 'Connect' @{
                ProfileId=$profile.Id; Protocol=$profile.Protocol; Layer=2; EthernetAdapter=([guid]$adapter.InterfaceGuid).ToString('D')
                ExpectedProfileHash=$profile.ProfileHash
                Credentials=@{Username=('local\' + $request.credential.UserName); ProtectedPassword=[Convert]::ToBase64String($protected)}
            }
        } finally {
            [Array]::Clear($plain,0,$plain.Length)
            if ($protected) { [Array]::Clear($protected,0,$protected.Length) }
        }
    }
    if ($request.action -eq 'Disconnect') {
        $operationResult = Invoke-ClientPipe 'Disconnect'
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(50)
    do {
        $state = Invoke-ClientPipe 'SessionStatus'
        if ($request.action -eq 'Status' -or $state.State -in @('Connected','Idle','Faulted')) { break }
        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $deadline)
    $currentInfo = Invoke-ClientPipe 'ClientInfo'
    $adapter = Get-NetAdapter -Name 'OpenVPN TAP-Windows6'
    $network=@(Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Select-Object IPAddress,PrefixLength,PrefixOrigin)
    $dns=(Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4).ServerAddresses
    [pscustomobject]@{
        computer=$env:COMPUTERNAME; utc=[DateTimeOffset]::UtcNow.ToString('o')
        version=$info.Info.ProductVersion; action=$request.action; operationResult=$operationResult.Result
        profileHash=$profile.ProfileHash; state=$state.State; result=$state.Result; credentialVariant=$request.credentialVariant
        transport=$currentInfo.Transport; started=$currentInfo.ConnectedAt; windowServiceState=$currentInfo.State
        session=$state.Session | Select-Object State,DisconnectReason,Observation
        adapterStatus=$adapter.Status.ToString(); ipv4=$network; dns=$dns
    }
}
$name = 'client-service-' + $Action.ToLowerInvariant() + '.json'
$result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory $name) -Encoding utf8
$result | ConvertTo-Json -Depth 12
if ($Action -eq 'Connect') {
    if ($ExpectDenied) {
        Assert-P0AdmissionDenied -Result $result
    } elseif ($result.operationResult -cne 'accepted' -or $result.state -cne 'Connected') {
        throw 'Connexion par le service Windows non observée.'
    }
}
