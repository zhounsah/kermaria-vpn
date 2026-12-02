[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
$proof = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'local-export.json') -Raw | ConvertFrom-Json
$pki = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'pki-server-observation.json') -Raw | ConvertFrom-Json
if ($proof.step -cne 'L2Profile' -or [string]$proof.observedRevision -cne '5' -or
    $proof.profileFile -cne 'C:\Kermaria-P0-Staging\ssl-p0-l2-r5.json' -or
    $proof.profileSha256 -notmatch '^[A-F0-9]{64}$' -or $pki.serverSha256 -notmatch '^[A-F0-9]{64}$') { throw 'Preuve de profil invalide.' }
$guest=Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'
$source=& $guest -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $proof -ScriptBlock {
    param($proof)
    $item=Get-Item -LiteralPath $proof.profileFile
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 65536 -or
        (Get-FileHash -LiteralPath $item.FullName).Hash -cne $proof.profileSha256) { throw 'Profil exporté divergent.' }
    [pscustomobject]@{content=[Convert]::ToBase64String([IO.File]::ReadAllBytes($item.FullName)); hash=$proof.profileSha256}
}
$incoming=@{content=$source.content; hash=$source.hash; serverPin=$pki.serverSha256}
$result=& $guest -Role Client -EvidenceDirectory $EvidenceDirectory -ArgumentList $incoming -ScriptBlock {
    param($incoming)
    $ErrorActionPreference = 'Stop'
    $dir='C:\Kermaria-P0-Staging'; $path=Join-Path $dir 'ssl-p0-l2-r5.json'
    $item=Get-Item -LiteralPath $dir
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not (Get-Acl -LiteralPath $dir).AreAccessRulesProtected) { throw 'Répertoire de profil non protégé.' }
    if (-not (Test-Path -LiteralPath $path)) {
        $bytes=[Convert]::FromBase64String($incoming.content)
        $file=[IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $file.Write($bytes,0,$bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    }
    if ((Get-FileHash -LiteralPath $path).Hash -cne $incoming.hash) { throw 'Copie du profil client différente.' }
    $doc=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if (@($doc.Profiles).Count -ne 1 -or [string]$doc.Profiles[0].Revision -cne '5' -or
        $doc.Profiles[0].TlsServerCertificateSha256 -ine $incoming.serverPin -or
        $doc.Profiles[0].RevocationListUrl -cne 'http://192.0.2.1:8085/p0.crl') { throw 'Cible TLS ou révocation différente.' }
    $profile=$doc.Profiles[0]
    $rootBytes=[Convert]::FromBase64String($profile.TrustedRootDerBase64)
    $hasher=[Security.Cryptography.SHA256]::Create()
    try { $rootHash=[BitConverter]::ToString($hasher.ComputeHash($rootBytes)).Replace('-','') } finally { $hasher.Dispose() }
    if ($rootHash -ine $profile.RootSha256) { throw 'Autorité du profil incohérente.' }
    if (-not ('P0NativePipe' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class P0NativePipe {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}
'@
    }
    function Invoke-ClientPipe([string]$operation,[hashtable]$fields=@{}) {
        $rights=[IO.Pipes.PipeAccessRights]'ReadData, WriteData, ReadAttributes, ReadExtendedAttributes, ReadPermissions, Synchronize'
        $pipe=[IO.Pipes.NamedPipeClientStream]::new('.', 'KermariaVpnClientControlV1', $rights,
            [IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Impersonation,[IO.HandleInheritability]::None)
        try {
            $pipe.Connect(10000); [uint32]$server=0
            $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnClientService'"
            if (-not [P0NativePipe]::GetNamedPipeServerProcessId($pipe.SafePipeHandle,[ref]$server) -or
                $server -eq 0 -or $service.ProcessId -ne $server -or $service.State -ne 'Running' -or
                $service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')) { throw 'Identité du service client non confirmée.' }
            $reader=[IO.StreamReader]::new($pipe,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
            $writer=[IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false,$true),4096,$true)
            try {
                $challenge=$reader.ReadLineAsync()
                if (-not $challenge.Wait(4000) -or $challenge.Result -notmatch '^[a-fA-F0-9]{64}$') { throw 'Défi du service invalide.' }
                $message=@{Version=1; Challenge=$challenge.Result; Operation=$operation} + $fields
                $writer.WriteLine(($message | ConvertTo-Json -Depth 10 -Compress)); $writer.Flush()
                $response=$reader.ReadLineAsync()
                if (-not $response.Wait(30000) -or $response.Result.Length -gt 131072) { throw 'Réponse de service indisponible.' }
                $reply=$response.Result | ConvertFrom-Json
                if ($reply.Version -ne 1 -or $reply.Mode -cne 'ACTIVE_CANDIDATE') { throw 'Contrat client différent.' }
                return $reply
            } finally { $reader.Dispose(); $writer.Dispose() }
        } finally { $pipe.Dispose() }
    }
    $info=Invoke-ClientPipe 'ClientInfo'
    if ($info.State -cne 'Idle') { throw 'Le service client est déjà actif ou en erreur.' }
    $review=Invoke-ClientPipe 'ReviewCommercialProfile' @{ProfileImport=@{FilePath=$path}}
    if ($review.Result -cne 'import_reviewed') {
        return [pscustomobject]@{computer=$env:COMPUTERNAME; step='review'; result=$review.Result; error=$review.ImportError; profileSha256=$incoming.hash; state=$info.State}
    }
    $v=$review.ImportReview
    if ($v.Organization -cne 'ssl-p0-org' -or $v.Hub -cne 'ssl-p0-hub' -or
        $v.Server -cne 'vpn.ssl-p0.test' -or $v.Authentication -cne 'DirectoryPassword' -or -not $v.EthernetDhcp -or
        $v.RootSha256 -ine $rootHash -or $v.ServerCertificateSha256 -ine $incoming.serverPin -or
        $v.CrlUrl -cne 'http://192.0.2.1:8085/p0.crl' -or $v.ProfileHash -notmatch '^[A-F0-9]{64}$' -or
        $v.Token -notmatch '^[A-F0-9]{64}$' -or [DateTimeOffset]$v.ExpiresAt -le [DateTimeOffset]::UtcNow) { throw 'Revue du service différente de la cible.' }
    $import=Invoke-ClientPipe 'ImportCommercialProfile' @{ProfileImport=@{ReviewToken=$v.Token}}
    [pscustomobject]@{computer=$env:COMPUTERNAME; utc=[DateTimeOffset]::UtcNow.ToString('o'); step='import'; result=$import.Result; error=$import.ImportError;
        profileSha256=$incoming.hash; profileHash=$v.ProfileHash; rootSha256=$v.RootSha256; serverSha256=$v.ServerCertificateSha256;
        organization=$v.Organization; hub=$v.Hub; authentication=$v.Authentication; ethernetDhcp=$v.EthernetDhcp; crlUrl=$v.CrlUrl}
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'client-import-r5.json') -Encoding utf8
$result | ConvertTo-Json -Depth 8
if ($result.result -cne 'profile_imported') { throw 'Import du profil r5 refusé ou non confirmé.' }
