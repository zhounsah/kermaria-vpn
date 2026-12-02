[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$signer='77931DA59EA5084AA8538C084B816C2CBFEEA034'
$source=Resolve-Path '.tmp/ssl01/dad24c3c-versioned-publish/Kermaria.Agent.dll'
$provenance=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-signed-provenance.json') -Raw | ConvertFrom-Json
if($provenance.sourceCommit -cne 'dad24c3c6080fb4a8826a3a5565f483184c40e67' -or $provenance.signer -cne $signer){throw 'Provenance du candidat différente.'}
$entry=@($provenance.files | Where-Object path -CEQ 'Kermaria.Agent.dll')
if($entry.Count -ne 1 -or (Get-FileHash -LiteralPath $source).Hash -cne $entry[0].sha256){throw 'Empreinte du candidat différente.'}
$sig=Get-AuthenticodeSignature -LiteralPath $source
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $signer){throw 'Signature locale refusée.'}
$receipt=Get-Content -LiteralPath '.tmp/ssl-lead/receipts/vm-created-CLIENT.json' -Raw | ConvertFrom-Json
$id=[guid]::Empty
if($receipt.name -cne 'KVP-SSL-P0-CLIENT' -or $receipt.computer -cne 'KVP-P0-CLIENT' -or
    -not [guid]::TryParse($receipt.id,[ref]$id) -or $id -eq [guid]::Empty){throw 'Reçu de VM invalide.'}
$privateRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
$credentialPath=Join-Path $privateRoot 'Client.cred.xml'
foreach($path in @($privateRoot,$credentialPath)){
    $item=Get-Item -LiteralPath $path; $acl=Get-Acl -LiteralPath $path
    $operator=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($path -eq $privateRoot -and -not $acl.AreAccessRulesProtected) -or
        @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($operator,'S-1-5-18')}).Count){throw 'Coffre de recette non reconnu.'}
}
$credential=Import-Clixml -LiteralPath $credentialPath
if($credential -isnot [pscredential] -or $credential.UserName -cne 'KVP-P0-CLIENT\KvpP0Admin'){throw 'Identité invitée incorrecte.'}
$operation=[guid]::NewGuid().ToString('N')
$hostPath='F:\KermariaVPN\VM\SSL-P0\Staging\Kermaria.Agent-dad24c3c-'+$operation+'.dll'
$guestDir='C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-'+$operation
$output=Join-Path $EvidenceDirectory 'password-reconnect-component-staged.json'
if(Test-Path -LiteralPath $output){throw 'Reçu de staging existant.'}
$session=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try{
    Invoke-Command -Session $session -ArgumentList $hostPath -ScriptBlock {param($path) if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or (Test-Path -LiteralPath $path)){throw 'Hôte ou cible incorrects.'}; if((Get-Item -LiteralPath (Split-Path -Parent $path)).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Staging hôte redirigé.'}}
    Copy-Item -LiteralPath $source -Destination $hostPath -ToSession $session -ErrorAction Stop
    $request=@{id=$id;hostPath=$hostPath;guestDir=$guestDir;hash=$entry[0].sha256;signer=$signer;operation=$operation}
    $result=Invoke-Command -Session $session -ArgumentList $request,$credential -ScriptBlock {
        param($request,$credential)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'Hôte Hyper-V incorrect.'}
        $vm=Get-VM -Id $request.id
        if($vm.Name -cne 'KVP-SSL-P0-CLIENT' -or $vm.State -ne 'Running'){throw 'VM P0 incorrecte.'}
        $adapters=@(Get-VMNetworkAdapter -VM $vm)
        if($adapters.Count -ne 1 -or $adapters[0].SwitchName -cne 'KVP-SSL-P0-TRANSPORT'){throw 'Réseau invité différent.'}
        $switch=Get-VMSwitch -Id $adapters[0].SwitchId
        if($switch.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -All | Where-Object {$_.SwitchId -eq $switch.Id -and $_.VMName -notin @('KVP-SSL-P0-CLIENT','KVP-SSL-P0-SERVER','KVP-SSL-P0-PEER')}).Count){throw 'Isolation réseau non confirmée.'}
        $hs=Get-AuthenticodeSignature -LiteralPath $request.hostPath
        if((Get-FileHash -LiteralPath $request.hostPath).Hash -cne $request.hash -or $hs.Status -ne 'Valid' -or $hs.SignerCertificate.Thumbprint -cne $request.signer){throw 'Copie hôte non vérifiée.'}
        $guest=New-PSSession -VMId $vm.Id -Credential $credential
        try{
            Invoke-Command -Session $guest -ArgumentList $request.guestDir -ScriptBlock {
                param($path)
                if($env:COMPUTERNAME -cne 'KVP-P0-CLIENT' -or -not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Identité invitée incorrecte.'}
                if(@(Get-CimInstance Win32_Process -Filter "Name LIKE 'TapReleaseProbe%'").Count){throw 'Sonde encore active.'}
                $parent=Get-Item -LiteralPath 'C:\Kermaria-P0-Staging'; $parentAcl=Get-Acl -LiteralPath $parent.FullName
                if($path -notmatch '^C:\\Kermaria-P0-Staging\\PasswordReconnect-dad24c3c-[0-9a-f]{32}$' -or
                    ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $parentAcl.AreAccessRulesProtected -or
                    $parentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544') -or
                    @($parentAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
                        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and
                        ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')
                    }).Count -or (Test-Path -LiteralPath $path)){throw 'Staging existant, non protégé ou redirigé.'}
                $security=[Security.AccessControl.DirectorySecurity]::new();$security.SetAccessRuleProtection($true,$false)
                $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
                foreach($sid in @('S-1-5-18','S-1-5-32-544')){$rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow');$security.AddAccessRule($rule)}
                [IO.Directory]::CreateDirectory($path,$security) | Out-Null
                $acl=Get-Acl -LiteralPath $path
                if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne 'S-1-5-32-544'){throw 'ACL du staging non confirmée.'}
            }
            Copy-Item -LiteralPath $request.hostPath -Destination (Join-Path $request.guestDir 'candidate.dll') -ToSession $guest -ErrorAction Stop
            Invoke-Command -Session $guest -ArgumentList $request -ScriptBlock {
                param($request)
                $path=Join-Path $request.guestDir 'candidate.dll'; $sig=Get-AuthenticodeSignature -LiteralPath $path
                if((Get-FileHash -LiteralPath $path).Hash -cne $request.hash -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $request.signer){throw 'Candidat invité non vérifié.'}
                [pscustomobject]@{computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');operation=$request.operation;guestDir=$request.guestDir;candidateSha256=$request.hash;signature=$sig.Status.ToString();signer=$sig.SignerCertificate.Thumbprint;hostPath=$request.hostPath}
            }
        }finally{Remove-PSSession -Session $guest}
    }
}finally{Remove-PSSession -Session $session}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $output -Encoding utf8
$result | ConvertTo-Json -Depth 6
