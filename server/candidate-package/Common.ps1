$ErrorActionPreference='Stop'
function Assert-CandidateMachine([guid]$ExpectedMachineUuid) {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    if(-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Administrateur local requis.'}
    $actual=[guid](Get-CimInstance Win32_ComputerSystemProduct).UUID
    if($ExpectedMachineUuid -eq [guid]::Empty -or $actual -ne $ExpectedMachineUuid){throw 'Machine non autorisée par le dossier de déploiement.'}
    if(-not(Confirm-SecureBootUEFI)){throw 'Secure Boot actif requis.'}
    $actual.ToString('D')
}
function Assert-CandidatePath([string]$Path) {
    if(-not [IO.Path]::IsPathRooted($Path) -or [IO.Path]::GetFullPath($Path) -cne $Path -or $Path.StartsWith('\\')){throw 'Chemin local absolu canonique requis.'}
    if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).DriveType -ne 'Fixed'){throw 'Disque local fixe requis.'}
    for($current=$Path;$current;$current=[IO.Path]::GetDirectoryName($current)) {
        if((Test-Path -LiteralPath $current) -and ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Chemin redirigé refusé.'}
    }
}
function Assert-CandidatePrivate([string]$Path) {
    Assert-CandidatePath $Path
    $acl=Get-Acl -LiteralPath $Path
    if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Propriétaire ou protection du dossier non fiable.'}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Dossier accessible à une identité non autorisée.'}
    }
}
function Assert-CandidateTree([string]$Path) {
    Assert-CandidatePath $Path
    $pending=[Collections.Generic.Queue[string]]::new();$pending.Enqueue($Path)
    while($pending.Count){foreach($item in Get-ChildItem -LiteralPath $pending.Dequeue() -Force){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Arborescence redirigée refusée.'};if($item.PSIsContainer){$pending.Enqueue($item.FullName)}}}
}
function Assert-CandidateModule([string]$Installed,[string]$Published) {
    Assert-CandidateTree $Installed;Assert-CandidateTree $Published
    $files=@(Get-ChildItem -LiteralPath $Published -Recurse -File)
    $actual=@(Get-ChildItem -LiteralPath $Installed -Recurse -File)
    if($files.Count -ne $actual.Count){throw 'Fichiers installés non revendiqués par le paquet.'}
    foreach($file in $files){$relative=$file.FullName.Substring($Published.Length+1);$target=Join-Path $Installed $relative;if(-not(Test-Path -LiteralPath $target) -or (Get-FileHash -LiteralPath $target).Hash -ne (Get-FileHash -LiteralPath $file.FullName).Hash){throw 'Programme installé différent du paquet.'}}
}
function New-CandidatePrivate([string]$Path) {
    Assert-CandidatePath $Path
    if(Test-Path -LiteralPath $Path){Assert-CandidatePrivate $Path;return}
    New-Item -ItemType Directory -Path $Path -Force|Out-Null
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Protection du dossier non appliquée.'}
    Assert-CandidatePrivate $Path
}
function Read-CandidateJson([string]$Path) {
    Assert-CandidatePath $Path
    if((Get-Item -LiteralPath $Path).Length -gt 262144){throw 'Document de configuration trop grand.'}
    ConvertFrom-Json -InputObject (Get-Content -LiteralPath $Path -Raw -Encoding UTF8)
}
function Assert-CandidateBundle([string]$Directory,[string]$TrustedCodeSignerThumbprint) {
    Assert-CandidatePath $Directory
    $manifestPath=Join-Path $Directory 'manifest.json'
    $signaturePath=Join-Path $Directory 'manifest.p7s'
    Assert-CandidatePath $manifestPath;Assert-CandidatePath $signaturePath
    if((Get-Item -LiteralPath $manifestPath).Length -gt 2MB -or (Get-Item -LiteralPath $signaturePath).Length -gt 64KB){throw 'Signature ou manifeste trop grand.'}
    try{Add-Type -AssemblyName System.Security.Cryptography.Pkcs}catch{Add-Type -AssemblyName System.Security}
    $content=[Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes($manifestPath))
    $cms=[Security.Cryptography.Pkcs.SignedCms]::new($content,$true)
    $cms.Decode([IO.File]::ReadAllBytes($signaturePath));$cms.CheckSignature($true)
    if($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ne $TrustedCodeSignerThumbprint){throw 'Signataire de manifeste non approuvé.'}
    $manifest=Read-CandidateJson $manifestPath
    if($manifest.schema -ne 'kermaria-candidate-package-v1' -or $manifest.scope -ne 'PREPRODUCTION_CANDIDATE' -or @($manifest.files).Count -lt 3){throw 'Paquet candidat non reconnu.'}
    $entries=@{}
    foreach($entry in $manifest.files) {
        if([IO.Path]::IsPathRooted($entry.path) -or $entry.path -match '(^|[\\/])\.\.([\\/]|$)' -or $entry.path -match ':'){throw 'Chemin de manifeste invalide.'}
        $path=[IO.Path]::GetFullPath((Join-Path $Directory $entry.path))
        if(-not $path.StartsWith($Directory+'\',[StringComparison]::OrdinalIgnoreCase) -or $entries.ContainsKey($path)){throw 'Entrée de manifeste ambiguë.'}
        $entries[$path]=$true
        Assert-CandidatePath $path
        if((Get-FileHash -LiteralPath $path).Hash -ne $entry.sha256){throw 'Empreinte de paquet non conforme.'}
        if($entry.codeSigned) {
            $sig=Get-AuthenticodeSignature -LiteralPath $path
            if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint){throw 'Signature ou signataire du paquet non conforme.'}
        }
    }
    $manifest
}
function Write-CandidateAudit([string]$Path,[string]$Action,[string]$Result) {
    [ordered]@{utc=[DateTimeOffset]::UtcNow.ToString('o');scope='PREPRODUCTION_CANDIDATE';actor=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;action=$Action;result=$Result}|ConvertTo-Json -Compress|Add-Content -LiteralPath $Path -Encoding UTF8
}
