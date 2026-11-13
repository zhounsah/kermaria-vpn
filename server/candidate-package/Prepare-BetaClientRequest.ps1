param(
    [Parameter(Mandatory)][string]$BundleDirectory,
    [Parameter(Mandatory)][guid]$ExpectedMachineUuid,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$TrustedCodeSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$RootSha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2

function Assert-RequestSourcePath([string]$Path,[bool]$PrivateLeaf=$true) {
    if(-not [IO.Path]::IsPathRooted($Path) -or [IO.Path]::GetFullPath($Path) -cne $Path -or $Path.StartsWith('\\') -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).DriveType -ne 'Fixed') { throw 'Chemin source local canonique requis.' }
    $trusted=@('S-1-5-18','S-1-5-32-544')
    $ancestors=$trusted+@('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $sensitive=[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
    for($current=$Path;$current;$current=[IO.Path]::GetDirectoryName($current)) {
        if(-not (Test-Path -LiteralPath $current)) { continue }
        $item=Get-Item -LiteralPath $current -Force
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Source redirigée refusée.' }
        $acl=Get-Acl -LiteralPath $current
        $dacl=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
        $leaf=$PrivateLeaf -and $current -ceq $Path; $owners=if($leaf){$trusted}else{$ancestors}
        if($null -eq $dacl.DiscretionaryAcl -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $owners) { throw 'Propriétaire ou DACL de source non fiable.' }
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if($rule.AccessControlType -ne 'Allow' -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            if(($leaf -and $rule.IdentityReference.Value -notin $trusted) -or (-not $leaf -and ($rule.FileSystemRights -band $sensitive) -ne 0 -and $rule.IdentityReference.Value -notin $ancestors)) { throw 'Source modifiable ou accessible à une identité non autorisée.' }
        }
    }
}
function Assert-RequestSignature([string]$Path,[string]$Thumbprint) {
    $signature=Get-AuthenticodeSignature -LiteralPath $Path
    if($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ine $Thumbprint) { throw 'Signature du code de préparation refusée.' }
}
function Assert-BetaRequestContext($Context,[guid]$Machine,[string]$RootPin) {
    if($null -eq $Context -or $Context -isnot [pscustomobject]) { throw 'Contexte public signé absent.' }
    $required=@('schema','scope','machineUuid','organization','clientId','cngKeyName','rootSha256')
    $names=@($Context.PSObject.Properties.Name)
    if($names.Count -ne $required.Count) { throw 'Champs du contexte public invalides.' }
    foreach($name in $required) { if($name -cnotin $names) { throw 'Champ du contexte public absent.' } }
    if($Context.schema -cne 'kermaria-beta-client-root-context-v1' -or $Context.scope -cne 'PREPRODUCTION_CANDIDATE' -or $Machine -eq [guid]::Empty -or $Context.machineUuid -cne $Machine.ToString('D') -or $RootPin -notmatch '^[a-fA-F0-9]{64}$' -or $Context.rootSha256 -ine $RootPin -or $Context.cngKeyName -isnot [string] -or $Context.cngKeyName -cnotmatch '^[A-Za-z0-9_.-]{1,128}$') { throw 'Contexte non lié à la machine, la CA ou la clé.' }
    foreach($id in @($Context.organization,$Context.clientId)) { if($id -isnot [string] -or $id.Length -gt 64 -or $id -cnotmatch '^[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?$') { throw 'Identifiant client ou organisation invalide.' } }
}
function Assert-BetaRequestNew([bool]$KeyExists,[string[]]$Paths) {
    if($KeyExists) { throw 'Clé CNG déjà présente ; aucune reprise automatique.' }
    foreach($path in $Paths) { if(Test-Path -LiteralPath $path) { throw 'Répertoire de préparation, CSR ou requête déjà présent.' } }
}
function Assert-BetaPublicKitFile([string]$Name) {
    $extension=[IO.Path]::GetExtension($Name)
    if($extension -in @('.pfx','.p12','.key','.pem') -or $Name -match '(?i)password|secret|\.cred\.xml$|(?:^|[-_.])private\.(?:der|bin|json|txt)$') {
        throw 'Matériel privé refusé dans le kit.'
    }
}
function Convert-BetaCsrPemToDer([string]$Pem) {
    if($null -eq $Pem -or $Pem.Length -gt 65536 -or $Pem -cnotmatch '\A-----BEGIN CERTIFICATE REQUEST-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE REQUEST-----(?:\r?\n)?\z') { throw 'CSR PEM publique invalide.' }
    $encoded=$Matches[1].Replace("`r",'').Replace("`n",'')
    try { $der=[Convert]::FromBase64String($encoded) } catch { throw 'DER de CSR invalide.' }
    if($der.Length -lt 4 -or $der.Length -gt 49152 -or $der[0] -ne 0x30 -or [Convert]::ToBase64String($der) -cne $encoded) { throw 'CSR non canonique ou vide.' }
    return ,$der
}
function New-BetaClientRequest($Context,[byte[]]$CsrDer) {
    Assert-BetaRequestContext $Context ([guid]$Context.machineUuid) $Context.rootSha256
    if($CsrDer.Length -lt 4 -or $CsrDer.Length -gt 49152 -or $CsrDer[0] -ne 0x30) { throw 'CSR DER publique absente.' }
    $hash=[Security.Cryptography.SHA256]::Create()
    try { $digest=[BitConverter]::ToString($hash.ComputeHash($CsrDer)).Replace('-','') } finally { $hash.Dispose() }
    return [pscustomobject][ordered]@{
        schema='kermaria-beta-client-request-v1'; scope='PREPRODUCTION_CANDIDATE'
        requestId=[guid]::NewGuid().ToString('D'); machineUuid=$Context.machineUuid
        clientId=$Context.clientId; organization=$Context.organization
        cngKeyName=$Context.cngKeyName; keyReferenceKind='CNG_MACHINE_KEY_NAME_ONLY'
        rootSha256=$Context.rootSha256.ToUpperInvariant(); commonName=$Context.clientId
        sanUri=('urn:kermaria:update:PREPRODUCTION_CANDIDATE:'+ $Context.organization+':'+$Context.clientId)
        csrDerBase64=[Convert]::ToBase64String($CsrDer); csrSha256=$digest
    }
}
function Write-BetaRequestAtomic([string]$Path,[byte[]]$Bytes) {
    if(Test-Path -LiteralPath $Path) { throw 'Sortie publique déjà présente.' }
    $stage=Join-Path (Split-Path -Parent $Path) ('.request-'+[guid]::NewGuid().ToString('N'))
    $file=[IO.FileStream]::new($stage,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try { $file.Write($Bytes,0,$Bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    [IO.File]::Move($stage,$Path)
}
function Invoke-BetaClientRequest {
    if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1) { throw 'Windows PowerShell 5.1 requis.' }
    $common=Join-Path $PSScriptRoot 'Common.ps1'; Assert-RequestSourcePath $common
    $handles=New-Object 'System.Collections.Generic.List[System.IO.FileStream]'
    $mutex=[Threading.Mutex]::new($false,'Global\KermariaVpnBetaClientRequestV1')
    $acquired=$false; $audit=$null; $key=$null; $root=$null
    try {
        try { $acquired=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired=$true; throw 'Préparation précédente interrompue ; inspection requise.' }
        if(-not $acquired) { throw 'Préparation CSR déjà en cours.' }
        $handles.Add([IO.File]::Open($common,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        Assert-RequestSignature $common $TrustedCodeSignerThumbprint
        . $common
        $machine=Assert-CandidateMachine $ExpectedMachineUuid
        Assert-CandidatePath $BundleDirectory; Assert-CandidatePrivate $BundleDirectory; Assert-RequestSourcePath $BundleDirectory; Assert-CandidateTree $BundleDirectory
        Assert-CandidatePath $OutputDirectory; Assert-RequestSourcePath $OutputDirectory $false
        foreach($item in @(Get-ChildItem -LiteralPath $BundleDirectory -Recurse -Force)) {
            Assert-RequestSourcePath $item.FullName
            if(-not $item.PSIsContainer) { $handles.Add([IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)) }
        }
        $bundle=Assert-CandidateBundle $BundleDirectory $TrustedCodeSignerThumbprint
        if($bundle.role -cne 'client-request') { throw 'Bundle public de préparation client attendu.' }
        $context=$bundle.rootSignedContext
        Assert-BetaRequestContext $context ([guid]$machine) $RootSha256
        $declared=@{}
        foreach($entry in $bundle.files) { $declared[$entry.path.Replace('/','\')]=$entry }
        foreach($name in @('root.der','pki\Kermaria.Pki.exe','pki\Kermaria.Pki.dll')) { if(-not $declared.ContainsKey($name)) { throw 'CA ou outil PKI absent du manifeste signé.' } }
        foreach($name in @('pki\Kermaria.Pki.exe','pki\Kermaria.Pki.dll')) { if($declared[$name].codeSigned -ne $true) { throw 'Outil PKI non déclaré signé.' }; Assert-RequestSignature (Join-Path $BundleDirectory $name) $TrustedCodeSignerThumbprint }
        foreach($item in @(Get-ChildItem -LiteralPath $BundleDirectory -Recurse -File -Force)) {
            $relative=$item.FullName.Substring($BundleDirectory.Length+1)
            if($relative -notin @('manifest.json','manifest.p7s') -and -not $declared.ContainsKey($relative)) { throw 'Fichier de préparation non déclaré.' }
            if($relative -notin @('manifest.json','manifest.p7s','root.der') -and -not $relative.StartsWith('pki\',[StringComparison]::Ordinal)) { throw 'Fichier hors du kit public de préparation.' }
            Assert-BetaPublicKitFile $item.Name
        }
        $rootPath=Join-Path $BundleDirectory 'root.der'
        if((Get-Item -LiteralPath $rootPath).Length -gt 131072) { throw 'CA publique trop volumineuse.' }
        $der=[IO.File]::ReadAllBytes($rootPath)
        if([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($der) -ne [Security.Cryptography.X509Certificates.X509ContentType]::Cert) { throw 'Certificat public DER requis.' }
        $root=[Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
        $hasher=[Security.Cryptography.SHA256]::Create()
        try { $pin=[BitConverter]::ToString($hasher.ComputeHash($root.RawData)).Replace('-','') } finally { $hasher.Dispose() }
        if($root.HasPrivateKey -or $pin -ine $RootSha256 -or [Convert]::ToBase64String($root.RawData) -cne [Convert]::ToBase64String($der)) { throw 'CA publique différente du contexte signé.' }
        if(@($root.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] -and $_.CertificateAuthority }).Count -ne 1) { throw 'Certificat CA requis.' }
        $csr=Join-Path $OutputDirectory 'client.csr.pem'; $json=Join-Path $OutputDirectory 'client-request.json'
        $exists=[Security.Cryptography.CngKey]::Exists($context.cngKeyName,[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
        Assert-BetaRequestNew $exists @($OutputDirectory,$csr,$json)
        # First target mutation. Existing or interrupted preparations are never resumed.
        New-CandidatePrivate $OutputDirectory
        $audit=Join-Path $OutputDirectory 'prepare-audit.jsonl'; Write-CandidateAudit $audit 'beta.request' 'begin'
        $pki=Join-Path $BundleDirectory 'pki\Kermaria.Pki.exe'
        $uri='urn:kermaria:update:PREPRODUCTION_CANDIDATE:'+ $context.organization+':'+$context.clientId
        & $pki csr --key-name $context.cngKeyName --out $csr --cn $context.clientId --san-uri $uri
        if($LASTEXITCODE -ne 0) { throw 'Commande CSR échouée ; inspecter les traces et la présence de la clé.' }
        $key=[Security.Cryptography.CngKey]::Open($context.cngKeyName,[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
        if($key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None -or $key.Algorithm -ne [Security.Cryptography.CngAlgorithm]::ECDsaP256) { throw 'Clé créée non conforme.' }
        Assert-CandidatePath $csr; Assert-RequestSourcePath $csr
        if((Get-Item -LiteralPath $csr).Length -gt 65536) { throw 'CSR produite trop volumineuse.' }
        $csrDer=Convert-BetaCsrPemToDer ([IO.File]::ReadAllText($csr,[Text.Encoding]::ASCII))
        $request=New-BetaClientRequest $context $csrDer
        Write-BetaRequestAtomic $json ([Text.UTF8Encoding]::new($false).GetBytes(($request | ConvertTo-Json -Depth 4)))
        Write-CandidateAudit $audit 'beta.request' 'prepared_server_approval_required'
        Write-Output "Requête publique préparée : $json ; soumettre à un administrateur pour émission et bundle approuvé."
    } catch {
        if($null -ne $audit -and (Test-Path -LiteralPath $audit)) { try { Write-CandidateAudit $audit 'beta.request' 'failed' } catch {} }
        throw
    } finally {
        if($null -ne $key){$key.Dispose()}; if($null -ne $root){$root.Dispose()}
        foreach($handle in $handles){$handle.Dispose()}; if($acquired){$mutex.ReleaseMutex()}; $mutex.Dispose()
    }
}
Invoke-BetaClientRequest
