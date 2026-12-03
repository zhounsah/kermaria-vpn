function Assert-LabServerMode {
    param([string]$Branch,[bool]$LabSsl,[bool]$Publish,[string]$Version,[string]$ExpectedCommit,[string]$ActualCommit,[string]$BuildId)
    if ($LabSsl) {
        if ($Branch -cne 'qualification/ssl-vpn-final' -or $Publish -or $Version -cne '1.0.55' -or
            $ExpectedCommit -cnotmatch '^[0-9a-f]{40}$' -or $ActualCommit -cne $ExpectedCommit -or
            $BuildId -cnotmatch '^ssl-[a-z0-9][a-z0-9-]{5,39}$') { throw 'SSL server LAB mode refused.' }
    } elseif ($Branch -cne 'main' -or $ExpectedCommit -or $BuildId) {
        throw 'Main required'
    }
}
function Assert-LabServerWorkPath {
    param([string]$RepositoryRoot,[string]$Path,[string]$BuildId)
    if (-not [IO.Path]::IsPathFullyQualified($Path)) { throw 'Explicit absolute LAB work path required.' }
    $base=[IO.Path]::GetFullPath((Join-Path $RepositoryRoot '.codex/builds/ssl-vpn-server'))
    $expected=[IO.Path]::GetFullPath((Join-Path $base $BuildId))
    $actual=[IO.Path]::GetFullPath($Path).TrimEnd('\','/')
    if ($actual -ine $expected -or (Test-Path -LiteralPath $actual)) { throw 'Fresh dedicated SSL server LAB path required.' }
    $current=[IO.DirectoryInfo]::new($actual)
    while ($null -ne $current) {
        if ($current.Exists -and ($current.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Redirected LAB work path refused.' }
        $current=$current.Parent
    }
    return $actual
}
function Assert-LabServerReleasePath {
    param([string]$RepositoryRoot,[string]$BuildId,[bool]$Pending)
    if($BuildId -cnotmatch '^ssl-[a-z0-9][a-z0-9-]{5,39}$'){throw 'Invalid SSL LAB release ID.'}
    $base=[IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'Releases/Serveur/1.0.55/LAB_ONLY'))
    $name=if($Pending){$BuildId+'.pending'}else{$BuildId}
    $actual=[IO.Path]::GetFullPath((Join-Path $base $name))
    if(-not $actual.StartsWith($base+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or
       (Test-Path -LiteralPath $actual)){throw 'SSL LAB release destination must be new.'}
    $current=[IO.DirectoryInfo]::new($actual)
    while($null -ne $current){
        if($current.Exists -and ($current.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Redirected LAB release path refused.'}
        $current=$current.Parent
    }
    return $actual
}
function Assert-LabServerInputPath {
    param([string]$Path,[bool]$Directory)
    if (-not [IO.Path]::IsPathFullyQualified($Path) -or $Path.StartsWith('\\')) { throw 'Absolute local LAB input required.' }
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ([bool]$item.PSIsContainer -ne $Directory) { throw 'LAB input type invalid.' }
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected LAB input refused.' }
        $item=if($item.PSIsContainer){$item.Parent}else{$item.Directory}
    }
}
function Copy-LabServerFile {
    param([string]$Source,[string]$Destination)
    Assert-LabServerInputPath $Source $false
    if(-not [IO.Path]::IsPathFullyQualified($Destination) -or $Destination.StartsWith('\\')){throw 'Absolute local delivery path required.'}
    $parent=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Destination))
    Assert-LabServerInputPath $parent $true
    $inputFile=[IO.File]::Open($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $digest=(Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash
        $inputFile.Position=0
        $output=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$inputFile.CopyTo($output);$output.Flush($true)}finally{$output.Dispose()}
    }finally{$inputFile.Dispose()}
    Assert-LabServerInputPath $Destination $false
    if((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -cne $digest){throw 'SSL LAB delivery copy mismatch.'}
    return $digest
}
function Assert-LabServerDeliveryHashes {
    param([System.Collections.IDictionary]$Expected,[System.Collections.IDictionary]$Actual)
    if($null -eq $Expected -or $null -eq $Actual -or $Expected.Count -eq 0 -or $Expected.Count -ne $Actual.Count){throw 'SSL LAB delivery inventory mismatch.'}
    foreach($name in $Expected.Keys){
        if($name -isnot [string] -or @($Actual.Keys) -cnotcontains $name -or
           $Expected[$name] -notmatch '^[A-Fa-f0-9]{64}$' -or $Actual[$name] -cne $Expected[$name]){
            throw 'SSL LAB delivery hash mismatch.'
        }
    }
}
function Assert-LabServerProvenanceExact {
    param([System.Collections.IDictionary]$Expected,[System.Collections.IDictionary]$Read)
    if($null -eq $Expected -or $null -eq $Read -or
       (ConvertTo-Json -InputObject $Expected -Depth 8 -Compress) -cne (ConvertTo-Json -InputObject $Read -Depth 8 -Compress)){
        throw 'SSL LAB written provenance differs from verified data.'
    }
}
function Assert-LabServerWixExtension {
    param([string]$Path,[string]$ExpectedSha256)
    Assert-LabServerInputPath $Path $false
    $signature=Get-AuthenticodeSignature -LiteralPath $Path
    if((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -cne $ExpectedSha256 -or $signature.Status -ne 'Valid' -or
       $signature.SignerCertificate.Thumbprint -cne 'C832C5A08718E880B35FF10FA8F41C5B6FF6F561'){throw 'SSL LAB WiX extension refused.'}
}
function Assert-LabServerSigner {
    param([string]$Path,[string]$Thumbprint)
    if($Path -notmatch '(?i)^Cert:\\(CurrentUser|LocalMachine)\\My\\77931DA59EA5084AA8538C084B816C2CBFEEA034$' -or
       $Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'SSL LAB signer not authorized.'}
}
function Assert-LabServerSignTool {
    param([string]$Path)
    Assert-LabServerInputPath $Path $false
    $item=Get-Item -LiteralPath $Path -Force
    $signature=Get-AuthenticodeSignature -LiteralPath $item.FullName
    if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)' -or
       (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -cne '010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287'){
        throw 'SSL LAB signtool integrity refused.'
    }
}
function Assert-LabServerBundlePins {
    param([string]$Hash,[string]$Commit,[string]$Signer)
    if($Commit -cne '618d912a13cdcc016d5f0debfa2594676d47d25e' -or
       $Hash -ine 'BA9F85C326EFCB5234D0AF3BE11AD82068CFC0CF27909E1D564A54C3E25F1F06' -or
       $Signer -ine 'C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4') { throw 'SSL LAB bundle provenance refused.' }
}
function Assert-LabServerIpsecPins {
    param([System.Collections.IDictionary]$Pins)
    $expected=@{'Kermaria.SiteIpsec.exe'='72B9C55548FDFBC96E9AEF2FE89919D64B405A10308AA438A5AE06D9652E132C';
        'swanctl.exe'='FBCEAF5F6138C6CAA2D59FDFE6BB4822F14CCD629689687BC39333C1736B883A';
        'libcrypto-4-x64.dll'='FF5BD426835ACF70A03E6FD8BB51B60441806BF228DE608CAF4355B57F0C2340';
        'COPYING-strongSwan'='8177F97513213526DF2CF6184D8FF986C675AFB514D4E68A404010521B880643';
        'LICENSE-OpenSSL'='7D5450CB2D142651B8AFA315B5F238EFC805DAD827D91BA367D8516BC9D49E7A'}
    if($null -eq $Pins -or $Pins.Count -ne $expected.Count){throw 'SSL LAB IPsec input pin mismatch.'}
    foreach($name in $Pins.Keys){
        if($name -isnot [string] -or @($expected.Keys) -cnotcontains $name -or $Pins[$name] -isnot [string] -or $Pins[$name] -ine $expected[$name]){
            throw 'SSL LAB IPsec input pin mismatch.'
        }
    }
}
function Assert-LabServerProvenance {
    param([System.Collections.IDictionary]$Record,[string]$ExpectedCommit,[string]$BuildId,[string]$Signer)
    foreach($field in @('labOnly','publicationPerformed','officialPublicationPerformed','serverGuidAttested','nativeTestsPerformed','commercialSignatureNeutral','productSourceClean')){
        if($Record[$field] -isnot [bool]){throw 'SSL LAB server provenance boolean invalid.'}
    }
    if ($Record.deliveryScope -cne 'LAB_SSL_ONLY_NOT_PUBLISHED' -or $Record.labOnly -ne $true -or
        $Record.publicationPerformed -ne $false -or $Record.officialPublicationPerformed -ne $false -or $Record.productVersion -cne '1.0.55' -or
        $Record.sourceCommit -cne $ExpectedCommit -or $Record.sourceBranch -cne 'qualification/ssl-vpn-final' -or
        $Record.labBuildId -cne $BuildId -or $Record.signerThumbprint -cne $Signer -or
        $Record.expectedServerComputer -cne 'KVP-P0-SERVER' -or $Record.serverGuidHistorical -cne 'fde67366-90b7-412e-a5ed-c056b5071df2' -or $Record.serverGuidAttested -ne $false -or
        $Record.ipsecIntegration -cne 'NOT_INTEGRATED_NOT_QUALIFIED' -or $Record.nativeTestsPerformed -ne $false -or
        $Record.commercialSignatureNeutral -ne $false -or $Record.productSourceClean -ne $true -or
        $Record.admissionCapability -cne 'KVP4_NOT_TESTED_BY_PACKAGING' -or
        $Record.labReleaseRelativePath -cne "Releases/Serveur/1.0.55/LAB_ONLY/$BuildId" -or $Record.labReleaseIntent -cne 'COPY_ONLY_AFTER_VERIFICATION' -or
        $Record.payloadMappingSha256 -notmatch '^[A-Fa-f0-9]{64}$' -or $Record.msiInspectionSha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
        $Record.file -cne 'Kermaria-VPN-Server-1.0.55-x64-LAB-SSL.msi' -or $Record.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
        $Record.bundleSha256 -notmatch '^[A-Fa-f0-9]{64}$' -or $Record.manifestDetachedCms -ne $true) {
        throw 'SSL LAB server provenance invalid.'
    }
    foreach($name in @('payload-before-commercial-audit.json','payload-before-lab-audit.json','payload-signed-lab-audit.json','payload-signed-commercial-audit.json','maintenance-signed-lab-audit.json')){
        $audit=$Record[$name]
        if($audit -isnot [System.Collections.IDictionary] -or $audit.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
           $audit.verdict -notin @('PASS','FAIL') -or ($name -like '*-lab-audit.json' -and $audit.verdict -cne 'PASS')){
            throw 'SSL LAB server audit provenance invalid.'
        }
    }
}
