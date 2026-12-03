# Shared guards for the clone-only preparation scripts. Loading defines
# functions; it never opens a VM, reads a credential or changes a system.
$script:CloneVmId='371a79f4-724c-47d5-ba99-501df8ea3db9'
$script:CloneSourceSidHash='25B00B6AA814F4BD9A8470EF7F37F526A8A9A739AF053337861129E082E7C7E3'
$script:CloneMsiHash='2BB4F3E05B295023343C0E0EA2BB859778A8D9CC36BE26002679552BAF513CB6'
$script:CloneMsiSigner='77931DA59EA5084AA8538C084B816C2CBFEEA034'
$script:CloneTapHash='33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F'

function Assert-CloneHumanGate([bool]$Confirmed,[string]$ExpectedSidHash) {
    if(-not $Confirmed -or $ExpectedSidHash -cnotmatch '^[A-F0-9]{64}$' -or $ExpectedSidHash -ceq $script:CloneSourceSidHash){throw 'Confirmation humaine ou SID clone distinct absent.'}
}
function Assert-CloneEvidence($e,[string]$ExpectedSidHash) {
    if($null -eq $e -or $e.vmId -cne $script:CloneVmId -or $e.vmName -cne 'KVP-SSL-P0-CLIENT-CLONE' -or
       $e.vmState -cne 'Running' -or $e.nicCount -ne 1 -or $e.switchName -cne 'KVP-SSL-P0-TRANSPORT' -or
       $e.switchId -cne '36845542-86df-429a-bedf-792474872bfa' -or $e.switchType -cne 'Private' -or
       $e.foreignSwitchMembers -ne 0 -or $e.independentDisk -ne $true -or $e.hostSecureBoot -ne $true -or $e.hostTpm -ne $true -or
       $e.computer -cne 'KVP-P0-CLONE1' -or $e.domain -ne $false -or $e.admin -ne $true -or
       $e.secureBoot -ne $true -or $e.tpmPresent -ne $true -or $e.tpmReady -ne $true -or
       $e.machineSidSha256 -cne $ExpectedSidHash -or $e.machineSidSha256 -ceq $script:CloneSourceSidHash){throw 'Identité, isolation ou santé clone non confirmée.'}
}
function Assert-CloneFreshProduct($e) {
    if($e.productRegistryCount -ne 0 -or $e.productServicesCount -ne 0 -or $e.productFiles -ne $false -or $e.productData -ne $false){throw 'Patrimoine produit existant ou inconnu : opération refusée.'}
}
function Assert-CloneLabSignature([string]$Path,[string]$ExpectedHash,[string]$ExpectedSigner,[string]$SubjectPattern='') {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Artefact invalide ou redirigé.'}
    for($p=$item.Directory;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Ancêtre de l’artefact redirigé."}}
    $stream=[IO.FileStream]::new($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $algorithm=[Security.Cryptography.SHA256]::Create()
        try{$sha=([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-','')}finally{$algorithm.Dispose()}
        if($sha -cne $ExpectedHash){throw 'Empreinte artefact différente.'}
        $sig=Get-AuthenticodeSignature -LiteralPath $item.FullName
        if($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate -or
           ($ExpectedSigner -and $sig.SignerCertificate.Thumbprint -cne $ExpectedSigner) -or
           ($SubjectPattern -and $sig.SignerCertificate.Subject -notmatch $SubjectPattern)){throw 'Signature ou éditeur refusé.'}
        if($ExpectedSigner -ceq $script:CloneMsiSigner){$certHash=[Security.Cryptography.SHA256]::Create()
            try{$certSha=([BitConverter]::ToString($certHash.ComputeHash($sig.SignerCertificate.RawData))).Replace('-','')}finally{$certHash.Dispose()}
            if($certSha -cne 'C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4'){throw 'Certificat signataire divergent.'}}
        $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
            $chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
            $chain.ChainPolicy.VerificationFlags=[Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
            $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(10)
            [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
            if(-not $chain.Build($sig.SignerCertificate) -or $chain.ChainStatus.Count){throw 'Chaîne ou révocation non confirmée.'}
        }finally{$chain.Dispose()}
        $stream.Position=0
        $algorithm=[Security.Cryptography.SHA256]::Create()
        try{$after=([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-','')}finally{$algorithm.Dispose()}
        if($after -cne $sha){throw 'Artefact changé pendant vérification.'}
        [pscustomobject]@{path=$item.FullName;sha256=$sha;signature=$sig.Status.ToString();signer=$sig.SignerCertificate.Thumbprint;chain='Online ExcludeRoot'}
    }finally{$stream.Dispose()}
}
function Assert-CloneMsiCondition([string]$Path) {
    $installer=New-Object -ComObject WindowsInstaller.Installer;$db=$installer.OpenDatabase($Path,0)
    function Rows([string]$sql,[int]$count){$view=$db.OpenView($sql);$null=$view.Execute();try{while($r=$view.Fetch()){$fields=@(for($i=1;$i -le $count;$i++){$r.StringData($i)});[pscustomobject]@{fields=$fields}}}finally{$null=$view.Close()}}
    $conditions=@(Rows 'SELECT `Condition` FROM `LaunchCondition`' 1 | ForEach-Object {$_.fields[0]} | Where-Object {$_ -match 'ComputerName'})
    $sequence=@(Rows 'SELECT `Condition`,`Sequence` FROM `InstallExecuteSequence` WHERE `Action` = ''LaunchConditions''' 2)
    $version=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductVersion''' 1)
    $product=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductCode''' 1)
    $lab=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''KERMARIA_LAB_ONLY''' 1)
    $shipping=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''CandidateShippingState''' 1)
    if($conditions.Count -ne 1 -or $conditions[0] -cne 'ComputerName = "KVP-P0-CLONE1"' -or
       $sequence.Count -ne 1 -or $sequence[0].fields[0] -cne '' -or [int]$sequence[0].fields[1] -le 0 -or
       $version.Count -ne 1 -or $version[0].fields[0] -cne '1.0.17' -or $product.Count -ne 1 -or
       $product[0].fields[0] -cne '{C8C9B14F-A6A1-4D19-BEF0-63910750AB6F}' -or
       $lab.Count -ne 1 -or $lab[0].fields[0] -cne '1' -or $shipping.Count -ne 1 -or $shipping[0].fields[0] -cne 'NO_GO'){throw 'Contrat MSI clone strict non confirmé.'}
}
function Assert-CloneStrictMsi([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'MSI invalide ou redirigé.'}
    $held=[IO.FileStream]::new($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $result=Assert-CloneLabSignature $item.FullName $script:CloneMsiHash $script:CloneMsiSigner
        Assert-CloneMsiCondition $item.FullName
        $held.Position=0;$sha=[Security.Cryptography.SHA256]::Create()
        try{$after=([BitConverter]::ToString($sha.ComputeHash($held))).Replace('-','')}finally{$sha.Dispose()}
        if($after -cne $script:CloneMsiHash){throw 'MSI modifié pendant lecture des tables.'}
        return $result
    }finally{$held.Dispose()}
}
function Read-CloneManifest([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 1 -or $item.Length -gt 16777216){throw 'Manifeste invalide.'}
    for($p=$item.Directory;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Ancêtre manifeste redirigé.'}}
    $held=[IO.FileStream]::new($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $sha=[Security.Cryptography.SHA256]::Create();try{$hash=([BitConverter]::ToString($sha.ComputeHash($held))).Replace('-','')}finally{$sha.Dispose()}
        if($hash -cne 'C946DF9E593B30D4E1D47C94CA1EB152CAA8547433898DECF11E5795A25DDD79'){throw 'Manifeste local différent.'}
        $held.Position=0;$reader=[IO.StreamReader]::new($held,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
        try{$manifest=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
        if($manifest.msi_sha256 -cne $script:CloneMsiHash -or $manifest.source_commit -cne '7a77a757eded55e27dfc8412449c6e7ca507c864' -or @($manifest.files).Count -ne 1118){throw 'Provenance ou nombre de fichiers différent.'}
        $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($entry in $manifest.files){if($entry.path -notmatch '^[A-Za-z0-9._/-]+$' -or $entry.path.StartsWith('/') -or
            @($entry.path.Split('/')|Where-Object {$_ -in @('','.','..')}).Count -or $entry.sha256 -cnotmatch '^[A-F0-9]{64}$' -or -not $names.Add($entry.path)){throw 'Chemin ou hash de manifeste ambigu.'}}
        return $manifest
    }finally{$held.Dispose()}
}
function Get-CloneCredential([string]$Path) {
    $root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
    $rootItem=Get-Item -LiteralPath $root -Force;$item=Get-Item -LiteralPath $Path -Force
    if($item.DirectoryName -cne $root -or ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Chemin coffre clone refusé.'}
    for($p=$rootItem.Parent;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Ancêtre coffre redirigé.'}}
    $operator=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach($p in @($root,$Path)){$acl=Get-Acl -LiteralPath $p;$owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value;if(($p -eq $root -and (-not $acl.AreAccessRulesProtected -or $owner -cne $operator)) -or
        ($p -ne $root -and $owner -notin @($operator,'S-1-5-18')) -or
        @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($operator,'S-1-5-18')}).Count){throw 'ACL coffre refusée.'}}
    $credential=Import-Clixml -LiteralPath $Path
    if($credential -isnot [pscredential] -or $credential.UserName -cne 'KVP-P0-CLONE1\KvpP0Admin'){throw 'Identité du coffre clone refusée.'}
    return $credential
}
