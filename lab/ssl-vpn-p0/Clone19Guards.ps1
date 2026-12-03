# Version-specific guards. Load after CloneGuards.ps1; no VM or credential access on load.
$script:Clone19MsiHash='6FD6DCA4F7CE8070BF356C3CF0BAED71647F243C75B364ED7F60679F4E4310D9'
# Log/staging directories must not grant even read access to third parties.
function Test-Clone19ForeignAllow($Acl) {
    if($null -eq $Acl){throw 'ACL absente.'}
    return @($Acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')
    }).Count -ne 0
}
function Assert-Clone19MsiCondition([string]$Path) {
    $installer=New-Object -ComObject WindowsInstaller.Installer;$db=$installer.OpenDatabase($Path,0)
    function Rows([string]$sql,[int]$count){$view=$db.OpenView($sql);$null=$view.Execute();try{while($r=$view.Fetch()){$fields=@(for($i=1;$i -le $count;$i++){$r.StringData($i)});[pscustomobject]@{fields=$fields}}}finally{$null=$view.Close()}}
    $conditions=@(Rows 'SELECT `Condition` FROM `LaunchCondition`' 1 | ForEach-Object {$_.fields[0]} | Where-Object {$_ -match 'ComputerName'})
    $sequence=@(Rows 'SELECT `Condition`,`Sequence` FROM `InstallExecuteSequence` WHERE `Action` = ''LaunchConditions''' 2)
    $version=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductVersion''' 1)
    $product=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductCode''' 1)
    $upgrade=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''UpgradeCode''' 1)
    $files=@(Rows 'SELECT `File` FROM `File`' 1)
    $lab=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''KERMARIA_LAB_ONLY''' 1)
    $shipping=@(Rows 'SELECT `Value` FROM `Property` WHERE `Property` = ''CandidateShippingState''' 1)
    if($conditions.Count -ne 1 -or $conditions[0] -cne 'ComputerName = "KVP-P0-CLONE1"' -or
       $sequence.Count -ne 1 -or $sequence[0].fields[0] -cne '' -or [int]$sequence[0].fields[1] -le 0 -or
       $version.Count -ne 1 -or $version[0].fields[0] -cne '1.0.19' -or $product.Count -ne 1 -or
       $product[0].fields[0] -cne '{836CCF89-15B4-4758-A818-BDD5C0518BD3}' -or
       $upgrade.Count -ne 1 -or $upgrade[0].fields[0] -cne '{D708401E-830A-47A6-B8F0-C0B74B3935B4}' -or $files.Count -ne 1118 -or
       $lab.Count -ne 1 -or $lab[0].fields[0] -cne '1' -or $shipping.Count -ne 1 -or $shipping[0].fields[0] -cne 'NO_GO'){throw 'Contrat MSI clone strict non confirmé.'}
}
function Assert-Clone19StrictMsi([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'MSI invalide ou redirigé.'}
    $held=[IO.FileStream]::new($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $result=Assert-CloneLabSignature $item.FullName $script:Clone19MsiHash $script:CloneMsiSigner
        Assert-Clone19MsiCondition $item.FullName
        $held.Position=0;$sha=[Security.Cryptography.SHA256]::Create()
        try{$after=([BitConverter]::ToString($sha.ComputeHash($held))).Replace('-','')}finally{$sha.Dispose()}
        if($after -cne $script:Clone19MsiHash){throw 'MSI modifié pendant lecture des tables.'}
        return $result
    }finally{$held.Dispose()}
}
function Read-Clone19Manifest([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 1 -or $item.Length -gt 16777216){throw 'Manifeste invalide.'}
    for($p=$item.Directory;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Ancêtre manifeste redirigé.'}}
    $held=[IO.FileStream]::new($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $sha=[Security.Cryptography.SHA256]::Create();try{$hash=([BitConverter]::ToString($sha.ComputeHash($held))).Replace('-','')}finally{$sha.Dispose()}
        if($hash -cne '269CE1B711C9BB957680AF5059183E6E56EB79979475D36EEBB16C22405001A1'){throw 'Manifeste local différent.'}
        $held.Position=0;$reader=[IO.StreamReader]::new($held,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
        try{$manifest=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
        if($manifest.scope -cne 'LAB_ONLY_NOT_PUBLISHED' -or $manifest.lab_only -ne $true -or $manifest.product_version -cne '1.0.19' -or
           $manifest.msi -cne 'Kermaria-VPN-Client-1.0.19-win-x64-LAB_ONLY.msi' -or $manifest.signer -cne $script:CloneMsiSigner -or
           $manifest.msi_sha256 -cne $script:Clone19MsiHash -or $manifest.source_commit -cne 'e5530226d9f545b17cd8837a5fdb824de7d6b2b8' -or @($manifest.files).Count -ne 1118){throw 'Provenance ou nombre de fichiers différent.'}
        $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($entry in $manifest.files){if($entry.path -notmatch '^[A-Za-z0-9._/-]+$' -or $entry.path.StartsWith('/') -or
            @($entry.path.Split('/')|Where-Object {$_ -in @('','.','..')}).Count -or $entry.sha256 -cnotmatch '^[A-F0-9]{64}$' -or -not $names.Add($entry.path)){throw 'Chemin ou hash de manifeste ambigu.'}}
        return $manifest
    }finally{$held.Dispose()}
}
