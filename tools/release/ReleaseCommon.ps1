#requires -Version 7.2
Set-StrictMode -Version Latest
function Assert-KvpLocalPath([string]$Path) {
    if(-not [IO.Path]::IsPathFullyQualified($Path) -or $Path.StartsWith('\\') -or $Path.Substring(2).Contains(':')){throw 'Explicit local path required'}
    $full=[IO.Path]::GetFullPath($Path);$part=$full
    while($part){if(Test-Path -LiteralPath $part){if((Get-Item -LiteralPath $part -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Redirected release path refused'}};$part=[IO.Path]::GetDirectoryName($part)}
    return $full
}
function Get-KvpChild([string]$Root,[string]$Relative) {
    if($Relative -notmatch '^[A-Za-z0-9_. /+\-]+$' -or $Relative.Contains('\') -or $Relative.StartsWith('/') -or @($Relative.Split('/')|Where-Object{$_ -in @('','.','..') -or $_.EndsWith('.') -or $_.EndsWith(' ')}).Count){throw 'Unsafe manifest path'}
    $full=Assert-KvpLocalPath ([IO.Path]::Combine($Root,$Relative))
    if(-not $full.StartsWith($Root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Manifest path escapes root'}
    return $full
}
function Get-KvpSha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()}
function Read-KvpJson([byte[]]$Bytes) {
    if($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191){$Bytes=$Bytes[3..($Bytes.Length-1)]}
    $document=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]$Bytes)
    try {
        $pending=[Collections.Generic.Stack[Text.Json.JsonElement]]::new();$pending.Push($document.RootElement)
        while($pending.Count){$e=$pending.Pop();if($e.ValueKind -eq 'Object'){$names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);foreach($p in $e.EnumerateObject()){if(-not $names.Add($p.Name)){throw 'Duplicate JSON field'};$pending.Push($p.Value)}}elseif($e.ValueKind -eq 'Array'){foreach($v in $e.EnumerateArray()){$pending.Push($v)}}}
    } finally {$document.Dispose()}
    return [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xFEFF)|ConvertFrom-Json
}
function Assert-KvpCodeCertificate($Certificate,[string]$ExpectedSha256) {
    if($Certificate.GetCertHashString('SHA256') -ine $ExpectedSha256){throw 'Code signer pin mismatch'}
    $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode='Online';$chain.ChainPolicy.RevocationFlag='EntireChain';$chain.ChainPolicy.VerificationFlags='NoFlag'
        $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(20)
        $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))|Out-Null
        if(-not $chain.Build($Certificate)){throw 'Code signer trust or online revocation failed'}
    } finally {$chain.Dispose()}
}
function Get-KvpCmsManifest([byte[]]$Content,[byte[]]$Signature,[string]$SignerSha256) {
    Add-Type -AssemblyName System.Security.Cryptography.Pkcs
    $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($Content),$true)
    $cms.Decode($Signature);$cms.CheckSignature($true)
    if($cms.SignerInfos.Count -ne 1){throw 'Exactly one CMS signer required'}
    Assert-KvpCodeCertificate $cms.SignerInfos[0].Certificate $SignerSha256
    return Read-KvpJson $Content
}
function Get-KvpServerManifest([string]$Bundle,[string]$SignerSha256) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($Bundle)
    try {
        $index=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
        $total=0L
        foreach($entry in $archive.Entries){if($entry.FullName.EndsWith('/')){continue};[void](Get-KvpChild ([IO.Path]::GetDirectoryName($Bundle)) $entry.FullName);if($entry.Length -gt 1073741824 -or -not $index.TryAdd($entry.FullName,$entry)){throw 'Archive size or duplicate path refused'};$total+=$entry.Length}
        if($total -gt 8589934592){throw 'Archive expansion bound exceeded'}
        function ReadEntry($Name,[long]$Limit){if(-not $index.ContainsKey($Name) -or $index[$Name].Length -lt 1 -or $index[$Name].Length -gt $Limit){throw 'Missing or oversized signed archive entry'};$s=$index[$Name].Open();try{$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);return ,$m.ToArray()}finally{$m.Dispose()}}finally{$s.Dispose()}}
        $manifest=Get-KvpCmsManifest (ReadEntry 'manifest.json' 67108864) (ReadEntry 'manifest.p7s' 1048576) $SignerSha256
        if($manifest.schema -cne 'kermaria-server-production-candidate-v1' -or $manifest.productName -cne 'Kermaria VPN' -or $manifest.configurationState -cne 'EMPTY' -or $manifest.dataAdmissionDefault -cne 'DENY' -or $manifest.defaultNetworkObjectsCreated -ne $false){throw 'Server identity or empty-state contract mismatch'}
        $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($file in $manifest.files){if(-not $names.Add($file.path) -or $file.path -in @('manifest.json','manifest.p7s') -or -not $index.ContainsKey($file.path)){throw 'Server archive manifest mismatch'};$entry=$index[$file.path];if($entry.Length -ne $file.bytes){throw 'Server archive length mismatch'};$s=$entry.Open();try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($s))}finally{$s.Dispose()};if($hash -ine $file.sha256){throw 'Server archive hash mismatch'}}
        if($names.Count+2 -ne $index.Count){throw 'Unlisted server archive content'}
        return $manifest
    } finally {$archive.Dispose()}
}
function Assert-KvpFingerprints([string]$SourceRoot,$Entries) {
    if(@($Entries).Count -eq 0){throw 'Source fingerprints missing'}
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($entry in $Entries){if(-not $names.Add($entry.path) -or (Get-KvpSha (Get-KvpChild $SourceRoot $entry.path)) -ine $entry.sha256){throw 'Source fingerprint mismatch'}}
}
function Get-KvpMsiProperties([string]$Package) {
    $installer=New-Object -ComObject WindowsInstaller.Installer
    $database=$null;$view=$null
    try {
        $database=$installer.OpenDatabase($Package,0);$view=$database.OpenView('SELECT `Property`, `Value` FROM `Property`');[void]$view.Execute();$properties=@{}
        while($null -ne ($record=$view.Fetch())){try{$properties[$record.StringData(1)]=$record.StringData(2)}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)}}
        return $properties
    } finally {foreach($obj in $view,$database,$installer){if($null -ne $obj){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj)}}}
}
function Assert-KvpMsi([string]$Package,[string]$Version,[string]$SignerSha256) {
    $signature=Get-AuthenticodeSignature -LiteralPath $Package
    if($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate){throw 'Client Authenticode invalid'}
    Assert-KvpCodeCertificate $signature.SignerCertificate $SignerSha256
    $properties=Get-KvpMsiProperties $Package
    if($properties['ProductName'] -cne 'Kermaria VPN' -or $properties['ProductVersion'] -cne $Version -or $properties['CandidateShippingState'] -cne 'NO_GO' -or $properties['InstallationMode'] -cne 'EMPTY' -or $properties['VpnAdmissionDefault'] -cne 'DENY'){throw 'MSI product/version/shipping contract mismatch'}
}
function Write-KvpUtf8([string]$Path,[string]$Text){[IO.File]::WriteAllText($Path,$Text.Replace("`r`n","`n"),[Text.UTF8Encoding]::new($false))}
