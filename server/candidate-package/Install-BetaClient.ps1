param(
    [Parameter(Mandatory)][string]$BundleDirectory,
    [Parameter(Mandatory)][string]$ProvisioningDirectory,
    [Parameter(Mandatory)][guid]$ExpectedMachineUuid,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$TrustedCodeSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$TrustedProvisioningSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$RootSha256,
    [switch]$ImportPublicRoot
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2

function Get-BetaSha256([byte[]]$Bytes) {
    $h=[Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-','') } finally { $h.Dispose() }
}
function Assert-BetaFields($Object,[string[]]$Required,[string[]]$Optional=@()) {
    if ($null -eq $Object -or $Object -is [array] -or $Object -isnot [pscustomobject]) { throw 'Objet JSON attendu.' }
    $names=@($Object.PSObject.Properties.Name)
    foreach($name in $Required) { if (@($names | Where-Object { $_ -ceq $name }).Count -ne 1) { throw "Champ requis absent : $name" } }
    foreach($name in $names) { if (@(($Required + $Optional) | Where-Object { $_ -ceq $name }).Count -ne 1) { throw "Champ inconnu : $name" } }
}
function Assert-BetaMachineIdentity([guid]$ExpectedMachineUuid) {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    if(-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur local requis.' }
    $actual=[guid](Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID
    if($ExpectedMachineUuid -eq [guid]::Empty -or $actual -ne $ExpectedMachineUuid) { throw 'Machine non autorisée par le dossier de déploiement.' }
}
function Assert-BetaSecureBoot($Manifest,[guid]$Machine) {
    $policy='REQUIRE_ENABLED'
    if($null -ne $Manifest.PSObject.Properties['secureBootPolicy']) { $policy=$Manifest.secureBootPolicy }
    if($policy -cnotin @('REQUIRE_ENABLED','ALLOW_EXISTING_DISABLED') -or $policy -isnot [string]) { throw 'Politique Secure Boot invalide.' }
    if($Machine -eq [guid]::Empty -or $Manifest.machineUuid -cne $Machine.ToString('D')) { throw 'Politique Secure Boot non liée à cette machine.' }
    $state=Confirm-SecureBootUEFI -ErrorAction Stop
    if($state -isnot [bool]) { throw 'État Secure Boot non déterminé.' }
    if(-not $state -and $policy -cne 'ALLOW_EXISTING_DISABLED') { throw 'Secure Boot actif requis.' }
}
function Assert-BetaClientManifest($Manifest) {
    if ($Manifest.role -cne 'client' -or $Manifest.clientMsi -cnotmatch '^[A-Za-z0-9_.-]+\.msi$') { throw 'Paquet client non reconnu.' }
    $msi=@($Manifest.files | Where-Object { $_.path -ceq $Manifest.clientMsi })
    $pki=@($Manifest.files | Where-Object { $_.path -ceq 'pki/Kermaria.Pki.exe' -or $_.path -ceq 'pki\Kermaria.Pki.exe' })
    if($msi.Count -ne 1 -or $msi[0].codeSigned -ne $true -or $msi[0].sha256 -notmatch '^[a-fA-F0-9]{64}$' -or $pki.Count -ne 1 -or $pki[0].codeSigned -ne $true) { throw 'MSI ou PKI signé absent du manifeste.' }
}
function Assert-BetaProvisioning($Manifest,[guid]$Machine,[string]$RootPin) {
    Assert-BetaFields $Manifest @('schema','scope','machineUuid','cngKeyName','rootSha256','clientSha256','crlUrl','msiSha256','productCode','productVersion','files') @('secureBootPolicy')
    if($Manifest.schema -cne 'kermaria-beta-client-provisioning-v1' -or $Manifest.scope -cne 'PREPRODUCTION_CANDIDATE' -or
       $Machine -eq [guid]::Empty -or $Manifest.machineUuid -cne $Machine.ToString('D') -or
       $Manifest.cngKeyName -cnotmatch '^[A-Za-z0-9_.-]{1,128}$' -or $Manifest.rootSha256 -notmatch '^[a-fA-F0-9]{64}$' -or
       $Manifest.rootSha256 -ine $RootPin -or $Manifest.clientSha256 -notmatch '^[a-fA-F0-9]{64}$' -or
       $Manifest.msiSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $Manifest.productVersion -cnotin @('0.4.0','0.4.1','0.4.2','0.5.0','0.5.1')) { throw 'Identité de provisioning invalide.' }
    $product=[guid]::Empty
    if(-not [guid]::TryParseExact($Manifest.productCode,'B',[ref]$product) -or $product -eq [guid]::Empty) { throw 'ProductCode invalide.' }
    $url=$null
    if(-not [uri]::TryCreate($Manifest.crlUrl,[UriKind]::Absolute,[ref]$url) -or $url.Scheme -cne 'http' -or $url.UserInfo -or $url.Fragment) { throw 'URL CRL invalide.' }
    $expected=@('root.der','client.cer','profiles.json','update-config.json','update-pipeline.json','renewal-config.v1.json','vpn-trust.json','updater-trust.json')
    if($Manifest.files -isnot [array] -or $Manifest.files.Count -ne $expected.Count) { throw 'Liste de fichiers de provisioning invalide.' }
    $seen=@{}
    foreach($entry in $Manifest.files) {
        Assert-BetaFields $entry @('path','sha256')
        if($entry.path -cnotin $expected -or $entry.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or $seen.ContainsKey($entry.path)) { throw 'Fichier de provisioning inconnu ou dupliqué.' }
        $seen[$entry.path]=$entry.sha256.ToUpperInvariant()
    }
    foreach($name in $expected) { if(-not $seen.ContainsKey($name)) { throw 'Fichier de provisioning absent.' } }
    return $seen
}
function Assert-BetaP256Spki([string]$Encoded) {
    try { $bytes=[Convert]::FromBase64String($Encoded) } catch { throw 'Clé publique updater invalide.' }
    # DER SubjectPublicKeyInfo: id-ecPublicKey, prime256v1, uncompressed EC point.
    $prefix=[byte[]](0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00,0x04)
    if($bytes.Length -ne 91 -or [Convert]::ToBase64String($bytes) -cne $Encoded) { throw 'SPKI P-256 non canonique.' }
    for($i=0;$i -lt $prefix.Length;$i++) { if($bytes[$i] -ne $prefix[$i]) { throw 'SPKI P-256 invalide.' } }
}
function Assert-BetaConfigurations($Profiles,$Update,$Pipeline,$Renewal,$VpnTrust,$UpdateTrust,$Manifest,[string]$VpnCheckpoint,[string]$UpdaterCheckpoint) {
    Assert-BetaFields $Profiles @('Mode','Profiles')
    if($Profiles.Mode -cne 'ACTIVE_CANDIDATE' -or $Profiles.Profiles -isnot [array] -or $Profiles.Profiles.Count -ne 1) { throw 'Un profil actif réel est requis.' }
    $p=$Profiles.Profiles[0]
    Assert-BetaFields $p @('Id','DisplayName','LocalMac','PeerMac','LocalIp','PeerIp','Port','Vlan','Revision','AdapterName','TransportLocalIp','TransportRemoteIp','TransportRemotePort','ServerName','Organization','Hub','RootSha256','ClientSha256','DeploymentScope') @('NetworkAccessEndpoint','DnsServers')
    $networkProperty=$p.PSObject.Properties['NetworkAccessEndpoint']
    if($null -ne $networkProperty -and $Manifest.productVersion -cnotin @('0.4.1','0.4.2','0.5.0','0.5.1')) { throw 'Le profil Gateway exige le client 0.4.1.' }
    $dnsProperty=$p.PSObject.Properties['DnsServers']
    if($null -ne $dnsProperty) {
        if($Manifest.productVersion -cnotin @('0.4.2','0.5.0','0.5.1') -or $dnsProperty.Value -isnot [array] -or $dnsProperty.Value.Count -gt 8) { throw 'DNS explicites : client 0.4.2 et liste bornée requis.' }
        if($dnsProperty.Value.Count -gt 0 -and ($null -eq $networkProperty -or [string]::IsNullOrWhiteSpace($networkProperty.Value))) { throw 'DNS explicites sans droits réseau signés.' }
        $seenDns=@{}
        foreach($address in $dnsProperty.Value) {
            $parsed=$null
            if($address -isnot [string] -or -not [Net.IPAddress]::TryParse($address,[ref]$parsed) -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $parsed.ToString() -cne $address -or $seenDns.ContainsKey($address)) { throw 'DNS IPv4 canonique et unique requis.' }
            $seenDns[$address]=$true
        }
    }
    if($p.DeploymentScope -cne 'PREPRODUCTION_CANDIDATE' -or $p.RootSha256 -ine $Manifest.rootSha256 -or $p.ClientSha256 -ine $Manifest.clientSha256 -or $p.Id -cnotmatch '^[A-Za-z0-9_-]{1,64}$' -or $p.Organization -cnotmatch '^[A-Za-z0-9_-]{1,64}$' -or $p.Hub -cnotmatch '^[A-Za-z0-9_-]{1,64}$') { throw 'Profil non lié au certificat approuvé.' }
    if($p.LocalMac -notmatch '^[a-fA-F0-9]{12}$' -or $p.PeerMac -notmatch '^[a-fA-F0-9]{12}$' -or [string]::IsNullOrWhiteSpace($p.DisplayName) -or $p.DisplayName.Length -gt 100 -or [string]::IsNullOrWhiteSpace($p.AdapterName) -or $p.AdapterName.Length -gt 127 -or [string]::IsNullOrWhiteSpace($p.ServerName) -or $p.Port -lt 1 -or $p.Port -gt [uint32]::MaxValue -or $p.TransportRemotePort -lt 1 -or $p.TransportRemotePort -gt 65535 -or $p.Vlan -lt 1 -or $p.Vlan -gt 4094 -or $p.Revision -lt 1) { throw 'Paramètres du profil invalides.' }
    $ips=@(); foreach($value in @($p.LocalIp,$p.PeerIp,$p.TransportLocalIp,$p.TransportRemoteIp)) { $parsed=$null; if(-not [Net.IPAddress]::TryParse($value,[ref]$parsed) -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'IPv4 de profil invalide.' }; $ips+=,$parsed }
    $a=$ips[0].GetAddressBytes(); $b=$ips[1].GetAddressBytes()
    if(-not ($a[0] -eq 10 -or ($a[0] -eq 172 -and $a[1] -ge 16 -and $a[1] -le 31) -or ($a[0] -eq 192 -and $a[1] -eq 168)) -or $a[0] -ne $b[0] -or $a[1] -ne $b[1] -or $a[2] -ne $b[2] -or ($a[3] -band 252) -ne ($b[3] -band 252) -or ($a[3] -band 3) -notin @(1,2) -or ($b[3] -band 3) -notin @(1,2) -or $a[3] -eq $b[3] -or $ips[2].Equals([Net.IPAddress]::Any) -or $ips[3].Equals([Net.IPAddress]::Any) -or [Net.IPAddress]::IsLoopback($ips[2]) -or [Net.IPAddress]::IsLoopback($ips[3])) { throw 'Adresses du profil refusées.' }
    Assert-BetaFields $Update @('schema','clientId','origin','endpoint','clientCertificateSha256','codeSignerCertificateSha256','metadataPublicKey','packagePublicKey','pollIntervalSeconds','deploymentScope')
    if($Update.schema -cne 'kermaria-update-config-v1' -or $Update.deploymentScope -cne 'PREPRODUCTION_CANDIDATE' -or $Update.clientCertificateSha256 -ine $Manifest.clientSha256) { throw 'Configuration updater non liée au certificat.' }
    $origin=$null; $endpoint=$null
    if($Update.clientId -cnotmatch '^[A-Za-z0-9_.-]{1,128}$' -or $Update.codeSignerCertificateSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $Update.pollIntervalSeconds -lt 60 -or $Update.pollIntervalSeconds -gt 86400 -or -not [uri]::TryCreate($Update.origin,[UriKind]::Absolute,[ref]$origin) -or -not [uri]::TryCreate($Update.endpoint,[UriKind]::Absolute,[ref]$endpoint) -or $origin.Scheme -cne 'https' -or $origin.AbsolutePath -cne '/' -or $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $endpoint.Scheme -cne 'https' -or $endpoint.UserInfo -or $endpoint.Fragment -or $endpoint.IdnHost -cne $origin.IdnHost -or $endpoint.Port -ne $origin.Port) { throw 'Configuration réseau updater invalide.' }
    Assert-BetaFields $Pipeline @('schema','mode','organization','catalogPublicKey') @('manageAgentService')
    if($Pipeline.mode -cne 'ACTIVE_CANDIDATE' -or $Pipeline.organization -cne $p.Organization -or $Pipeline.schema -cnotin @('kermaria-update-pipeline-v1','kermaria-update-pipeline-v2')) { throw 'Pipeline incorrect.' }
    foreach($encoded in @($Update.metadataPublicKey,$Update.packagePublicKey,$Pipeline.catalogPublicKey)) { Assert-BetaP256Spki $encoded }
    if($null -ne $networkProperty -and $null -ne $networkProperty.Value) {
        if($networkProperty.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($networkProperty.Value)) { throw 'Endpoint Gateway invalide.' }
        $network=$null
        if(-not [uri]::TryCreate($networkProperty.Value,[UriKind]::Absolute,[ref]$network) -or $network.Scheme -cne 'https' -or $network.UserInfo -or $network.Fragment -or $network.IdnHost -cne $origin.IdnHost -or $network.Port -ne $origin.Port -or $network.AbsolutePath -cne '/machine/v1/network-access/grant' -or $network.Query -cne ('?clientId='+[uri]::EscapeDataString($Update.clientId)+'&gateway=0')) { throw 'Endpoint Gateway différent de la cible approuvée.' }
        if($Update.metadataPublicKey -cne $Pipeline.catalogPublicKey) { throw 'Clé publique des droits réseau différente de la clé du catalogue.' }
    }
    if(($Pipeline.schema -ceq 'kermaria-update-pipeline-v1' -and $Pipeline.PSObject.Properties['manageAgentService']) -or ($Pipeline.schema -ceq 'kermaria-update-pipeline-v2' -and $Pipeline.manageAgentService -ne $true)) { throw 'Maintenance updater incorrecte.' }
    Assert-BetaFields $Renewal @('schema','mode','organization')
    if($Renewal.schema -cne 'kermaria-update-renewal-v1' -or $Renewal.mode -cne 'PREPRODUCTION_CANDIDATE' -or $Renewal.organization -cne $p.Organization) { throw 'Renouvellement incorrect.' }
    foreach($pair in @(@($VpnTrust,$VpnCheckpoint),@($UpdateTrust,$UpdaterCheckpoint))) {
        $t=$pair[0]; Assert-BetaFields $t @('schema','scope','issuerSha256','crlUrl','checkpointDirectory')
        if($t.schema -cne 'kermaria-candidate-trust-v1' -or $t.scope -cne 'PREPRODUCTION_CANDIDATE' -or $t.issuerSha256 -ine $Manifest.rootSha256 -or $t.crlUrl -cne $Manifest.crlUrl -or $t.checkpointDirectory -cne $pair[1]) { throw 'Confiance CRL incorrecte.' }
    }
}
function Get-BetaMsiProperty($Database,[string]$Name) {
    $view=$Database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$Name'"); $record=$null
    try { [void]$view.Execute(); $record=$view.Fetch(); if($null -eq $record){throw 'Propriété MSI absente.'}; $record.StringData(1) }
    finally { if($null -ne $record){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)}; [void]$view.Close(); [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view) }
}
function Assert-BetaGatewayPayload([string]$Version,[string[]]$FileNames) {
    if($Version -cnotin @('0.4.1','0.4.2','0.5.0','0.5.1')) { return }
    foreach($name in $FileNames) { if(($name -split '\|')[-1] -ieq 'Kermaria.NetworkAccess.dll') { return } }
    throw 'Dépendance Kermaria.NetworkAccess.dll absente du MSI Gateway.'
}
function Get-BetaMsiFileNames($Database) {
    $view=$Database.OpenView('SELECT `FileName` FROM `File`'); $items=New-Object 'System.Collections.Generic.List[string]'
    try {
        [void]$view.Execute()
        while($null -ne ($record=$view.Fetch())) {
            try { if($items.Count -ge 20000) { throw 'Table de fichiers MSI trop volumineuse.' }; $items.Add($record.StringData(1)) }
            finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record) }
        }
    } finally { [void]$view.Close(); [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view) }
    return $items.ToArray()
}
function Assert-BetaNoRelatedProduct {
    $buffer=New-Object Text.StringBuilder 39
    $status=[BetaMsiNative]::EnumRelated('{765DFBBE-AB8C-4849-BB07-126909B0BE96}',0,0,$buffer)
    if($status -eq 0) { throw 'Produit MSI apparenté déjà présent.' }
    if($status -ne 259) { throw 'Inventaire Windows Installer indisponible.' }
}
function Assert-BetaInstalledComponent([string]$Product,[string]$Component,[string]$ExpectedPath) {
    $buffer=New-Object Text.StringBuilder 1024; [uint32]$length=1024
    if([BetaMsiNative]::ComponentPath($Product,$Component,$buffer,[ref]$length) -ne 3 -or $buffer.ToString() -ine $ExpectedPath -or -not (Test-Path -LiteralPath $ExpectedPath -PathType Leaf)) { throw 'Composant MSI installé non confirmé.' }
}
function Write-BetaAtomic([string]$Path,[byte[]]$Bytes) {
    if(Test-Path -LiteralPath $Path) { throw 'Collision de configuration.' }
    $tmp=Join-Path (Split-Path -Parent $Path) ('.stage-'+[guid]::NewGuid().ToString('N'))
    $f=[IO.FileStream]::new($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try { $f.Write($Bytes,0,$Bytes.Length); $f.Flush($true) } finally { $f.Dispose() }
    [IO.File]::Move($tmp,$Path)
}
function Assert-BetaSignature([string]$Path,[string]$Thumbprint) {
    $s=Get-AuthenticodeSignature -LiteralPath $Path
    if($s.Status -ne 'Valid' -or $null -eq $s.SignerCertificate -or $s.SignerCertificate.Thumbprint -ine $Thumbprint) { throw 'Signature Authenticode refusée.' }
}
function Assert-BetaSourceFile([string]$Path) {
    $acl=Get-Acl -LiteralPath $Path
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Propriétaire de source non fiable.' }
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Source accessible à une identité non autorisée.' }
    }
}
function Assert-BetaAncestors([string]$Path) {
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $rights=[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
    for($dir=[IO.Path]::GetDirectoryName($Path);$dir;$dir=[IO.Path]::GetDirectoryName($dir)) {
        if(-not (Test-Path -LiteralPath $dir)) { continue }
        $item=Get-Item -LiteralPath $dir -Force
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Ancêtre redirigé.' }
        $acl=Get-Acl -LiteralPath $dir
        $descriptor=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
        if($null -eq $descriptor.DiscretionaryAcl -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'Ancêtre sans propriétaire ou DACL fiable.' }
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if($rule.AccessControlType -eq 'Allow' -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ($rule.FileSystemRights -band $rights) -ne 0 -and $rule.IdentityReference.Value -notin $trusted) { throw 'Ancêtre modifiable par une identité non autorisée.' }
        }
    }
}
function Get-BetaClientUri($Certificate) {
    $ext=@($Certificate.Extensions | Where-Object { $_.Oid.Value -ceq '2.5.29.17' })
    if($ext.Count -ne 1) { throw 'SAN client absent ou ambigu.' }
    $bytes=$ext[0].RawData; $pos=0
    if($bytes.Length -lt 4 -or $bytes[0] -ne 0x30) { throw 'SAN invalide.' }
    $pos=1
    $first=[int]$bytes[$pos]; $pos++
    if($first -lt 128) { $outer=$first } else { $count=$first -band 127; if($count -lt 1 -or $count -gt 2 -or $pos+$count -gt $bytes.Length -or $bytes[$pos] -eq 0){throw 'Longueur SAN invalide.'}; $outer=0; for($i=0;$i -lt $count;$i++){ $outer=($outer -shl 8)+$bytes[$pos];$pos++ }; if($outer -lt 128){throw 'Longueur SAN non canonique.'} }
    if($outer -ne $bytes.Length-$pos -or $bytes[$pos] -ne 0x86){throw 'SAN URI unique requis.'}; $pos++
    if($pos -ge $bytes.Length){throw 'SAN tronqué.'}; $first=[int]$bytes[$pos];$pos++
    if($first -lt 128){$length=$first}else{$count=$first -band 127;if($count -lt 1 -or $count -gt 2 -or $pos+$count -gt $bytes.Length -or $bytes[$pos] -eq 0){throw 'Longueur URI invalide.'};$length=0;for($i=0;$i -lt $count;$i++){$length=($length -shl 8)+$bytes[$pos];$pos++};if($length -lt 128){throw 'Longueur URI non canonique.'}}
    if($length -ne $bytes.Length-$pos -or $length -eq 0){throw 'SAN URI invalide.'}
    for($i=$pos;$i -lt $bytes.Length;$i++){if($bytes[$i] -gt 127){throw 'SAN URI non ASCII.'}}
    return [Text.Encoding]::ASCII.GetString($bytes,$pos,$length)
}
function Test-BetaBytesEqual([byte[]]$Left,[byte[]]$Right) {
    if($Left.Length -ne $Right.Length) { return $false }
    for($i=0;$i -lt $Left.Length;$i++) { if($Left[$i] -ne $Right[$i]) { return $false } }
    return $true
}
function Get-BetaRootAlreadyTrusted($RootStore,[byte[]]$RootDer,[string]$RootPin,[string]$RootSubject) {
    if($RootPin -notmatch '^[a-fA-F0-9]{64}$' -or (Get-BetaSha256 $RootDer) -ine $RootPin) { throw 'Empreinte DER de CA incorrecte.' }
    $present=$false
    foreach($c in $RootStore.Certificates) {
        $samePin=(Get-BetaSha256 $c.RawData) -ieq $RootPin
        $sameBytes=Test-BetaBytesEqual $c.RawData $RootDer
        if($samePin -or $sameBytes) {
            if(-not $samePin -or -not $sameBytes -or $c.Archived) { throw 'CA épinglée ambiguë ou archivée.' }
            $present=$true
        } elseif($c.Subject -ceq $RootSubject) { throw 'Sujet de CA présent avec un autre DER.' }
    }
    return $present
}
function Set-BetaPublicRoot($RootStore,[byte[]]$RootDer,[string]$RootPin,[string]$RootSubject,[string]$RootPath,[string]$Audit,[bool]$ImportAllowed) {
    if(Get-BetaRootAlreadyTrusted $RootStore $RootDer $RootPin $RootSubject) {
        Write-CandidateAudit $Audit 'beta.root' 'root_already_trusted'
    } else {
        if(-not $ImportAllowed) { throw 'CA absente ; ImportPublicRoot explicite requis.' }
        Import-Certificate -FilePath $RootPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        Write-CandidateAudit $Audit 'beta.root' 'root_imported'
    }
}
function Assert-BetaNewState([string[]]$Paths,[string[]]$Services,$CertStore,[byte[]]$ClientDer) {
    foreach($path in $Paths) { if(Test-Path -LiteralPath $path) { throw "Collision : $path" } }
    foreach($name in $Services) { if($null -ne (Get-Service -Name $name -ErrorAction SilentlyContinue)) { throw "Service existant : $name" } }
    foreach($c in $CertStore.Certificates) { if((Get-BetaSha256 $c.RawData) -eq (Get-BetaSha256 $ClientDer)) { throw 'Certificat client déjà présent.' } }
}
function Invoke-BetaClient {
    if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1) { throw 'Windows PowerShell 5.1 requis.' }
    Assert-BetaMachineIdentity $ExpectedMachineUuid
    $common=Join-Path $PSScriptRoot 'Common.ps1'
    Assert-BetaAncestors $common
    Assert-BetaSourceFile $common
    $commonLock=[IO.File]::Open($common,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $mutex=[Threading.Mutex]::new($false,'Global\KermariaVpnBetaClientInstallV1')
    $acquired=$false
    $locks=New-Object 'System.Collections.Generic.List[System.IO.FileStream]'
    $stores=@(); $key=$null; $installer=$null; $database=$null; $audit=$null
    try {
        try { $acquired=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { throw 'Installation précédente interrompue ; inspection manuelle requise.' }
        if(-not $acquired) { throw 'Une installation est déjà en cours.' }
        Assert-BetaSignature $common $TrustedCodeSignerThumbprint
        . $common
        foreach($dir in @($BundleDirectory,$ProvisioningDirectory)) { Assert-CandidatePath $dir; Assert-BetaAncestors $dir; Assert-CandidatePrivate $dir; Assert-CandidateTree $dir }
        # Open all supplied files read-only with no sharing for writers/deleters before verification.
        foreach($dir in @($BundleDirectory,$ProvisioningDirectory)) {
            foreach($item in @(Get-ChildItem -LiteralPath $dir -Recurse -Force)) {
                if($item.PSIsContainer) { Assert-CandidatePrivate $item.FullName }
                else { Assert-BetaSourceFile $item.FullName; $locks.Add([IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)) }
            }
        }
        $bundle=Assert-CandidateBundle $BundleDirectory $TrustedCodeSignerThumbprint
        Assert-BetaClientManifest $bundle
        $declared=@{}; foreach($entry in $bundle.files) { $declared[$entry.path.Replace('/','\')]=$true }
        foreach($item in @(Get-ChildItem -LiteralPath $BundleDirectory -Recurse -File -Force)) {
            $relative=$item.FullName.Substring($BundleDirectory.Length+1)
            if($relative -notin @('manifest.json','manifest.p7s') -and -not $declared.ContainsKey($relative)) { throw 'Fichier client non déclaré dans le manifeste.' }
        }
        $msi=Join-Path $BundleDirectory $bundle.clientMsi; $pki=Join-Path $BundleDirectory 'pki\Kermaria.Pki.exe'
        Assert-BetaSignature $msi $TrustedCodeSignerThumbprint; Assert-BetaSignature $pki $TrustedCodeSignerThumbprint
        $manifestFile=Join-Path $ProvisioningDirectory 'manifest.json'; $cmsFile=Join-Path $ProvisioningDirectory 'manifest.p7s'
        $bytes=[IO.File]::ReadAllBytes($manifestFile); $signature=[IO.File]::ReadAllBytes($cmsFile)
        if($bytes.Length -eq 0 -or $bytes.Length -gt 65536 -or $signature.Length -eq 0 -or $signature.Length -gt 65536) { throw 'Manifeste CMS de provisioning invalide.' }
        Add-Type -AssemblyName System.Security
        $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true)
        $cms.Decode($signature); $cms.CheckSignature($true)
        if($cms.SignerInfos.Count -ne 1 -or $null -eq $cms.SignerInfos[0].Certificate -or $cms.SignerInfos[0].Certificate.Thumbprint -ine $TrustedProvisioningSignerThumbprint) { throw 'Signataire CMS de provisioning refusé.' }
        $signer=$cms.SignerInfos[0].Certificate
        if([DateTime]::UtcNow -lt $signer.NotBefore.ToUniversalTime() -or [DateTime]::UtcNow -ge $signer.NotAfter.ToUniversalTime()) { throw 'Signataire CMS expiré ou pas encore valide.' }
        $m=([Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json)
        $hashes=Assert-BetaProvisioning $m $ExpectedMachineUuid $RootSha256
        Assert-BetaSecureBoot $m $ExpectedMachineUuid
        $allowed=@('manifest.json','manifest.p7s')+@($hashes.Keys)
        foreach($item in @(Get-ChildItem -LiteralPath $ProvisioningDirectory -Force)) { if($item.PSIsContainer -or $item.Name -cnotin $allowed) { throw 'Contenu de provisioning non déclaré.' } }
        $data=@{}
        foreach($name in $hashes.Keys) {
            $path=Join-Path $ProvisioningDirectory $name; Assert-CandidatePath $path
            $max=if($name -in @('root.der','client.cer')){131072}elseif($name -eq 'profiles.json'){65536}elseif($name -eq 'update-config.json'){16384}else{8192}
            if((Get-Item -LiteralPath $path).Length -gt $max) { throw 'Fichier de provisioning trop volumineux.' }
            $data[$name]=[IO.File]::ReadAllBytes($path)
            if($data[$name].Length -eq 0 -or $data[$name].Length -gt $max -or (Get-BetaSha256 $data[$name]) -cne $hashes[$name]) { throw 'Empreinte ou taille du provisioning incorrecte.' }
        }
        if((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ine $m.msiSha256) { throw 'MSI différent du provisioning signé.' }
        foreach($name in @('root.der','client.cer')) { if([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($data[$name]) -ne [Security.Cryptography.X509Certificates.X509ContentType]::Cert) { throw 'Certificats DER publics requis ; aucun conteneur privé accepté.' } }
        $root=[Security.Cryptography.X509Certificates.X509Certificate2]::new($data['root.der'])
        $leaf=[Security.Cryptography.X509Certificates.X509Certificate2]::new($data['client.cer'])
        if($root.HasPrivateKey -or $leaf.HasPrivateKey -or (Get-BetaSha256 $root.RawData) -ine $RootSha256 -or (Get-BetaSha256 $leaf.RawData) -ine $m.clientSha256 -or (Get-BetaSha256 $data['root.der']) -ine $RootSha256 -or (Get-BetaSha256 $data['client.cer']) -ine $m.clientSha256) { throw 'Certificats DER publics ou empreintes invalides.' }
        $ca=@($root.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] -and $_.CertificateAuthority })
        if($ca.Count -ne 1) { throw 'CA épinglée invalide.' }
        $key=[Security.Cryptography.CngKey]::Open($m.cngKeyName,[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
        if($key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None -or $key.Algorithm -ne [Security.Cryptography.CngAlgorithm]::ECDsaP256) { throw 'Clé CNG machine non conforme.' }
        $public=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($leaf)
        if($null -eq $public -or $public -isnot [Security.Cryptography.ECDsaCng]) { throw 'Clé publique EC non disponible.' }
        try { $expectedKey=$key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob); $actualKey=$public.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob); if([Convert]::ToBase64String($expectedKey) -cne [Convert]::ToBase64String($actualKey)){throw 'Certificat et clé CNG différents.'} } finally { $public.Dispose() }
        $vpn=Join-Path $env:ProgramData 'KermariaVpnL3Active'; $up=Join-Path $env:ProgramData 'KermariaVPN\ActiveUpdate'; $state=Join-Path $env:ProgramData 'KermariaVPN\BetaClientInstall'
        $vpnCrl=Join-Path $state 'VpnCrl'; $upCrl=Join-Path $state 'UpdaterCrl'
        foreach($name in @('profiles.json','update-config.json','update-pipeline.json','renewal-config.v1.json','vpn-trust.json','updater-trust.json')) { $data[$name+'.jsonobj']=[Text.UTF8Encoding]::new($false,$true).GetString($data[$name]) | ConvertFrom-Json }
        Assert-BetaConfigurations $data['profiles.json.jsonobj'] $data['update-config.json.jsonobj'] $data['update-pipeline.json.jsonobj'] $data['renewal-config.v1.json.jsonobj'] $data['vpn-trust.json.jsonobj'] $data['updater-trust.json.jsonobj'] $m $vpnCrl $upCrl
        $organization=$data['update-pipeline.json.jsonobj'].organization; $clientId=$data['update-config.json.jsonobj'].clientId
        if($organization -cnotmatch '^[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?$' -or $clientId -cnotmatch '^[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?$' -or $organization.Length -gt 64 -or $clientId.Length -gt 64 -or (Get-BetaClientUri $leaf) -cne "urn:kermaria:update:PREPRODUCTION_CANDIDATE:${organization}:${clientId}") { throw 'SAN du certificat différent de la configuration updater.' }
        if($data['update-config.json.jsonobj'].codeSignerCertificateSha256 -ine (Get-BetaSha256 (Get-AuthenticodeSignature -LiteralPath $msi).SignerCertificate.RawData)) { throw 'Signataire updater différent du MSI approuvé.' }
        $program=Join-Path $env:ProgramFiles $(if($m.productVersion -cin @('0.5.0','0.5.1')){'Kermaria VPN'}else{'Kermaria VPN Client L3 actif'}); $services=@('KermariaVpnL3ActiveClient','KermariaVpnL3ActiveUpdate')
        foreach($path in @($vpn,$up,$state,$program)) { Assert-CandidatePath $path; Assert-BetaAncestors $path }
        $flags=[Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::IncludeArchived
        $my=[Security.Cryptography.X509Certificates.X509Store]::new('My','LocalMachine'); $my.Open($flags); $stores+= $my
        $roots=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine'); $roots.Open($flags); $stores+= $roots
        Assert-BetaNewState @($vpn,$up,$state,$program) $services $my $data['client.cer']
        $rootAlreadyTrusted=Get-BetaRootAlreadyTrusted $roots $data['root.der'] $RootSha256 $root.Subject
        if(-not $rootAlreadyTrusted -and -not $ImportPublicRoot) { throw 'CA absente ; ImportPublicRoot explicite requis.' }
        foreach($c in $my.Certificates) { if($c.Issuer -ceq $leaf.Issuer -and $c.SerialNumber -ceq $leaf.SerialNumber) { throw 'Émetteur et numéro de certificat déjà présents.' } }
        # Refuse any existing certificate bound to the same machine key.
        foreach($existing in $my.Certificates) {
            $existingPublic=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($existing)
            if($null -ne $existingPublic) {
                try { if($existingPublic -isnot [Security.Cryptography.ECDsaCng]) { throw 'Clé publique existante non inspectable.' }; if([Convert]::ToBase64String($existingPublic.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)) -ceq [Convert]::ToBase64String($expectedKey)) { throw 'Clé publique déjà associée à un certificat.' } } finally { $existingPublic.Dispose() }
            }
            if($existing.HasPrivateKey) {
                $priv=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($existing)
                if($null -eq $priv) { continue }
                try { if($priv -isnot [Security.Cryptography.ECDsaCng]) { throw 'Clé existante non inspectable.' }; if($priv.Key.UniqueName -ceq $key.UniqueName) { throw 'Clé CNG déjà associée à un certificat.' } } finally { $priv.Dispose() }
            }
        }
        if(-not ('BetaMsiNative' -as [type])) {
            Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
public static class BetaMsiNative {
 [DllImport("msi.dll", CharSet=CharSet.Unicode, EntryPoint="MsiEnumRelatedProductsW")] public static extern uint EnumRelated(string upgrade, uint reserved, uint index, StringBuilder product);
 [DllImport("msi.dll", CharSet=CharSet.Unicode, EntryPoint="MsiGetComponentPathW")] public static extern int ComponentPath(string product, string component, StringBuilder path, ref uint length);
}
'@
        }
        Assert-BetaNoRelatedProduct
        $installer=New-Object -ComObject WindowsInstaller.Installer
        $database=$installer.OpenDatabase($msi,0)
        $upgrade=Get-BetaMsiProperty $database 'UpgradeCode'; $product=Get-BetaMsiProperty $database 'ProductCode'; $version=Get-BetaMsiProperty $database 'ProductVersion'
        if([guid]$upgrade -ne [guid]'765DFBBE-AB8C-4849-BB07-126909B0BE96' -or [guid]$product -ne [guid]$m.productCode -or $version -cne $m.productVersion) { throw 'Identité MSI incompatible.' }
        if($version -cin @('0.4.1','0.4.2','0.5.0','0.5.1')) { Assert-BetaGatewayPayload $version @(Get-BetaMsiFileNames $database) }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database); $database=$null
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer); $installer=$null
        foreach($s in $stores){$s.Close()}; $stores=@()
        # No mutation before this point. A partially created root is a durable refusal on rerun.
        foreach($path in @($vpn,$up,$state,$program)) { if(Test-Path -LiteralPath $path) { throw 'Collision apparue après précontrôle.' } }
        New-CandidatePrivate $state
        $audit=Join-Path $state 'setup-audit.jsonl'; Write-CandidateAudit $audit 'beta.install' 'begin'
        foreach($path in @($vpnCrl,$upCrl,(Join-Path $state 'BootstrapCrl'),$vpn,$up,(Join-Path $up 'ApplyLab'),(Join-Path $up 'ApplyLab\Helper'),(Join-Path $up 'History'))) { New-CandidatePrivate $path }
        $crlState=Join-Path $state 'BootstrapCrl\accept.json'
        & $pki bootstrap-accept --key-name $m.cngKeyName --certificate (Join-Path $ProvisioningDirectory 'client.cer') --issuer (Join-Path $ProvisioningDirectory 'root.der') --issuer-sha256 $RootSha256 --crl-url $m.crlUrl --crl-state $crlState --kind client
        if($LASTEXITCODE -ne 0) { throw 'Bootstrap PKI échoué ; état conservé.' }
        # Re-read Root without taking ownership, including when trust was already present at preflight.
        $roots=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine'); $roots.Open($flags); $stores+= $roots
        Set-BetaPublicRoot $roots $data['root.der'] $RootSha256 $root.Subject (Join-Path $ProvisioningDirectory 'root.der') $audit ([bool]$ImportPublicRoot)
        $roots.Close(); $stores=@()
        Write-CandidateAudit $audit 'beta.pki' 'accepted'
        $log=Join-Path $state 'msi-install.log'
        $process=Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','/L*v',('"'+$log+'"')) -Wait -PassThru -WindowStyle Hidden
        try { $exit=$process.ExitCode } finally { $process.Dispose() }
        Write-CandidateAudit $audit 'beta.msi' ('exit_'+$exit)
        if($exit -ne 0) { throw "MSI code $exit ; état conservé, aucune reprise automatique." }
        Assert-BetaInstalledComponent $product $(if($version -cin @('0.5.0','0.5.1')){'{DC8ECB43-4619-477E-B9D7-7B55C84C5469}'}else{'{B97100DD-6EB3-4207-B337-9E45E7BC723A}'}) (Join-Path $program 'service\Kermaria.Agent.exe')
        Assert-BetaInstalledComponent $product $(if($version -cin @('0.5.0','0.5.1')){'{EF93E3A4-9C6E-47CC-BB08-C8E9C6B4E843}'}else{'{44952C68-3376-472A-AC27-0E3BA52C5681}'}) (Join-Path $program 'updater\Kermaria.Update.Service.exe')
        if($version -cin @('0.4.1','0.4.2','0.5.0','0.5.1')) {
            $networkDll=Join-Path $program 'service\Kermaria.NetworkAccess.dll'
            Assert-CandidatePath $networkDll
            if(-not (Test-Path -LiteralPath $networkDll -PathType Leaf)) { throw 'Dépendance Gateway absente du service installé.' }
        }
        foreach($pair in @(@($vpn,'profiles.json','profiles.json'),@($vpn,'candidate-trust.json','vpn-trust.json'),@($up,'update-config.json','update-config.json'),@($up,'update-pipeline.json','update-pipeline.json'),@($up,'renewal-config.v1.json','renewal-config.v1.json'),@($up,'candidate-trust.json','updater-trust.json'))) { Write-BetaAtomic (Join-Path $pair[0] $pair[1]) $data[$pair[2]] }
        $exe=Join-Path $program 'updater\Kermaria.Update.Service.exe'
        Assert-BetaSignature $exe $TrustedCodeSignerThumbprint
        foreach($arg in @('--initialize-journal-active','--initialize-catalog-active','--initialize-inventory-active')) { & $exe $arg; if($LASTEXITCODE -ne 0) { throw "Initialisation $arg échouée ; état conservé." } }
        foreach($name in $services) { Start-Service -Name $name -ErrorAction Stop }
        Write-CandidateAudit $audit 'beta.install' 'complete'
        Write-Output 'Client installé et configuré. Enrôlement serveur requis ; connexion VPN non observée.'
    } catch {
        if($audit -and (Test-Path -LiteralPath $audit)) { try { Write-CandidateAudit $audit 'beta.install' 'failed' } catch {} }
        throw
    } finally {
        if($null -ne $database){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)}
        if($null -ne $installer){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)}
        foreach($s in $stores){$s.Close()}; if($null -ne $key){$key.Dispose()}; foreach($f in $locks){$f.Dispose()}; if($acquired){$mutex.ReleaseMutex()}; $mutex.Dispose(); $commonLock.Dispose()
    }
}
Invoke-BetaClient
