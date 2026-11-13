[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('ikev2','l2tp_ipsec')][string]$Protocol,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.-]{3,253}$')][string]$ServerName,
    [Parameter(Mandatory)][guid]$LeaseId,
    [Parameter(Mandatory)][ValidateSet('PREPRODUCTION_CANDIDATE')][string]$Mode
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or $LeaseId -eq [guid]::Empty) { throw 'SYSTEM et bail explicite requis.' }
if ([Uri]::CheckHostName($ServerName) -ne [UriHostNameType]::Dns -or -not $ServerName.Contains('.')) { throw 'FQDN serveur requis.' }
$parent=Join-Path $env:ProgramFiles 'KermariaVpnNativeState'
$destination=Join-Path $parent $LeaseId.ToString('N')
$name='KVPN-MANAGED-'+$LeaseId.ToString('N')
$pbk=Join-Path $destination ($name+'.pbk')
function Assert-NoRedirect([string]$Path) {
    for($node=[IO.DirectoryInfo]::new($Path);$null -ne $node;$node=$node.Parent) {
        if ($node.Exists -and ($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Ancêtre redirigé.' }
    }
}
function Protect-Directory([string]$Path) {
    Assert-NoRedirect $Path
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path | Out-Null }
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl.SetOwner($admins);$acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @('S-1-5-18','S-1-5-32-544')) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
Assert-NoRedirect $destination
if (Test-Path -LiteralPath $destination) { throw 'Répertoire de bail déjà présent.' }
if (Test-Path -LiteralPath $parent) {
    $acl=Get-Acl -LiteralPath $parent
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Parent natif non protégé.' }
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Droit étranger sur parent natif.' }
    }
} else { Protect-Directory $parent }
Protect-Directory $destination
$created=$false;$entryId=[guid]::Empty
try {
    if (Get-VpnConnection -Name $name -ErrorAction SilentlyContinue) { throw 'Entrée temporaire déjà présente.' }
    $args=@{Name=$name;ServerAddress=$ServerName;SplitTunneling=$true;EncryptionLevel='Required';Force=$true;ErrorAction='Stop'}
    if($Protocol -eq 'ikev2') {$args.TunnelType='Ikev2';$args.AuthenticationMethod='MachineCertificate'}
    else {$args.TunnelType='L2tp';$args.AuthenticationMethod='MSChapv2'}
    Add-VpnConnection @args | Out-Null
    $created=$true
    $entry=Get-VpnConnection -Name $name -ErrorAction Stop;$entryId=[guid]$entry.Guid
    if($entryId -eq [guid]::Empty -or -not $entry.SplitTunneling -or $entry.RememberCredential -or $entry.UseWinlogonCredential) {throw 'Entrée RAS non conforme.'}
    if($Protocol -eq 'l2tp_ipsec' -and $entry.L2tpIPsecAuth -ne 'Certificate'){throw 'IPsec par certificat requis.'}
    $policy=Set-VpnConnectionIPsecConfiguration -ConnectionName $name -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -CipherTransformConstants AES256 -AuthenticationTransformConstants SHA256128 -PfsGroup None -Force -PassThru -ErrorAction Stop
    if(@($policy).Count -ne 1 -or "$($policy.EncryptionMethod)" -ne 'AES256' -or "$($policy.IntegrityCheckMethod)" -ne 'SHA256' -or "$($policy.DHGroup)" -ne 'Group14' -or "$($policy.CipherTransformConstants)" -ne 'AES256' -or "$($policy.AuthenticationTransformConstants)" -ne 'SHA256128' -or "$($policy.PfsGroup)" -ne 'None'){throw 'Politique IPsec non confirmée.'}
    $source=Join-Path $env:APPDATA 'Microsoft\Network\Connections\Pbk\rasphone.pbk'
    if((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'PBK utilisateur redirigé.'}
    $text=[IO.File]::ReadAllText($source)
    $sections=[regex]::Matches($text,'(?m)^\[([^\]\r\n]+)\][^\S\r\n]*\r?$')
    $selected=@($sections | Where-Object {$_.Groups[1].Value -ceq $name})
    if($selected.Count -ne 1){throw 'Section RAS unique non confirmée.'}
    $start=$selected[0].Index;$end=$text.Length
    foreach($section in $sections){if($section.Index -gt $start){$end=$section.Index;break}}
    $bytes=[Text.UnicodeEncoding]::new($false,$true).GetPreamble()+[Text.UnicodeEncoding]::new($false,$true).GetBytes($text.Substring($start,$end-$start))
    $stream=[IO.FileStream]::new($pbk,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    $acl=Get-Acl -LiteralPath $pbk;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));$acl.SetAccessRuleProtection($true,$true);Set-Acl -LiteralPath $pbk -AclObject $acl
    [pscustomobject]@{Mode=$Mode;EntryId=$entryId;EntryName=$name;PhonebookPath=$pbk}|ConvertTo-Json -Compress
} finally {
    if($created){
        $current=Get-VpnConnection -Name $name -ErrorAction Stop
        if($entryId -eq [guid]::Empty -or [guid]$current.Guid -ne $entryId){throw 'Identité du draft incertaine ; suppression refusée.'}
        Remove-VpnConnection -Name $name -Force -ErrorAction Stop | Out-Null
    }
}
