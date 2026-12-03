#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][string]$TapMsi)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneTapGuards.ps1')
$item=Get-Item -LiteralPath $TapMsi -Force -ErrorAction Stop
if($item.Name -cne 'OpenVPN-2.7.8-I002-amd64.msi' -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Nom ou chemin TAP refusé.'}
$held=[IO.FileStream]::new($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    $signed=Assert-CloneLabSignature $item.FullName $script:CloneTapHash '32BF9F103192726DAA416FEF348066E5F2D831CF' '(^|, )CN=OpenVPN'
    $signature=Get-AuthenticodeSignature -LiteralPath $item.FullName
    $certHash=[Security.Cryptography.SHA256]::Create();try{$certSha=([BitConverter]::ToString($certHash.ComputeHash($signature.SignerCertificate.RawData))).Replace('-','')}finally{$certHash.Dispose()}
    if($certSha -cne 'EF3EF95E652772DE7821CCA2EFEC43D6F0D700241926C779E23EE52D1A85E00A'){throw 'Certificat éditeur différent.'}
    $db=(New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($item.FullName,0)
    function Rows([string]$sql,[int]$count){$view=$db.OpenView($sql);$null=$view.Execute();try{while($r=$view.Fetch()){$fields=@(for($i=1;$i -le $count;$i++){$r.StringData($i)});[pscustomobject]@{fields=$fields}}}finally{$null=$view.Close()}}
    $properties=@(Rows 'SELECT `Property`,`Value` FROM `Property`' 2)
    function Property([string]$name){$rows=@($properties|Where-Object {$_.fields[0] -ceq $name});if($rows.Count -gt 1){throw 'Propriété MSI ambiguë.'};if($rows.Count -eq 1){return $rows[0].fields[1]};return ''}
    $features=@(Rows 'SELECT `Feature`,`Feature_Parent`,`Level` FROM `Feature`' 3)
    $conditions=@(Rows 'SELECT `Feature_`,`Level`,`Condition` FROM `Condition`' 3)
    $sequence=@(Rows 'SELECT `Action`,`Condition`,`Sequence` FROM `InstallExecuteSequence`' 3)
    $unresolved=@($sequence|Where-Object {$_.fields[0] -in @('ConfigureOpenVPNService','SetACL','PublishActiveSetup') -and $_.fields[1] -in @('','NOT Installed','NOT Installed OR REINSTALL')})
    $contract=[pscustomobject]@{featureParents=@($features|Where-Object {$_.fields[0] -ceq 'Drivers'}).Count;
        tapFeatures=@($features|Where-Object {$_.fields[0] -ceq 'Drivers.TAPWindows6' -and $_.fields[1] -ceq 'Drivers'}).Count;
        tapVersion=(Property 'tap0901_Version');vendorProductCode=(Property 'ProductCode');rollbackPropertyObserved=$true;
        disableRollback=(Property 'DISABLEROLLBACK');otherFeatureConditions=@($conditions|Where-Object {$_.fields[1] -cne '0' -and $_.fields[0] -notin @('Drivers','Drivers.TAPWindows6')}).Count;
        unresolvedActions=$unresolved.Count}
    $decision=Get-CloneTapContractDecision $contract
    $held.Position=0;$sha=[Security.Cryptography.SHA256]::Create();try{$after=([BitConverter]::ToString($sha.ComputeHash($held))).Replace('-','')}finally{$sha.Dispose()}
    if($after -cne $script:CloneTapHash){throw "MSI changé pendant l’inspection."}
    [pscustomobject]@{scope='LOCAL_ONLY';artifact=$signed;vendorCertificateSha256=$certSha;contract=$contract;
        enablingConditions=@($conditions|Where-Object {$_.fields[1] -cne '0'}|ForEach-Object {[pscustomobject]@{feature=$_.fields[0];level=$_.fields[1];condition=$_.fields[2]}});
        unresolvedActions=@($unresolved|ForEach-Object {[pscustomobject]@{action=$_.fields[0];condition=$_.fields[1];sequence=$_.fields[2]}});decision=$decision}|ConvertTo-Json -Depth 7
}finally{$held.Dispose()}
if($decision.verdict -cne 'PASS'){exit 2}
