[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$out=Join-Path $root 'windows-transition-audit-observation.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $dir='C:\ProgramData\KermariaVPN\Server';$entries=@();$status='ok';$errorType=$null
    try {
        $files=@(Get-ChildItem -LiteralPath $dir -File -Filter 'engine-provision-*.json' -ErrorAction Stop | Where-Object {$_.Name -match '-(indexed-stage|transition)-'} | Select-Object -First 100)
        $entries=@(foreach($file in $files){$item=Get-Content -Raw -LiteralPath $file.FullName -ErrorAction Stop|ConvertFrom-Json;[pscustomobject]@{phase=$item.phase;operationId=$item.operationId;at=$item.at}})
    } catch { $status='unavailable';$errorType=$_.Exception.GetType().Name;$entries=@() }
    [pscustomobject]@{computer=$env:COMPUTERNAME;status=$status;errorType=$errorType;entries=$entries;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $out -Encoding UTF8
