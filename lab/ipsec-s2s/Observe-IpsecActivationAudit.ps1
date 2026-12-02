[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-custom-activation-audit-157.json'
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
    $status='ok';$errorType=$null;$entries=@()
    try {
        $files=@(Get-ChildItem -LiteralPath 'C:\ProgramData\KermariaVPN\Server\site-to-site-runtime-audit' -File -Filter '*.json' -ErrorAction Stop|Select-Object -First 100)
        $entries=@(foreach($file in $files){$item=Get-Content -Raw -LiteralPath $file.FullName -ErrorAction Stop|ConvertFrom-Json;if($item.tunnelId -ceq 'ipsec-lab-port-tunnel'){[pscustomobject]@{stage=$item.stage;action=$item.action;configurationSha256=$item.configurationSha256;error=$item.error;at=$item.at}}})
    } catch {$status='unavailable';$errorType=$_.Exception.GetType().Name;$entries=@()}
    [pscustomobject]@{computer=$env:COMPUTERNAME;status=$status;errorType=$errorType;entries=$entries;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $out -Encoding UTF8
