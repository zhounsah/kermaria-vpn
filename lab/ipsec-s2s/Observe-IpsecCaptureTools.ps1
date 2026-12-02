[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'linux-capture-tools-observation.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S';$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source;$config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config'
    $cmd='for x in tcpdump timeout python3; do if command -v "$x" >/dev/null 2>&1; then echo "$x=available"; else echo "$x=missing"; fi; done'
    $saved=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try {$lines=@(& $ssh -F $config ipsec-peer $cmd 2>&1);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$saved}
    [pscustomobject]@{computer=$env:COMPUTERNAME;peer='kvp-ipsec-peer';exitCode=$code;output=@($lines|ForEach-Object {$_.ToString()});utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $out -Encoding UTF8
if($result.exitCode -ne 0){throw 'PEER_TOOL_OBSERVATION_FAILED'}
