[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'wan-capture-read-preflight.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516';$peer=Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
foreach($check in @(@{vm=$vm;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A')},@{vm=$peer;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-B')})){
    $a=@(Get-VMNetworkAdapter -VM $check.vm)
    if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin $check.switches -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count -or @($a.SwitchName|Sort-Object -Unique).Count -ne 2){throw 'NETWORK_SCOPE_MISMATCH'}
}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S';$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source;$config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config'
    $command=@'
set -eu
f=/var/tmp/kvp-ipsec-s2s-capture-preflight-v2/wan.pcap
test -f "$f"
test ! -L "$f"
test "$(stat -c %a "$f")" = 600
tcpdump -n -r "$f" >/dev/null 2>&1
sha256sum "$f" | cut -d " " -f 1
echo CAPTURE_READ_PASS # trailing CR is harmless inside this comment
'@
    $saved=$ErrorActionPreference;$savedEncoding=$OutputEncoding;$ErrorActionPreference='Continue';$OutputEncoding=[Text.Encoding]::ASCII
    try {$lines=@($command|& $ssh -F $config -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 ipsec-peer 'sudo -n sh -s' 2>&1);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$saved;$OutputEncoding=$savedEncoding}
    [pscustomobject]@{computer=$env:COMPUTERNAME;peer='kvp-ipsec-peer';exitCode=$code;output=@($lines|ForEach-Object {$_.ToString()});scope='private WAN capture read preflight only';utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $out -Encoding UTF8
if($result.exitCode -ne 0 -or @($result.output|Where-Object {$_ -ceq 'CAPTURE_READ_PASS'}).Count -ne 1 -or @($result.output|Where-Object {$_ -ceq '615b36d88ab5e59eaca680e5d9204c1a5ee4151d1d81488709776053e5161d95'}).Count -ne 1){throw 'CAPTURE_READ_UNCONFIRMED'}
