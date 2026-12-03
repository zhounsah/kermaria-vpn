[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'wan-capture-preflight.json'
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
sudo -n sh -c 'set -eu; umask 077; d=/var/tmp/kvp-ipsec-s2s-capture-preflight; test ! -e "$d"; mkdir "$d"; rc=0; timeout -s INT 4 tcpdump -n -U -s 256 -c 10 -i wan0 -w "$d/wan.pcap" "host 10.245.30.1 and host 10.245.30.2 and (udp port 500 or udp port 4500 or esp)" >"$d/tcpdump.log" 2>&1 || rc=$?; test "$rc" -eq 0 -o "$rc" -eq 124; grep -q "listening on wan0" "$d/tcpdump.log"; test -s "$d/wan.pcap"; tcpdump -n -r "$d/wan.pcap" >/dev/null 2>&1; printf "sha256="; sha256sum "$d/wan.pcap" | cut -d " " -f 1; printf "mode="; stat -c %a "$d/wan.pcap"; echo CAPTURE_PREFLIGHT_PASS'
'@
    $saved=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try {$lines=@(& $ssh -F $config -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 ipsec-peer $command 2>&1);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$saved}
    [pscustomobject]@{computer=$env:COMPUTERNAME;peer='kvp-ipsec-peer';exitCode=$code;output=@($lines|ForEach-Object {$_.ToString()});scope='private WAN capture preflight only';utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $out -Encoding UTF8
if($result.exitCode -ne 0 -or @($result.output|Where-Object {$_ -ceq 'CAPTURE_PREFLIGHT_PASS'}).Count -ne 1 -or @($result.output|Where-Object {$_ -ceq 'mode=600'}).Count -ne 1){throw 'CAPTURE_PREFLIGHT_UNCONFIRMED'}
