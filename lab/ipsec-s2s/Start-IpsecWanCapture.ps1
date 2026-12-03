[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'wan-capture-start-01.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516';$peer=Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S';$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source;$config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config'
    $command=@'
set -eu
umask 077
d=/var/tmp/kvp-ipsec-s2s-capture-01
test ! -e "$d"
mkdir "$d"
nohup timeout -s INT 120 tcpdump -n -U -s 256 -c 1000 -i wan0 -w "$d/wan.pcap" "host 10.245.30.1 and host 10.245.30.2 and (udp port 500 or udp port 4500 or esp)" >"$d/tcpdump.log" 2>&1 < /dev/null &
p=$!
printf "%s\n" "$p" > "$d/pid"
i=0
while [ "$i" -lt 10 ]; do
    if grep -q "listening on wan0" "$d/tcpdump.log"; then echo CAPTURE_STARTED; exit 0; fi
    kill -0 "$p" || exit 1
    i=$((i+1))
    sleep 1
done
exit 1
'@
    $saved=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try {$lines=@($command|& $ssh -F $config ipsec-peer 'sudo -n sh -s' 2>&1);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$saved}
    [pscustomobject]@{computer=$env:COMPUTERNAME;peer='kvp-ipsec-peer';exitCode=$code;output=@($lines|ForEach-Object {$_.ToString()});maxSeconds=120;maxPackets=1000;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $out -Encoding UTF8
if($result.exitCode -ne 0 -or @($result.output|Where-Object {$_ -ceq 'CAPTURE_STARTED'}).Count -ne 1){throw 'CAPTURE_START_UNCONFIRMED'}
