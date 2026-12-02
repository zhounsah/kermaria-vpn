[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'lan-baseline-before-ipsec.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$clients=@(@{id='47f3c7aa-8ea8-4e5c-a656-5230075727b4';name='KVP-IPSEC-S2S-CLIENT-A';sw='KVP-IPSEC-S2S-LAN-A'},@{id='b164f540-dab9-4a69-b7e1-76713a07c5f4';name='KVP-IPSEC-S2S-CLIENT-B';sw='KVP-IPSEC-S2S-LAN-B'})
foreach($c in $clients){$v=Get-VM -Id $c.id;$a=@(Get-VMNetworkAdapter -VM $v);if($v.Name -cne $c.name -or $v.State -ne 'Running' -or $a.Count -ne 1 -or $a[0].SwitchName -cne $c.sw -or (Get-VMSwitch -Id $a[0].SwitchId).SwitchType -ne 'Private'){throw 'CLIENT_SCOPE_MISMATCH'}}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    if(@(Get-CimInstance Win32_Process|Where-Object Name -eq 'Kermaria.SiteIpsec.exe').Count){throw 'IPSEC_DAEMON_ALREADY_RUNNING'}
    $config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config';if(-not (Test-Path -LiteralPath $config -PathType Leaf)){throw 'PINNED_SSH_CONFIG_MISSING'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source;$tests=@()
    foreach($test in @(@{target='ipsec-lan-a';remote='10.245.32.2'},@{target='ipsec-lan-b';remote='10.245.31.2'})){
        $command="ip -4 route get $($test.remote); ping -n -c 3 -W 2 $($test.remote)"
        $saved=$ErrorActionPreference;$ErrorActionPreference='Continue'
        try {$lines=@(& $ssh -F $config $test.target $command 2>&1);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$saved}
        $tests+=@([pscustomobject]@{target=$test.target;destination=$test.remote;exitCode=$code;output=@($lines|ForEach-Object {$_.ToString()})})
    }
    [pscustomobject]@{computer=$env:COMPUTERNAME;ipsecDaemonCount=0;tests=$tests;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding UTF8
if(@($result.tests).Count -ne 2 -or @($result.tests|Where-Object {$_.exitCode -ne 1 -or -not (($_.output -join "`n") -match '3 packets transmitted, 0 received')}).Count){throw 'BASELINE_PING_SUCCEEDED_OR_INCOMPLETE'}
