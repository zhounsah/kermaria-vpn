[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'lan-clients-observation.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$receipt=Get-Content -Raw -LiteralPath (Join-Path $root 'lan-clients-created.json')|ConvertFrom-Json
$expected=@(@{name='KVP-IPSEC-S2S-CLIENT-A';id='47f3c7aa-8ea8-4e5c-a656-5230075727b4';sw='KVP-IPSEC-S2S-LAN-A'},@{name='KVP-IPSEC-S2S-CLIENT-B';id='b164f540-dab9-4a69-b7e1-76713a07c5f4';sw='KVP-IPSEC-S2S-LAN-B'})
foreach($c in $expected){
    $vm=Get-VM -Id $c.id;$item=@($receipt.clients|Where-Object {$_.name -ceq $c.name -and $_.id -ceq $c.id})
    if($vm.Name -cne $c.name -or $vm.State -ne 'Running' -or $item.Count -ne 1){throw 'CLIENT_SCOPE_MISMATCH'}
    $nic=@(Get-VMNetworkAdapter -VM $vm)
    if($nic.Count -ne 1 -or $nic[0].SwitchName -cne $c.sw -or (Get-VMSwitch -Id $nic[0].SwitchId).SwitchType -ne 'Private'){throw 'CLIENT_NETWORK_SCOPE_MISMATCH'}
    $pub=Join-Path $root "$($c.name)\host_ed25519.pub"
    if((Get-FileHash -LiteralPath $pub).Hash -cne $item[0].hostKeySha256){throw 'CLIENT_HOST_KEY_MISMATCH'}
    $c.Public=(Get-Content -Raw -LiteralPath $pub).Trim().Split(' ')[0..1] -join ' '
    if($c.Public -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+$'){throw 'CLIENT_HOST_KEY_INVALID'}
}
$peerPub=(Get-Content -Raw -LiteralPath (Join-Path $root 'keys\host_ed25519.pub')).Trim().Split(' ')[0..1] -join ' '
if($peerPub -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+$'){throw 'PEER_HOST_KEY_INVALID'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $expected[0].Public,$expected[1].Public,$peerPub -ScriptBlock {
    param($pubA,$pubB,$pubPeer)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $base='C:\KVP-IPSEC-S2S-LAB';$known=Join-Path $base 'lan-known-hosts';$config=Join-Path $base 'lan-ssh-config'
    if((Test-Path -LiteralPath $known) -or (Test-Path -LiteralPath $config)){throw 'SSH_FIXTURE_EXISTS'}
    [IO.File]::WriteAllText($known,"10.245.31.2 $pubA`n10.245.32.2 $pubB`n198.18.30.2 $pubPeer`n",[Text.UTF8Encoding]::new($false))
    $text=@"
Host *
  User kvptest
  IdentityFile C:/KVP-IPSEC-S2S-LAB/client_ed25519
  IdentitiesOnly yes
  StrictHostKeyChecking yes
  UserKnownHostsFile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts
  BatchMode yes
  ConnectTimeout 8
Host ipsec-lan-a
  HostName 10.245.31.2
Host ipsec-peer
  HostName 198.18.30.2
Host ipsec-lan-b
  HostName 10.245.32.2
  ProxyJump ipsec-peer
"@
    [IO.File]::WriteAllText($config,$text,[Text.UTF8Encoding]::new($false))
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source;$results=@()
    foreach($name in @('ipsec-lan-a','ipsec-lan-b')){
        $pref=$ErrorActionPreference;$ErrorActionPreference='Continue'
        try {$lines=@(& $ssh -F $config $name 'hostname; cloud-init status; ip -br -4 addr; ip -4 route' 2>&1);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$pref}
        $results+=@([pscustomobject]@{target=$name;exitCode=$code;output=@($lines|ForEach-Object {$_.ToString()})})
    }
    [pscustomobject]@{computer=$env:COMPUTERNAME;clients=$results;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding UTF8
if(@($result.clients).Count -ne 2 -or @($result.clients|Where-Object exitCode -ne 0).Count){throw 'CLIENT_CONNECTIVITY_UNCONFIRMED'}
