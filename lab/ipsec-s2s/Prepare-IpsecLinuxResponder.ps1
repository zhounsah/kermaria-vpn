[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516';$peer=Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'windows-draft-fixture.json')) -or -not (Test-Path -LiteralPath (Join-Path $root 'private-fixture-network.json'))) { throw 'FIXTURE_PREREQUISITES_MISSING' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$psk=Import-Clixml -LiteralPath (Join-Path $vault 'SitePeerPsk.cred.xml')
if ($psk.UserName -cne 'ipsec-lab-peer') { throw 'FIXTURE_PSK_IDENTITY_MISMATCH' }
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $psk -ScriptBlock {
    param($credential)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $path='C:\KVP-IPSEC-S2S-LAB';$ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $opts=@('-F','NUL','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$path\known_hosts",'-o','ConnectTimeout=8','-i',"$path\client_ed25519")
    $preflight='set -eu; if ip -4 route show default | grep -q .; then exit 90; fi; test "$(hostname)" = kvp-ipsec-peer; sudo test ! -e /etc/swanctl/conf.d/kvp-ipsec-lab.conf; existing=$(sudo swanctl --list-conns 2>/dev/null); test -z "$existing"; active=$(sudo swanctl --list-sas 2>/dev/null); test -z "$active"'
    $ErrorActionPreference='Continue';$before=& $ssh @opts 'kvptest@198.18.30.2' $preflight 2>&1;$code=$LASTEXITCODE;$ErrorActionPreference='Stop'
    if($code -ne 0){throw "PEER_PREFLIGHT_FAILED_$code"}
    $value=$credential.GetNetworkCredential().Password;$bytes=[Text.Encoding]::UTF8.GetBytes($value);$value=$null
    try {
        $hex=([BitConverter]::ToString($bytes)).Replace('-','').ToLowerInvariant()
        $config=@"
connections {
  kvp-lab-peer {
    version = 1
    local_addrs = 10.245.30.2
    remote_addrs = 10.245.30.1
    proposals = aes256-sha256-modp2048
    local {
      auth = psk
      id = 10.245.30.2
    }
    remote {
      auth = psk
      id = 10.245.30.1
    }
    children {
      kvp-lab-net {
        mode = tunnel
        local_ts = 10.245.32.0/24
        remote_ts = 10.245.31.0/24
        esp_proposals = aes256-sha256-modp2048
        start_action = none
        dpd_action = clear
      }
    }
  }
}
secrets {
  ike-kvp-lab {
    id-1 = 10.245.30.2
    id-2 = 10.245.30.1
    secret = 0x$hex
  }
}
"@
        $ErrorActionPreference='Continue'
        $null=$config|& $ssh @opts 'kvptest@198.18.30.2' "sudo sh -c 'umask 077; set -C; cat > /etc/swanctl/conf.d/kvp-ipsec-lab.conf'" 2>&1
        $writeCode=$LASTEXITCODE;$ErrorActionPreference='Stop'
        if($writeCode -ne 0){throw "PEER_SECRET_WRITE_UNCONFIRMED_$writeCode"}
    } finally { [Array]::Clear($bytes,0,$bytes.Length);$hex=$null;$config=$null }
    $command='set -eu; sudo test "$(stat -c %a /etc/swanctl/conf.d/kvp-ipsec-lab.conf)" = 600; sudo swanctl --load-all --noprompt; sudo swanctl --list-conns; sudo swanctl --list-sas'
    $ErrorActionPreference='Continue';$after=& $ssh @opts 'kvptest@198.18.30.2' $command 2>&1;$code=$LASTEXITCODE;$ErrorActionPreference='Stop'
    if($code -ne 0){throw "PEER_LOAD_UNCONFIRMED_$code"}
    [pscustomobject]@{peer='kvp-ipsec-peer';before=@($before|ForEach-Object {$_.ToString()});after=@($after|ForEach-Object {$_.ToString()});utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $root 'linux-responder-prepared.json') -Encoding UTF8
