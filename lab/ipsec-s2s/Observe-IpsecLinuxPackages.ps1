[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$result = Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
    $path='C:\KVP-IPSEC-S2S-LAB'; $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $opts=@('-F','NUL','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$path\known_hosts",'-o','ConnectTimeout=8','-i',"$path\client_ed25519")
    $command='dpkg-query -W charon-systemd strongswan-swanctl strongswan-libcharon libstrongswan libstrongswan-standard-plugins && echo AUDIT && sudo dpkg --audit && echo SERVICE && systemctl is-active strongswan && echo PROCESS && pgrep -a charon && echo ALGORITHMS && sudo swanctl --list-algs'
    $ErrorActionPreference='Continue'; $lines=& $ssh @opts 'kvptest@198.18.30.2' $command 2>&1; $exitCode=$LASTEXITCODE; $ErrorActionPreference='Stop'
    if ($exitCode -ne 0) { throw "PINNED_SSH_FAILED_$exitCode" }
    [pscustomobject]@{exitCode=$exitCode;output=@($lines|ForEach-Object {$_.ToString()});utc=[datetime]::UtcNow.ToString('o')}
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'linux-package-observation-v3.json') -Encoding UTF8
