[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'linux-package-observation-v2.json'))) { throw 'PACKAGE_OBSERVATION_MISSING' }
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$result = Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
    $path='C:\KVP-IPSEC-S2S-LAB'; $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $opts=@('-F','NUL','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$path\known_hosts",'-o','ConnectTimeout=8','-i',"$path\client_ed25519")
    $command='if pgrep -x dpkg >/dev/null; then exit 90; fi; sudo dpkg --configure -a && echo AUDIT && sudo dpkg --audit && echo SERVICE && systemctl is-active strongswan && echo VERSION && sudo swanctl --version'
    $ErrorActionPreference='Continue'; $lines=& $ssh @opts 'kvptest@198.18.30.2' $command 2>&1; $exitCode=$LASTEXITCODE; $ErrorActionPreference='Stop'
    if ($exitCode -ne 0) { throw ('PACKAGE_RECOVERY_FAILED: '+(($lines|ForEach-Object {$_.ToString()}) -join ' ')) }
    [pscustomobject]@{exitCode=$exitCode;output=@($lines|ForEach-Object {$_.ToString()});utc=[datetime]::UtcNow.ToString('o')}
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'linux-package-recovery.json') -Encoding UTF8
