[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
$peer = Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'linux-peer-observation.json') -PathType Leaf)) { throw 'PINNED_SSH_NOT_PROVEN' }
$expected = @{
    'charon-systemd_6.0.4-1ubuntu3.2_amd64.deb'='ECBFD92321418745C9922E7AD050679DE80E394C3BA627CE4060D2F3002D9031'
    'strongswan-swanctl_6.0.4-1ubuntu3.2_amd64.deb'='99D63BF632554B84F1BD71476247D0344C0BB614B3A0C0FA002A65A1C6A09E3B'
    'strongswan-libcharon_6.0.4-1ubuntu3.2_amd64.deb'='80C55E8471404A5AE39F934BB96943CBD45EE38094F28061980C7261712C8956'
    'libstrongswan_6.0.4-1ubuntu3.2_amd64.deb'='80F73E43B68556159A51B123B2A2583D194A642F2D670532CB3A650A3FC28C7E'
    'libstrongswan-standard-plugins_6.0.4-1ubuntu3.2_amd64.deb'='9E48089B45FFC600E35334BE17FBE6BFE052951E45C48608718BCD056EAA7762'
}
foreach ($name in $expected.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $root "packages\$name")).Hash -cne $expected[$name]) { throw 'PACKAGE_HASH_MISMATCH' }
}
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$session = New-PSSession -VMId $vm.Id -Credential $credential
try {
    $guestRoot = 'C:\KVP-IPSEC-S2S-LAB'
    $guestPackages = Join-Path $guestRoot 'packages'
    Invoke-Command -Session $session -ArgumentList $guestPackages -ScriptBlock { param($path) if (Test-Path -LiteralPath $path) { throw 'PACKAGE_DIRECTORY_EXISTS' }; New-Item -ItemType Directory -Path $path | Out-Null }
    foreach ($name in $expected.Keys) { Copy-Item -LiteralPath (Join-Path $root "packages\$name") -Destination (Join-Path $guestPackages $name) -ToSession $session }
    $result = Invoke-Command -Session $session -ArgumentList $guestRoot,$expected -ScriptBlock {
        param($path,$expected)
        $ErrorActionPreference = 'Stop'
        $ssh = (Get-Command ssh.exe -ErrorAction Stop).Source
        $scp = (Get-Command scp.exe -ErrorAction Stop).Source
        $knownHosts = Join-Path $path 'known_hosts'; $key = Join-Path $path 'client_ed25519'
        $opts = @('-F','NUL','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$knownHosts",'-o','ConnectTimeout=8','-i',$key)
        foreach ($name in $expected.Keys) { if ((Get-FileHash -LiteralPath (Join-Path $path "packages\$name")).Hash -cne $expected[$name]) { throw 'GUEST_PACKAGE_HASH_MISMATCH' } }
        $out = & $ssh @opts 'kvptest@198.18.30.2' 'test ! -e /tmp/kvp-ipsec-packages && mkdir -m 700 /tmp/kvp-ipsec-packages' 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'PEER_PACKAGE_DIRECTORY_FAILED' }
        foreach ($name in $expected.Keys) {
            $out = & $scp @opts (Join-Path $path "packages\$name") 'kvptest@198.18.30.2:/tmp/kvp-ipsec-packages/' 2>&1
            if ($LASTEXITCODE -ne 0) { throw 'PEER_PACKAGE_COPY_FAILED' }
        }
        $checks = ($expected.GetEnumerator() | ForEach-Object { $_.Value.ToLowerInvariant() + '  /tmp/kvp-ipsec-packages/' + $_.Key }) -join "`n"
        $command = "printf '%s\n' '" + ($checks -replace "`n", "' '") + "' | sha256sum -c && sudo dpkg -i /tmp/kvp-ipsec-packages/*.deb && systemctl is-active strongswan && swanctl --version && ip -4 route"
        $ErrorActionPreference = 'Continue'
        $output = & $ssh @opts 'kvptest@198.18.30.2' $command 2>&1
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($exitCode -ne 0) { throw ('PEER_INSTALL_FAILED: ' + (($output | ForEach-Object { $_.ToString() }) -join ' ')) }
        [pscustomobject]@{output=@($output | ForEach-Object { $_.ToString() });utc=[datetime]::UtcNow.ToString('o')}
    }
    $result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'linux-strongswan-install.json') -Encoding UTF8
} finally { Remove-PSSession $session }
