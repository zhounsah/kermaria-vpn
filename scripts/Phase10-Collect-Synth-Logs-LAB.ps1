# Archives exactes des seuls journaux de la campagne inter-VM. Aucune clé privée.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$LabOnly)
$ErrorActionPreference = 'Stop'
$run = 'p10-synth-20261102-a1'
$destination = Join-Path (Split-Path $PSScriptRoot -Parent) 'lab\evidence\phase10-realdata-trial\intervm-quic-20261102-a1'
if (-not (Test-Path -LiteralPath $destination)) { New-Item -ItemType Directory -Path $destination | Out-Null }
$roles = @(
    @{Role='A';Id='d581af1b-7270-4374-a5db-fe4f71283374';Name='KVP-P10-NDIS-TEST-01';Cred='KVPLabTest.cred.xml';Files=@('client-A.stdout.log','client-A.stderr.log','client-A-2.stdout.log','client-A-2.stderr.log','deny-mac.stdout.log','deny-mac.stderr.log')},
    @{Role='B';Id='6ccfd791-95fb-407e-8836-0f16d4f20d7e';Name='KVP-P10-CLIENT-B';Cred='KVPP10ClientB.cred.xml';Files=@('client-B.stdout.log','client-B.stderr.log','client-B-2.stdout.log','client-B-2.stderr.log')},
    @{Role='SERVER';Id='c31f4734-7a60-4851-8925-a4c70175a0e1';Name='KVP-P10-SERVER';Cred='KVPP10Server.cred.xml';Files=@('server.stdout.log','server.stderr.log','crl.stdout.log','crl.stderr.log')}
)
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
$result = @()
try {
    foreach ($role in $roles) {
        $credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\' + $role.Cred))
        $data = Invoke-Command -Session $hostSession -ArgumentList ([guid]$role.Id),$role.Name,$credential,$role.Files,$run -ScriptBlock {
            param($id,$name,$cred,$files,$runId)
            $vm = Get-VM -Id $id -ErrorAction Stop
            if ($vm.Name -cne $name -or $vm.State -ne 'Running') { throw 'VM inattendue' }
            $guest = New-PSSession -VMId $id -Credential $cred -ErrorAction Stop
            try {
                Invoke-Command -Session $guest -ArgumentList $files,$runId -ScriptBlock {
                    param($names,$runName)
                    $dir = Join-Path 'C:\LAB_ONLY\KermariaVPN-Phase10' ('run-' + $runName)
                    foreach ($name in $names) {
                        $path = Join-Path $dir $name
                        $item = Get-Item -LiteralPath $path -ErrorAction Stop
                        if ($item.Length -gt 1048576) { throw "Journal trop grand : $name" }
                        $bytes = [IO.File]::ReadAllBytes($path)
                        [pscustomobject]@{Name=$name;Bytes=$bytes.Length;Sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash;Data=[Convert]::ToBase64String($bytes)}
                    }
                }
            } finally { Remove-PSSession $guest }
        }
        foreach ($item in $data) {
            $bytes = [Convert]::FromBase64String($item.Data)
            $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
            if ($bytes.Length -ne $item.Bytes -or $hash -cne $item.Sha256) { throw "Journal altéré : $($role.Role)/$($item.Name)" }
            $target = Join-Path $destination ($role.Role.ToLowerInvariant() + '-' + $item.Name)
            if (Test-Path -LiteralPath $target) {
                if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -cne $hash) { throw "Archive existante différente : $target" }
            } else { [IO.File]::WriteAllBytes($target,$bytes) }
            $result += [pscustomobject]@{Role=$role.Role;Guest=$role.Name;File=[IO.Path]::GetFileName($target);Bytes=$bytes.Length;Sha256=$hash}
        }
    }
} finally { Remove-PSSession $hostSession }
$result | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $destination 'guest-logs-sha256.json') -Encoding utf8
$result | Format-Table -AutoSize
