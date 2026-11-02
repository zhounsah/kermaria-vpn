# Retour arrière ciblé de p10-synth-20261102-a1. Conserve les journaux run-*.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$LabOnly)
$ErrorActionPreference = 'Stop'
$run = 'p10-synth-20261102-a1'
$manifestPath = Join-Path $env:LOCALAPPDATA ('KermariaVPN\Phase10PolicySigning\' + $run + '\manual-handoff-manifest.json')
if ((Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash -cne '62FE210EF1BBA04C7B9E375C9CEBD2AA9AD91406FC60AE8FFCC106AB8B48FE2B') {
    throw 'Manifeste de campagne différent'
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$roles = @(
    @{Role='A';Id='d581af1b-7270-4374-a5db-fe4f71283374';Name='KVP-P10-NDIS-TEST-01';Cred='KVPLabTest.cred.xml';Files=@('ca.der','clientA.pfx','clientA.pfx.password','Phase10Client.exe','msquic.dll');Certs=@(@{Store='Root';Thumb='293B042D438AB515B2ABE3DD392FFE63E459EF61';Der='581CB957C82748802D4E484928C1E609F6841B94D4B28D578346DDD48CC9B16E'},@{Store='My';Thumb='16ABF95749028757888E341DE32C7228B45EFE21';Der='3FB17D300BCD60B6E3F87B7FCB851DE74B93BBC29605C0FAEA2272A0D1B9EFEA'})},
    @{Role='B';Id='6ccfd791-95fb-407e-8836-0f16d4f20d7e';Name='KVP-P10-CLIENT-B';Cred='KVPP10ClientB.cred.xml';Files=@('ca.der','clientB.pfx','clientB.pfx.password','Phase10Client.exe','msquic.dll');Certs=@(@{Store='Root';Thumb='293B042D438AB515B2ABE3DD392FFE63E459EF61';Der='581CB957C82748802D4E484928C1E609F6841B94D4B28D578346DDD48CC9B16E'},@{Store='My';Thumb='84B9C148D1048605273C2A6B78B216D29A62139B';Der='E9873E0011EF4CE5C7ADF39DED092D9C2CE62F2B219041E57F7121491C2CB09C'})},
    @{Role='SERVER';Id='c31f4734-7a60-4851-8925-a4c70175a0e1';Name='KVP-P10-SERVER';Cred='KVPP10Server.cred.xml';Files=@('ca.der','server-a.der','server-a.key.der','server-b.der','server-b.key.der','ca.crl','crl-endpoints.json','policy.json','policy.sig','public.bin','journal-key.bin','policy-journal','control-journal','control-token.txt','kvp-server-lab.exe','kvp-crl-host-lab.exe');Certs=@()}
)
$extra = @{
    'msquic.dll'='7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61'
    'policy-journal'='08D7DDE50FFE761B0C6F17885B13B4481C454B056AF4CD94FDEF98B5A5DA52D5'
}
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
    foreach ($role in $roles) {
        $plan = @()
        foreach ($name in $role.Files) {
            $record = @($manifest.files + $manifest.binaries | Where-Object name -CEQ $name)
            if ($record.Count -ne 1 -and -not $extra.ContainsKey($name)) { throw "Manifeste sans $name" }
            $hash = if ($extra.ContainsKey($name)) { $extra[$name] } else { $record[0].sha256 }
            $folder = if ($name -in @('kvp-server-lab.exe','kvp-crl-host-lab.exe','Phase10Client.exe','msquic.dll')) { 'root' }
                      elseif ($name -in @('ca.crl','crl-endpoints.json')) { 'crl-public' }
                      else { 'config' }
            $plan += @{Name=$name;Folder=$folder;Hash=$hash}
        }
        $credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\' + $role.Cred))
        $out = Invoke-Command -Session $hostSession -ArgumentList ([guid]$role.Id),$role.Name,$credential,$plan,$role.Certs -ScriptBlock {
            param($id,$name,$cred,$files,$certs)
            $vm = Get-VM -Id $id -ErrorAction Stop
            if ($vm.Name -cne $name -or $vm.State -ne 'Running') { throw 'VM inattendue' }
            $guest = New-PSSession -VMId $id -Credential $cred -ErrorAction Stop
            try {
                Invoke-Command -Session $guest -ArgumentList $files,$certs -ScriptBlock {
                    param($items,$certPlan)
                    $ErrorActionPreference = 'Stop'
                    $root = 'C:\LAB_ONLY\KermariaVPN-Phase10'
                    if ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Racine redirigée' }
                    $removedCerts = @()
                    foreach ($c in $certPlan) {
                        $path = 'Cert:\LocalMachine\' + $c.Store + '\' + $c.Thumb
                        $cert = Get-Item -LiteralPath $path -ErrorAction Stop
                        $sha = [Security.Cryptography.SHA256]::Create()
                        try { $hash = ([BitConverter]::ToString($sha.ComputeHash($cert.RawData))).Replace('-','') }
                        finally { $sha.Dispose() }
                        if ($hash -cne $c.Der) { throw "Certificat différent : $path" }
                        Remove-Item -LiteralPath $path -ErrorAction Stop
                        if (Test-Path -LiteralPath $path) { throw "Certificat persistant : $path" }
                        $removedCerts += $c.Thumb
                    }
                    $removedFiles = @()
                    foreach ($item in $items) {
                        $dir = if ($item.Folder -eq 'root') { $root } else { Join-Path $root $item.Folder }
                        if ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Dossier redirigé' }
                        $path = Join-Path $dir $item.Name
                        $file = Get-Item -LiteralPath $path -ErrorAction Stop
                        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $item.Hash) { throw "Fichier différent : $path" }
                        Remove-Item -LiteralPath $path -ErrorAction Stop
                        if (Test-Path -LiteralPath $path) { throw "Fichier persistant : $path" }
                        $removedFiles += $item.Name
                    }
                    [pscustomobject]@{Guest=$env:COMPUTERNAME;RemovedFiles=$removedFiles;RemovedCerts=$removedCerts;RunLogsPreserved=(Test-Path -LiteralPath (Join-Path $root 'run-p10-synth-20261102-a1'))}
                }
            } finally { Remove-PSSession $guest }
        }
        [pscustomobject]@{Role=$role.Role;Result=$out} | ConvertTo-Json -Depth 6
    }
} finally { Remove-PSSession $hostSession }
