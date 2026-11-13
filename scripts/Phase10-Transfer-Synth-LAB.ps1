# LAB_ONLY: transfert direct RDC-07 -> PowerShell Direct des trois VM exactes.
# Ne signe, n'installe et ne charge aucun pilote. Aucun staging sur l'hyperviseur.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('SERVER','A','B')][string]$Role,
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$LabOnly,
    [switch]$NativeQuicDependency
)
$ErrorActionPreference = 'Stop'
$runId = 'p10-synth-20261102-a1'
$campaign = Join-Path $env:LOCALAPPDATA ('KermariaVPN\Phase10PolicySigning\' + $runId)
$manifestPath = Join-Path $campaign 'manual-handoff-manifest.json'
$manifestHash = '62FE210EF1BBA04C7B9E375C9CEBD2AA9AD91406FC60AE8FFCC106AB8B48FE2B'
if ((Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash -cne $manifestHash) {
    throw 'Manifeste privé modifié : arrêt du transfert'
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.run_id -cne $runId -or [DateTime]::UtcNow -ge $manifest.policy_expires_utc.ToUniversalTime()) {
    throw 'Campagne ou politique périmée'
}
$spec = switch ($Role) {
    'SERVER' { @{ Id='c31f4734-7a60-4851-8925-a4c70175a0e1'; Name='KVP-P10-SERVER'; Cred='KVPP10Server.cred.xml'; Switches=@('vSwitch-KVP-P10-B','vSwitch-KVP-P10-NDIS-TEST'); Names=@('ca.der','server-a.der','server-a.key.der','server-b.der','server-b.key.der','ca.crl','crl-endpoints.json','policy.json','policy.sig','public.bin','journal-key.bin','policy-journal','control-journal','control-token.txt','kvp-server-lab.exe','kvp-crl-host-lab.exe') } }
    'A' { @{ Id='d581af1b-7270-4374-a5db-fe4f71283374'; Name='KVP-P10-NDIS-TEST-01'; Cred='KVPLabTest.cred.xml'; Switches=@('vSwitch-KVP-P10-NDIS-TEST'); Names=@('ca.der','clientA.pfx','clientA.pfx.password','Phase10Client.exe') } }
    'B' { @{ Id='6ccfd791-95fb-407e-8836-0f16d4f20d7e'; Name='KVP-P10-CLIENT-B'; Cred='KVPP10ClientB.cred.xml'; Switches=@('vSwitch-KVP-P10-B'); Names=@('ca.der','clientB.pfx','clientB.pfx.password','Phase10Client.exe') } }
}
$binarySources = @{
    'kvp-server-lab.exe' = Join-Path $env:TEMP 'kvp-p10-integrated-target\release\kvp-server-lab.exe'
    'kvp-crl-host-lab.exe' = Join-Path $env:TEMP 'kvp-p10-integrated-target\release\kvp-crl-host-lab.exe'
    'Phase10Client.exe' = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\p10-client-harness-win-x64-0cd203f\Phase10Client.exe'
}
$plan = @()
foreach ($name in $spec.Names) {
    $record = if ($binarySources.ContainsKey($name)) {
        @($manifest.binaries | Where-Object name -CEQ $name)
    } else {
        @($manifest.files | Where-Object name -CEQ $name)
    }
    if ($record.Count -ne 1) { throw ('Fichier absent ou dupliqué dans le manifeste : ' + $name) }
    $source = if ($binarySources.ContainsKey($name)) { $binarySources[$name] } else { Join-Path $campaign $name }
    $file = Get-Item -LiteralPath $source -ErrorAction Stop
    if ($file.Length -ne $record[0].bytes -or
        (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne $record[0].sha256) {
        throw ('Source différente du manifeste : ' + $name)
    }
    $folder = if ($name -in @('kvp-server-lab.exe','kvp-crl-host-lab.exe','Phase10Client.exe')) { 'root' }
              elseif ($name -in @('ca.crl','crl-endpoints.json')) { 'crl-public' }
              else { 'config' }
    $plan += [pscustomobject]@{Name=$name; Source=$source; Bytes=$file.Length; Sha256=$record[0].sha256; Folder=$folder}
}
if ($NativeQuicDependency) {
    if ($Role -eq 'SERVER') { throw 'MsQuic .NET réservé aux clients' }
    # DLL Microsoft du même runtime .NET 10 que la publication du client.
    $native = Join-Path (Get-Location) 'lab\interop\phase10-client\bin\Release\net10.0-windows\win-x64\msquic.dll'
    $nativeHash = '7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61'
    $nativeFile = Get-Item -LiteralPath $native -ErrorAction Stop
    if ($nativeFile.Length -ne 537400 -or
        (Get-FileHash -LiteralPath $native -Algorithm SHA256).Hash -cne $nativeHash -or
        (Get-AuthenticodeSignature -LiteralPath $native).Status -ne 'Valid') {
        throw 'MsQuic natif non conforme ou non signé'
    }
    $plan += [pscustomobject]@{Name='msquic.dll'; Source=$native; Bytes=537400; Sha256=$nativeHash; Folder='root'}
}
$credential = Import-Clixml -LiteralPath (Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') $spec.Cred)
if ($credential -isnot [Management.Automation.PSCredential]) { throw 'Identité VM invalide' }
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
    $init = Invoke-Command -Session $hostSession -ArgumentList ([guid]$spec.Id),$spec.Name,$spec.Switches,$credential -ScriptBlock {
        param($id,$name,$switches,$cred)
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Id $id -ErrorAction Stop
        if ($vm.Name -cne $name -or $vm.State -ne 'Running') { throw 'VM inattendue ou arrêtée' }
        $actual = @(Get-VMNetworkAdapter -VMName $name | ForEach-Object SwitchName | Sort-Object)
        if (($actual -join ',') -cne (@($switches | Sort-Object) -join ',')) { throw 'Topologie VM différente' }
        $script:p10Guest = New-PSSession -VMId $vm.Id -Credential $cred -ErrorAction Stop
        Invoke-Command -Session $script:p10Guest -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            $root = 'C:\LAB_ONLY\KermariaVPN-Phase10'
            if (-not (Test-Path -LiteralPath 'C:\LAB_ONLY' -PathType Container)) {
                New-Item -ItemType Directory -Path 'C:\LAB_ONLY' -ErrorAction Stop | Out-Null
            }
            if (-not (Test-Path -LiteralPath $root -PathType Container)) {
                New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
            }
            foreach ($path in @('C:\LAB_ONLY',$root)) {
                if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw ('Point de réanalyse interdit : ' + $path)
                }
            }
            $private = Join-Path $root 'config'
            if (-not (Test-Path -LiteralPath $private -PathType Container)) {
                New-Item -ItemType Directory -Path $private -ErrorAction Stop | Out-Null
                $acl = Get-Acl -LiteralPath $private
                $acl.SetAccessRuleProtection($true,$false)
                $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
                foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
                    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                        [Security.Principal.SecurityIdentifier]::new($sid),
                        [Security.AccessControl.FileSystemRights]::FullControl,$inherit,
                        [Security.AccessControl.PropagationFlags]::None,
                        [Security.AccessControl.AccessControlType]::Allow)
                    $acl.AddAccessRule($rule)
                }
                Set-Acl -LiteralPath $private -AclObject $acl -ErrorAction Stop
            }
            $privateAcl = Get-Acl -LiteralPath $private
            if ((Get-Item -LiteralPath $private -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or
                -not $privateAcl.AreAccessRulesProtected) {
                throw 'ACL privée non protégée'
            }
            foreach ($rule in $privateAcl.Access) {
                $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
                if ($sid -notin @('S-1-5-18','S-1-5-32-544') -or
                    $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) {
                    throw 'ACE privée inattendue'
                }
            }
            [pscustomobject]@{Guest=$env:COMPUTERNAME;Root=$root;PrivateAclProtected=$true}
        }
    }
    Write-Output ($init | ConvertTo-Json -Compress -Depth 4)
    foreach ($item in $plan) {
        if ([DateTime]::UtcNow -ge $manifest.policy_expires_utc.ToUniversalTime()) { throw 'Politique expirée pendant le transfert' }
        $meta = @{ Name=$item.Name; Folder=$item.Folder; Bytes=$item.Bytes; Sha256=$item.Sha256 }
        $state = Invoke-Command -Session $hostSession -ArgumentList $meta -ScriptBlock {
            param($m)
            Invoke-Command -Session $script:p10Guest -ArgumentList $m -ScriptBlock {
                param($x)
                $ErrorActionPreference = 'Stop'
                $root = 'C:\LAB_ONLY\KermariaVPN-Phase10'
                $dir = if ($x.Folder -eq 'root') {$root} else {Join-Path $root $x.Folder}
                if ($x.Folder -eq 'crl-public' -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
                    New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
                }
                if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw 'Répertoire cible absent' }
                $target = Join-Path $dir $x.Name
                $part = $target + '.part'
                if (Test-Path -LiteralPath $target -PathType Leaf) {
                    $f = Get-Item -LiteralPath $target
                    if ($f.Length -ne $x.Bytes -or (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -cne $x.Sha256) {
                        throw ('Fichier cible existant différent : ' + $target)
                    }
                    return [pscustomobject]@{State='EXISTING_VERIFIED';Path=$target}
                }
                if (Test-Path -LiteralPath $part) { throw ('Transfert partiel préexistant : ' + $part) }
                $stream=[IO.File]::Open($part,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $stream.Dispose()
                [pscustomobject]@{State='CREATED_PART';Path=$target}
            }
        }
        if ($state.State -eq 'CREATED_PART') {
            $stream = [IO.File]::OpenRead($item.Source)
            try {
                $offset = 0L
                $buffer = [byte[]]::new(131072)
                while (($count = $stream.Read($buffer,0,$buffer.Length)) -gt 0) {
                    $chunk = [byte[]]::new($count)
                    [Array]::Copy($buffer,$chunk,$count)
                    $packet = @{ Name=$item.Name; Folder=$item.Folder; Offset=$offset; Bytes=$chunk }
                    Invoke-Command -Session $hostSession -ArgumentList $packet -ScriptBlock {
                        param($p)
                        Invoke-Command -Session $script:p10Guest -ArgumentList $p -ScriptBlock {
                            param($x)
                            $ErrorActionPreference='Stop'
                            $root='C:\LAB_ONLY\KermariaVPN-Phase10'
                            $dir=if($x.Folder -eq 'root'){$root}else{Join-Path $root $x.Folder}
                            $part=Join-Path $dir ($x.Name + '.part')
                            $file=[IO.File]::Open($part,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
                            try {
                                if($file.Length -ne $x.Offset){throw 'Offset de transfert différent'}
                                $file.Seek(0,[IO.SeekOrigin]::End)|Out-Null
                                $file.Write($x.Bytes,0,$x.Bytes.Length)
                            } finally {$file.Dispose()}
                        }
                    } | Out-Null
                    $offset += $count
                }
            } finally { $stream.Dispose() }
            $verified = Invoke-Command -Session $hostSession -ArgumentList $meta -ScriptBlock {
                param($m)
                Invoke-Command -Session $script:p10Guest -ArgumentList $m -ScriptBlock {
                    param($x)
                    $ErrorActionPreference='Stop'
                    $root='C:\LAB_ONLY\KermariaVPN-Phase10'
                    $dir=if($x.Folder -eq 'root'){$root}else{Join-Path $root $x.Folder}
                    $target=Join-Path $dir $x.Name
                    $part=$target+'.part'
                    $f=Get-Item -LiteralPath $part -ErrorAction Stop
                    if($f.Length -ne $x.Bytes -or (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash -cne $x.Sha256){throw 'SHA invité différent'}
                    [IO.File]::Move($part,$target)
                    [pscustomobject]@{State='TRANSFERRED_VERIFIED';Guest=$env:COMPUTERNAME;Path=$target;Bytes=$f.Length;Sha256=$x.Sha256}
                }
            }
            Write-Output ($verified | ConvertTo-Json -Compress -Depth 4)
        } else {
            Write-Output ($state | ConvertTo-Json -Compress -Depth 4)
        }
    }
} finally {
    try { Invoke-Command -Session $hostSession -ScriptBlock { if ($script:p10Guest) { Remove-PSSession $script:p10Guest } } | Out-Null } catch {}
    Remove-PSSession $hostSession
}
