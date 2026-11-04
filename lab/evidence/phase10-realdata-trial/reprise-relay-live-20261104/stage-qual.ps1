param()
$ErrorActionPreference = 'Stop'
$stage = 'F:\KVP-P10D-QUAL-REPRISE-20261104-0640-STAGE'
$guestBase = 'C:\LAB_ONLY\KVP-P10D-AGENT-REPRISE-20261104-0640'
$build = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\p10-reprise-quic-pki-20261104'
$fixture = Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning\REPRISE_20261104_0640'
$guestCred = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml')
$sources = [ordered]@{
    'agent-publish.zip' = Join-Path $build 'agent-publish-REPRISE_20261104_0640.zip'
    'clientA.pfx' = Join-Path $fixture 'clientA.pfx'
    'ca.der' = Join-Path $fixture 'ca.der'
    'clientA.der' = Join-Path $fixture 'clientA.der'
}
$expected = @{}
foreach ($name in $sources.Keys) {
    if (-not (Test-Path -LiteralPath $sources[$name] -PathType Leaf)) { throw "Source absente : $name" }
    $expected[$name] = (Get-FileHash -LiteralPath $sources[$name] -Algorithm SHA256).Hash
}
if ($expected['agent-publish.zip'] -cne 'EF0A4CBDB61F73F0A08F3060F234D9CBEBBC685883232DC52FE87C7262628269' -or
    $expected['clientA.pfx'] -cne '65C8CF191A8B0FF6E0428330626951F26997D0990AA7FBA888DA637D5C7B9FC4' -or
    $expected['ca.der'] -cne '7DEB4F2D9A0ED2F640B73F779F445B64E5444D8581B98796D3C8B9E857EA1AE4') {
    throw 'Archive, PFX ou CA modifiée'
}
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
try {
    Invoke-Command -Session $hostSession -ArgumentList $stage -ScriptBlock {
        param($path)
        $vm = Get-VM -Name 'KVP-P10-NDIS-QUAL-01' -ErrorAction Stop
        if ($vm.Id.Guid -ne '40900de7-8bf6-434e-8575-e626c52ecd14' -or
            $vm.State.ToString() -ne 'Running') { throw 'VM QUAL inattendue' }
        if (Test-Path -LiteralPath $path) { throw 'Transit QUAL déjà présent' }
        [IO.Directory]::CreateDirectory($path) | Out-Null
        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($owner)
        $acl.SetAccessRuleProtection($true,$false)
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        foreach ($sid in @($owner,$system)) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid,'FullControl',$inherit,'None','Allow'))
        }
        Set-Acl -LiteralPath $path -AclObject $acl
        if (-not (Get-Acl -LiteralPath $path).AreAccessRulesProtected) { throw 'DACL transit invalide' }
    } -ErrorAction Stop
    foreach ($name in $sources.Keys) {
        Copy-Item -LiteralPath $sources[$name] -Destination ([IO.Path]::Combine($stage,$name)) `
            -ToSession $hostSession -ErrorAction Stop
    }
    $result = Invoke-Command -Session $hostSession -ArgumentList $guestCred,$stage,$guestBase,$expected -ScriptBlock {
        param($cred,$stagePath,$guestPath,$hashes)
        foreach ($name in $hashes.Keys) {
            if ((Get-FileHash -LiteralPath (Join-Path $stagePath $name) -Algorithm SHA256).Hash -cne
                $hashes[$name]) { throw "Transit différent : $name" }
        }
        $session = New-PSSession -VMName 'KVP-P10-NDIS-QUAL-01' -Credential $cred -ErrorAction Stop
        try {
            Invoke-Command -Session $session -ArgumentList $guestPath -ScriptBlock {
                param($path)
                if ($env:COMPUTERNAME -ne 'KVP-P10-NDISQ1') { throw 'Invité QUAL inattendu' }
                $svc = Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
                if ($svc.State -ne 'Stopped' -or $svc.PathName -ne
                    '"C:\Program Files\KermariaVpnLabAgent\Kermaria.Agent.exe" --service-lab') {
                    throw 'Service historique modifié ou actif'
                }
                if (Test-Path -LiteralPath $path) { throw 'Dossier QUAL déjà présent' }
                [IO.Directory]::CreateDirectory($path) | Out-Null
                $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
                $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
                $acl = [Security.AccessControl.DirectorySecurity]::new()
                $acl.SetOwner($owner)
                $acl.SetAccessRuleProtection($true,$false)
                $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
                foreach ($sid in @($owner,$system)) {
                    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                        $sid,'FullControl',$inherit,'None','Allow'))
                }
                Set-Acl -LiteralPath $path -AclObject $acl
                if (-not (Get-Acl -LiteralPath $path).AreAccessRulesProtected) { throw 'DACL QUAL invalide' }
                foreach ($sub in @('package','identity','logs')) {
                    [IO.Directory]::CreateDirectory((Join-Path $path $sub)) | Out-Null
                }
            } -ErrorAction Stop
            $map = [ordered]@{
                'agent-publish.zip'='agent-publish.zip'
                'clientA.pfx'='identity\clientA.pfx'
                'ca.der'='identity\ca.der'
                'clientA.der'='identity\clientA.der'
            }
            foreach ($name in $map.Keys) {
                Copy-Item -LiteralPath (Join-Path $stagePath $name) `
                    -Destination (Join-Path $guestPath $map[$name]) -ToSession $session -ErrorAction Stop
            }
            $guestResult = Invoke-Command -Session $session -ArgumentList $guestPath,$map -ScriptBlock {
                param($path,$files)
                $rows = foreach ($name in $files.Keys) {
                    $full = Join-Path $path $files[$name]
                    [pscustomobject]@{Name=$name;Hash=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash}
                }
                Expand-Archive -LiteralPath (Join-Path $path 'agent-publish.zip') `
                    -DestinationPath (Join-Path $path 'package') -ErrorAction Stop
                $pkg = Join-Path $path 'package'
                [pscustomobject]@{Hashes=$rows;PackageFiles=@(Get-ChildItem -LiteralPath $pkg -File).Count;
                    ExeHash=(Get-FileHash -LiteralPath (Join-Path $pkg 'Kermaria.Agent.exe') -Algorithm SHA256).Hash;
                    DllHash=(Get-FileHash -LiteralPath (Join-Path $pkg 'Kermaria.Agent.dll') -Algorithm SHA256).Hash;
                    MsQuicHash=(Get-FileHash -LiteralPath (Join-Path $pkg 'msquic.dll') -Algorithm SHA256).Hash}
            } -ErrorAction Stop
            foreach ($row in $guestResult.Hashes) {
                if ($row.Hash -cne $hashes[$row.Name]) { throw "Invité différent : $($row.Name)" }
            }
            if ($guestResult.PackageFiles -ne 192 -or
                $guestResult.ExeHash -cne 'CD1CB3570E82FC4936A207A9EBA1D3A8EA6148170E6FC0F0E06F50C652D16ADE' -or
                $guestResult.DllHash -cne '32D3D2E146077C101D0945685D8974D23D3EE5EE404686A548914ECAD8868AF9' -or
                $guestResult.MsQuicHash -cne '7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61') {
                throw 'Publication agent différente'
            }
            [pscustomobject]@{Utc=(Get-Date).ToUniversalTime().ToString('o');GuestPath=$guestPath;
                StagingPath=$stagePath;FilesVerified=$guestResult.Hashes.Count;
                PackageFiles=$guestResult.PackageFiles;AgentHash=$guestResult.ExeHash;
                MsQuicHash=$guestResult.MsQuicHash}
        } finally {
            Remove-PSSession $session
        }
    } -ErrorAction Stop
    $result | Select-Object Utc,GuestPath,StagingPath,FilesVerified,PackageFiles,AgentHash,MsQuicHash |
        ConvertTo-Json -Compress
} finally {
    Remove-PSSession $hostSession
}
