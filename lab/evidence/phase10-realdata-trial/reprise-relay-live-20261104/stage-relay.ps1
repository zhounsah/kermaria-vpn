param()
$ErrorActionPreference = 'Stop'
$run = 'REPRISE_20261104_0640'
$stage = 'F:\KVP-P10D-REPRISE-20261104-0640-STAGE'
$guestBase = 'C:\LAB_ONLY\KVP-P10D-REPRISE-20261104-0640'
$fixture = Join-Path $env:LOCALAPPDATA "KermariaVPN\Phase10PolicySigning\$run"
$build = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\p10-reprise-quic-pki-20261104\cargo-target\release'
$guestCred = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')

$sources = [ordered]@{
    'kvp-server-lab.exe' = Join-Path $build 'kvp-server-lab.exe'
    'kvp-crl-host-lab.exe' = Join-Path $build 'kvp-crl-host-lab.exe'
}
foreach ($name in @('ca.der','ca.crl','server-a.der','server-a.key.der','server-b.der',
                    'server-b.key.der','policy.json','policy.sig','public.bin',
                    'journal-key.bin','policy-journal','crl-endpoints.json')) {
    $sources[$name] = Join-Path $fixture $name
}
$expected = @{}
foreach ($name in $sources.Keys) {
    $path = $sources[$name]
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Source absente : $name" }
    $expected[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
}
if ($expected['kvp-server-lab.exe'] -cne '57DB08309A9B89C970C4CC0F9DC699CA29B34051EF4AD0D059D1B7F112A0911B' -or
    $expected['kvp-crl-host-lab.exe'] -cne 'FCB535F86A23A49B836BE238ED9B383D1AF6A765CB5A2FE7D04AF6864847E4E7') {
    throw 'Empreinte du build Rust inattendue'
}

function New-RestrictedDirectory([string]$path) {
    if (Test-Path -LiteralPath $path) { throw "Dossier déjà présent : $path" }
    [IO.Directory]::CreateDirectory($path) | Out-Null
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($owner,$system)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid,'FullControl',$inherit,'None','Allow'))
    }
    Set-Acl -LiteralPath $path -AclObject $acl
    if (-not (Get-Acl -LiteralPath $path).AreAccessRulesProtected) { throw 'DACL non protégée' }
}

$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
try {
    Invoke-Command -Session $hostSession -ArgumentList $stage -ScriptBlock {
        param($path)
        function New-RestrictedDirectory([string]$target) {
            if (Test-Path -LiteralPath $target) { throw 'Transit déjà présent' }
            [IO.Directory]::CreateDirectory($target) | Out-Null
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
            Set-Acl -LiteralPath $target -AclObject $acl
            if (-not (Get-Acl -LiteralPath $target).AreAccessRulesProtected) { throw 'DACL transit invalide' }
        }
        $vm = Get-VM -Name 'KVP-P10-SERVER' -ErrorAction Stop
        if ($vm.Id.Guid -ne 'c31f4734-7a60-4851-8925-a4c70175a0e1' -or
            $vm.State.ToString() -ne 'Running') { throw 'Identité serveur hôte inattendue' }
        if (Test-Path -LiteralPath $path) {
            $existing = Get-Item -LiteralPath $path -ErrorAction Stop
            if (-not $existing.PSIsContainer -or
                @($existing | Get-ChildItem -Force).Count -ne 0 -or
                -not (Get-Acl -LiteralPath $path).AreAccessRulesProtected) {
                throw 'Transit existant non vide ou non protégé'
            }
        } else {
            New-RestrictedDirectory $path
        }
    } -ErrorAction Stop
    foreach ($name in $sources.Keys) {
        Copy-Item -LiteralPath $sources[$name] -Destination ([IO.Path]::Combine($stage,$name)) `
            -ToSession $hostSession -ErrorAction Stop
    }
    $result = Invoke-Command -Session $hostSession -ArgumentList $guestCred,$stage,$guestBase,$expected -ScriptBlock {
        param($cred,$stagePath,$guestPath,$hashes)
        foreach ($name in $hashes.Keys) {
            if ((Get-FileHash -LiteralPath (Join-Path $stagePath $name) -Algorithm SHA256).Hash -cne
                $hashes[$name]) { throw "Empreinte transit différente : $name" }
        }
        $session = New-PSSession -VMName 'KVP-P10-SERVER' -Credential $cred -ErrorAction Stop
        try {
            Invoke-Command -Session $session -ArgumentList $guestPath -ScriptBlock {
                param($path)
                function New-RestrictedDirectory([string]$target) {
                    if (Test-Path -LiteralPath $target) { throw 'Campagne déjà présente' }
                    [IO.Directory]::CreateDirectory($target) | Out-Null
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
                    Set-Acl -LiteralPath $target -AclObject $acl
                    if (-not (Get-Acl -LiteralPath $target).AreAccessRulesProtected) { throw 'DACL campagne invalide' }
                }
                if ($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P') { throw 'Identité invitée inattendue' }
                if (@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue).Count -ne 0 -or
                    @(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue).Count -ne 0) {
                    throw 'Listener déjà présent'
                }
                New-RestrictedDirectory $path
                foreach ($sub in @('bin','private','public','state','logs')) {
                    [IO.Directory]::CreateDirectory((Join-Path $path $sub)) | Out-Null
                }
            } -ErrorAction Stop
            $map = [ordered]@{
                'kvp-server-lab.exe'='bin\kvp-server-lab.exe'
                'kvp-crl-host-lab.exe'='bin\kvp-crl-host-lab.exe'
                'ca.der'='private\ca.der'
                'ca.crl'='private\ca.crl'
                'server-a.der'='private\server-a.der'
                'server-a.key.der'='private\server-a.key.der'
                'server-b.der'='private\server-b.der'
                'server-b.key.der'='private\server-b.key.der'
                'policy.json'='private\policy.json'
                'policy.sig'='private\policy.sig'
                'public.bin'='private\public.bin'
                'journal-key.bin'='private\journal-key.bin'
                'policy-journal'='state\policy-journal'
                'crl-endpoints.json'='public\crl-endpoints.json'
            }
            foreach ($name in $map.Keys) {
                Copy-Item -LiteralPath (Join-Path $stagePath $name) `
                    -Destination (Join-Path $guestPath $map[$name]) -ToSession $session -ErrorAction Stop
            }
            Copy-Item -LiteralPath (Join-Path $stagePath 'ca.crl') `
                -Destination (Join-Path $guestPath 'public\ca.crl') -ToSession $session -ErrorAction Stop
            $guestHashes = Invoke-Command -Session $session -ArgumentList $guestPath,$map -ScriptBlock {
                param($path,$files)
                $rows = foreach ($name in $files.Keys) {
                    $full = Join-Path $path $files[$name]
                    [pscustomobject]@{Name=$name;Hash=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash}
                }
                $publicCrl = Join-Path $path 'public\ca.crl'
                $rows += [pscustomobject]@{Name='public-ca.crl';Hash=(Get-FileHash -LiteralPath $publicCrl -Algorithm SHA256).Hash}
                return $rows
            } -ErrorAction Stop
            foreach ($row in $guestHashes) {
                $name = if ($row.Name -eq 'public-ca.crl') { 'ca.crl' } else { $row.Name }
                if ($row.Hash -cne $hashes[$name]) { throw "Empreinte invitée différente : $name" }
            }
            [pscustomobject]@{Utc=(Get-Date).ToUniversalTime().ToString('o');GuestPath=$guestPath;
                StagingPath=$stagePath;FilesVerified=$guestHashes.Count;PublicCrlHash=$hashes['ca.crl'];
                ServerHash=$hashes['kvp-server-lab.exe'];CrlHostHash=$hashes['kvp-crl-host-lab.exe']}
        } finally {
            Remove-PSSession $session
        }
    } -ErrorAction Stop
    $result | Select-Object Utc,GuestPath,StagingPath,FilesVerified,PublicCrlHash,ServerHash,CrlHostHash |
        ConvertTo-Json -Compress
} finally {
    Remove-PSSession $hostSession
}
