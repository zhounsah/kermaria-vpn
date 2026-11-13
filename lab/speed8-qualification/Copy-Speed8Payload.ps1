[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Client','Controller')][string]$Role,
    [Parameter(Mandatory)][string]$ZipPath,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9-]+$')][string]$Name
)
$ErrorActionPreference = 'Stop'
$project = 'C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
$zip = Get-Item -LiteralPath $ZipPath
if (!$zip.FullName.StartsWith($project + '\', [StringComparison]::OrdinalIgnoreCase) -or $zip.Extension -ne '.zip') { throw 'PROJECT_ZIP_REQUIRED' }
$id = if ($Role -eq 'Client') { [guid]'d65dce9c-1f70-4285-b57d-f2cbeb847b72' } else { [guid]'0634154f-b832-42cd-8d81-d556349e5a4f' }
$vmName = if ($Role -eq 'Client') { 'KVP-SPEED8-CLIENT-20261110' } else { 'KVP-MANAGED-CTRL-LAB' }
$credentialName = if ($Role -eq 'Client') { 'KVPSpeed8Client.cred.xml' } else { 'KVPMctrlLab.cred.xml' }
$credential = Import-Clixml -LiteralPath (Join-Path $project ".codex\reprise-appdata-20261111\credentials\$credentialName")
$hash = (Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash
$hostSession = New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try {
    $staging = 'C:\LAB_ONLY\speed8-tunnel-20261112'
    $transfer = "$staging\$Name-transfer"
    $hostZip = "$transfer\$Name.zip"
    # Copy-Item -ToSession recrée le fichier et son héritage. Le conteneur doit
    # donc être privé AVANT la copie, sans changer les ACL du dossier partagé.
    Invoke-Command -Session $hostSession -ArgumentList $staging,$transfer,$id,$vmName -ScriptBlock {
        param($directory,$privateDirectory,$vmId,$expectedName)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01'){throw 'HOST_MISMATCH'}
        $vm=Get-VM -Id $vmId
        $nic=@(Get-VMNetworkAdapter -VM $vm)
        if($vm.Name -ne $expectedName -or $vm.State -ne 'Running' -or $nic.Count -ne 1 -or $nic[0].SwitchName -ne 'KVP-SPEED8' -or (Get-VMSwitch KVP-SPEED8).SwitchType -ne 'Private'){throw 'LAB_SCOPE_MISMATCH'}
        [IO.Directory]::CreateDirectory($directory)|Out-Null
        if(Test-Path -LiteralPath $privateDirectory){throw 'PRESERVE_EXISTING_HOST_STAGING'}
        [IO.Directory]::CreateDirectory($privateDirectory)|Out-Null
        & icacls.exe $privateDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
        if($LASTEXITCODE -ne 0){throw 'HOST_ARCHIVE_ACL_FAILED'}
    }
    Copy-Item -LiteralPath $zip.FullName -Destination $hostZip -ToSession $hostSession
    Invoke-Command -Session $hostSession -ArgumentList $credential,$id,$vmName,$hostZip,$Name,$hash -ScriptBlock {
        param($cred,$vmId,$expectedName,$archive,$leaf,$expectedHash)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'HOST_MISMATCH' }
        $vm = Get-VM -Id $vmId
        $nics = @(Get-VMNetworkAdapter -VM $vm)
        if ($vm.Name -ne $expectedName -or $vm.State -ne 'Running' -or $nics.Count -ne 1 -or
            $nics[0].SwitchName -ne 'KVP-SPEED8' -or (Get-VMSwitch -Name KVP-SPEED8).SwitchType -ne 'Private') { throw 'LAB_SCOPE_MISMATCH' }
        if ((Get-FileHash -LiteralPath $archive).Hash -ne $expectedHash) { throw 'HOST_HASH_MISMATCH' }
        $unexpected=@((Get-Acl -LiteralPath $archive).Access|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')})
        if($unexpected.Count){throw 'HOST_ARCHIVE_ACL_NOT_PRIVATE'}
        $guest = New-PSSession -VMId $vmId -Credential $cred
        try {
            $root = 'C:\LAB_ONLY\speed8-tunnel-20261112'
            Invoke-Command -Session $guest -ArgumentList $root,$leaf -ScriptBlock {
                param($p,$n)
                [IO.Directory]::CreateDirectory($p)|Out-Null
                $incoming=Join-Path $p ('.incoming-'+$n)
                if(Test-Path -LiteralPath $incoming){throw 'PRESERVE_EXISTING_GUEST_STAGING'}
                [IO.Directory]::CreateDirectory($incoming)|Out-Null
                & icacls.exe $incoming /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
                if($LASTEXITCODE -ne 0){throw 'GUEST_ARCHIVE_ACL_FAILED'}
            }
            Copy-Item -LiteralPath $archive -Destination "$root\.incoming-$leaf\$leaf.zip" -ToSession $guest
            Invoke-Command -Session $guest -ArgumentList $root,$leaf,$expectedHash -ScriptBlock {
                param($p,$n,$h)
                $ErrorActionPreference = 'Stop'
                $destination = "$p\$n"
                $archive="$p\.incoming-$n\$n.zip"
                if (Test-Path -LiteralPath $destination) { throw 'PAYLOAD_DESTINATION_EXISTS' }
                if ((Get-FileHash -LiteralPath $archive).Hash -ne $h) { throw 'GUEST_HASH_MISMATCH' }
                $unexpected=@((Get-Acl -LiteralPath $archive).Access|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')})
                if($unexpected.Count){throw 'GUEST_ARCHIVE_ACL_NOT_PRIVATE'}
                [IO.Directory]::CreateDirectory($destination)|Out-Null
                & icacls.exe $destination /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'PAYLOAD_ACL_FAILED' }
                Expand-Archive -LiteralPath $archive -DestinationPath $destination
                [pscustomobject]@{ destination=$destination; sha256=$h; computer=$env:COMPUTERNAME }
            }
        } finally { Remove-PSSession $guest }
    }
} finally { Remove-PSSession $hostSession; $credential = $null }
