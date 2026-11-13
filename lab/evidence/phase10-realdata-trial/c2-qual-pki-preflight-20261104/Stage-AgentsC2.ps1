$ErrorActionPreference = 'Stop'
$run = 'p10c2-20261104-1351'
$fixture = Join-Path $env:LOCALAPPDATA "KermariaVPN\Phase10PolicySigning\$run"
$zip = Join-Path $env:LOCALAPPDATA "KermariaVPN\BuildRuns\p10-agent-publish-revoke-20261104\agent-publish-$run.zip"
$manifest = Get-Content (Join-Path $PSScriptRoot '..\agent-publish-revoke-20261104\manifest.json') -Raw | ConvertFrom-Json
$source = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\p10-agent-publish-revoke-20261104\LAB_ONLY-publish'
if ($manifest.file_count -ne 192 -or @($manifest.files).Count -ne 192 -or @(Get-ChildItem $source -File).Count -ne 192) { throw 'Manifest or publication count mismatch' }
foreach ($row in $manifest.files) {
    $path=Join-Path $source $row.name
    if ((Get-Item $path).Length -ne $row.bytes -or (Get-FileHash $path -Algorithm SHA256).Hash -cne $row.sha256) { throw "Publication mismatch: $($row.name)" }
}
if ((Get-FileHash $zip -Algorithm SHA256).Hash -cne '0965A3B86F2080668DAFBE816AFA268BFC0279696D064896D8D36F65049CAA98') { throw 'Archive hash mismatch' }
$roles = @(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';Vm='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cert='clientA';Cred='KVPNDISQual.cred.xml'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';Vm='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cert='clientB';Cred='KVPC2Disposable.cred.xml'}
)
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    $results=foreach($role in $roles) {
        $stage="F:\KVP-AGENT-$run-$($role.Role)-STAGE"
        $guestPath="C:\LAB_ONLY\KVP-AGENT-$run"
        $credential=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA "KermariaVPN\$($role.Cred)")
        $sources=[ordered]@{'agent-publish.zip'=$zip;'ca.der'=(Join-Path $fixture 'ca.der')}
        $sources["$($role.Cert).der"]=Join-Path $fixture "$($role.Cert).der"
        $sources["$($role.Cert).pfx"]=Join-Path $fixture "$($role.Cert).pfx"
        $hashes=@{}
        foreach($name in $sources.Keys){$hashes[$name]=(Get-FileHash $sources[$name] -Algorithm SHA256).Hash}
        Invoke-Command -Session $hostSession -ArgumentList $role,$stage -ScriptBlock {
            param($role,$stage)
            $vm=Get-VM -Id $role.VmId
            if($vm.Name -ne $role.Vm -or $vm.State -ne 'Running'){throw 'VM mismatch'}
            if(Test-Path $stage){throw 'Stage already present'}
            [IO.Directory]::CreateDirectory($stage)|Out-Null
            $acl=[Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
            $acl.SetAccessRuleProtection($true,$false)
            $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
            foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
            Set-Acl -LiteralPath $stage -AclObject $acl
            if(-not (Get-Acl $stage).AreAccessRulesProtected){throw 'Stage ACL not protected'}
        } -ErrorAction Stop
        foreach($name in $sources.Keys){Copy-Item -LiteralPath $sources[$name] -Destination ([IO.Path]::Combine($stage,$name)) -ToSession $hostSession -ErrorAction Stop}
        Invoke-Command -Session $hostSession -ArgumentList $role,$stage,$guestPath,$credential,$hashes,$manifest.files -ScriptBlock {
            param($role,$stage,$guestPath,$credential,$hashes,$rows)
            foreach($name in $hashes.Keys){if((Get-FileHash (Join-Path $stage $name) -Algorithm SHA256).Hash -cne $hashes[$name]){throw 'Stage hash mismatch'}}
            $session=New-PSSession -VMId $role.VmId -Credential $credential
            try {
                Invoke-Command -Session $session -ArgumentList $role,$guestPath -ScriptBlock {
                    param($role,$path)
                    if($env:COMPUTERNAME -ne $role.Guest){throw 'Guest mismatch'}
                    $driver=Get-PnpDevice -Class Net | Where-Object FriendlyName -like '*Kermaria*'
                    if(@($driver).Count -ne 1 -or $driver.Status -ne 'OK'){throw 'DATA_TRIAL miniport not healthy'}
                    if(Test-Path $path){throw 'Guest destination already present'}
                    [IO.Directory]::CreateDirectory($path)|Out-Null
                    $acl=[Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
                    $acl.SetAccessRuleProtection($true,$false)
                    $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
                    foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
                    Set-Acl -LiteralPath $path -AclObject $acl
                    if(-not (Get-Acl $path).AreAccessRulesProtected){throw 'Guest ACL not protected'}
                    foreach($sub in @('package','identity','logs')){[IO.Directory]::CreateDirectory((Join-Path $path $sub))|Out-Null}
                } -ErrorAction Stop
                foreach($name in $hashes.Keys){
                    $dest=if($name -eq 'agent-publish.zip') {Join-Path $guestPath $name} else {Join-Path (Join-Path $guestPath 'identity') $name}
                    Copy-Item -LiteralPath (Join-Path $stage $name) -Destination $dest -ToSession $session -ErrorAction Stop
                }
                $result=Invoke-Command -Session $session -ArgumentList $role,$guestPath,$hashes,$rows -ScriptBlock {
                    param($role,$path,$hashes,$rows)
                    foreach($name in $hashes.Keys){
                        $full=if($name -eq 'agent-publish.zip'){Join-Path $path $name}else{Join-Path (Join-Path $path 'identity') $name}
                        if((Get-FileHash $full -Algorithm SHA256).Hash -cne $hashes[$name]){throw 'Guest hash mismatch'}
                    }
                    $pkg=Join-Path $path 'package'
                    Expand-Archive -LiteralPath (Join-Path $path 'agent-publish.zip') -DestinationPath $pkg -ErrorAction Stop
                    if(@(Get-ChildItem $pkg -File).Count -ne 192){throw 'Package count mismatch'}
                    foreach($row in $rows){$full=Join-Path $pkg $row.name;if((Get-Item $full).Length -ne $row.bytes -or (Get-FileHash $full -Algorithm SHA256).Hash -cne $row.sha256){throw "Package mismatch: $($row.name)"}}
                    [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;GuestPath=$path;FilesVerified=@($rows).Count;ExeHash=(Get-FileHash (Join-Path $pkg 'Kermaria.Agent.exe') -Algorithm SHA256).Hash;MsQuicHash=(Get-FileHash (Join-Path $pkg 'msquic.dll') -Algorithm SHA256).Hash;PfxHash=$hashes["$($role.Cert).pfx"];CAHash=$hashes['ca.der']}
                }
                $result
            } finally {Remove-PSSession $session}
        } -ErrorAction Stop
    }
    $results | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'agents-stage-result.json') -Encoding utf8
    $results | ConvertTo-Json -Depth 5
} finally {Remove-PSSession $hostSession}
