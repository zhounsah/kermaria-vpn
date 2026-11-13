$ErrorActionPreference = 'Stop'
$fixture = Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning\mvp-20261104-1615'
$proof = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'policy-revision2-public-proof.json') -Raw | ConvertFrom-Json
$files = @{
    'policy-rev-2.json' = $proof.policy_sha256
    'policy-rev-2.sig' = $proof.signature_sha256
}
if (-not (Get-Acl -LiteralPath $fixture).AreAccessRulesProtected -or $proof.revision -ne 2) { throw 'Local fixture mismatch' }
foreach ($name in $files.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $fixture $name) -Algorithm SHA256).Hash -cne $files[$name]) {
        throw "Local policy hash mismatch: $name"
    }
}
$guestCredential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$stage = 'F:\KVP-MVP-20261104-POLICY-REV2-STAGE'
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
try {
    Invoke-Command -Session $hostSession -ArgumentList $stage -ScriptBlock {
        param($path)
        $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
        $switches=@(Get-VMNetworkAdapter -VM $vm | ForEach-Object { $_.SwitchId.ToString() })
        if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running' -or $switches.Count -ne 2 -or
            'b1d46dbf-e293-474a-a455-07abfa885d3d' -notin $switches -or
            'f0e42b40-096d-4807-aa63-e3dc077f5a96' -notin $switches){throw 'Relay VM/switch mismatch'}
        if(Test-Path -LiteralPath $path){
            if(@(Get-ChildItem -LiteralPath $path -Force).Count -ne 0 -or -not (Get-Acl -LiteralPath $path).AreAccessRulesProtected){throw 'Existing stage mismatch'}
        }else{
            [IO.Directory]::CreateDirectory($path) | Out-Null
            $acl=[Security.AccessControl.DirectorySecurity]::new()
            $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl.SetOwner($owner); $acl.SetAccessRuleProtection($true,$false)
            foreach($sid in @($owner,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
            }
            Set-Acl -LiteralPath $path -AclObject $acl
            if(-not (Get-Acl -LiteralPath $path).AreAccessRulesProtected){throw 'Stage ACL mismatch'}
        }
    } -ErrorAction Stop
    foreach ($name in $files.Keys) {
        Copy-Item -LiteralPath (Join-Path $fixture $name) -Destination ([IO.Path]::Combine($stage,$name)) -ToSession $hostSession -ErrorAction Stop
    }
    $result = Invoke-Command -Session $hostSession -ArgumentList $guestCredential,$stage,$files -ScriptBlock {
        param($credential,$stagePath,$hashes)
        foreach($name in $hashes.Keys){
            if((Get-FileHash -LiteralPath (Join-Path $stagePath $name) -Algorithm SHA256).Hash -cne $hashes[$name]){
                throw "Transit hash mismatch: $name"
            }
        }
        $session=New-PSSession -VMId ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1') -Credential $credential -ErrorAction Stop
        try {
            $before=Invoke-Command -Session $session -ScriptBlock {
                $root='C:\LAB_ONLY\KVP-MVP-20261104-1615'
                $private=Join-Path $root 'private'
                $journal=Join-Path $root 'state\policy-journal'
                if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P' -or -not (Get-Acl -LiteralPath $root).AreAccessRulesProtected -or
                    (Get-FileHash (Join-Path $private 'policy.json') -Algorithm SHA256).Hash -cne '9B6DD2C5A1BAD65D26561C618271DFCDE481FBC6A54C2A910B9C69A9B19F28F7' -or
                    (Get-FileHash (Join-Path $private 'policy.sig') -Algorithm SHA256).Hash -cne '3A165A0D04BD9AE0B65B136F36D121C52EDACA6B34C76DC71155EA0146806A8B' -or
                    (Test-Path (Join-Path $private 'policy-rev-2.json')) -or (Test-Path (Join-Path $private 'policy-rev-2.sig')) -or
                    @(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue).Count -ne 0 -or
                    @(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue).Count -ne 0 -or
                    @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -ne 0){throw 'Relay preflight mismatch'}
                $names=@('KVP-MVP-CRL-A-1615','KVP-MVP-CRL-B-1615','KVP-MVP-QUIC-A-1615','KVP-MVP-QUIC-B-1615')
                if(@(foreach($name in $names){Get-NetFirewallRule -Name $name -ErrorAction Stop|Where-Object Enabled -ne 'False'}).Count){throw 'Relay rules enabled'}
                [pscustomobject]@{Guest=$env:COMPUTERNAME;Private=$private;JournalHash=(Get-FileHash $journal -Algorithm SHA256).Hash;JournalBytes=(Get-Item $journal).Length}
            } -ErrorAction Stop
            foreach($name in $hashes.Keys){
                Copy-Item -LiteralPath (Join-Path $stagePath $name) -Destination (Join-Path $before.Private $name) -ToSession $session -ErrorAction Stop
            }
            $after=Invoke-Command -Session $session -ArgumentList $hashes,$before -ScriptBlock {
                param($hashes,$before)
                foreach($name in $hashes.Keys){
                    if((Get-FileHash -LiteralPath (Join-Path $before.Private $name) -Algorithm SHA256).Hash -cne $hashes[$name]){throw "Guest hash mismatch: $name"}
                }
                $journal=Join-Path (Split-Path $before.Private) 'state\policy-journal'
                if((Get-FileHash $journal -Algorithm SHA256).Hash -cne $before.JournalHash){throw 'Policy journal changed'}
                $p=Get-Content -LiteralPath (Join-Path $before.Private 'policy-rev-2.json') -Raw|ConvertFrom-Json
                [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;Revision=$p.revision;ExpiresUtc=[DateTimeOffset]::FromUnixTimeSeconds([long]$p.expires_at).ToString('o');PolicyHash=$hashes['policy-rev-2.json'];SignatureHash=$hashes['policy-rev-2.sig'];JournalHash=$before.JournalHash;JournalBytes=$before.JournalBytes;SocketsAbsent=(@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue).Count -eq 0)}
            } -ErrorAction Stop
            return $after
        } finally { Remove-PSSession $session }
    } -ErrorAction Stop
    $result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'policy-revision2-relay-stage.json') -Encoding utf8
    $result | ConvertTo-Json -Depth 5
} finally { Remove-PSSession $hostSession }
