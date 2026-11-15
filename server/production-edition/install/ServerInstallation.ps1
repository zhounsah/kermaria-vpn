#requires -Version 7.2
# Native server installation orchestration. Dot-sourcing defines functions only.
# No policy, private key, data directory or legacy MSI is created/replaced here.
Set-StrictMode -Version Latest

function Assert-KvpLocalPath([string]$Path) {
    if (-not [IO.Path]::IsPathFullyQualified($Path) -or $Path.StartsWith('\\') -or $Path.Substring(2).Contains(':') -or $Path -match '["\r\n]') { throw 'Absolute local path required' }
}
function Get-KvpTextHash([string]$Value) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Value))) }
function Get-KvpInstallationCommands($Spec) {
    if ($Spec.schema -cne 'kermaria-server-installation-spec-v1' -or $Spec.version -cne '1.0.0' -or $Spec.productName -cne 'Kermaria VPN' -or $Spec.tunnelPort -ne 9443) { throw 'Explicit Kermaria VPN1.0.0/TCP9443 specification required' }
    foreach($p in @($Spec.releaseDirectory,$Spec.hostConfig,$Spec.managementConfig,$Spec.crl.path,$Spec.crl.issuerCertificatePath,$Spec.crl.checkpointPath)) { Assert-KvpLocalPath $p }
    foreach($hash in @($Spec.hostConfigSha256,$Spec.managementConfigSha256,$Spec.crl.issuerSha256)) { if($hash -cnotmatch '^[0-9a-fA-F]{64}$'){throw 'Exact configuration/public issuer hash required'} }
    if ($Spec.crl.port -isnot [long] -and $Spec.crl.port -isnot [int]) { throw 'Explicit CRL port required' }
    if ($Spec.crl.port -lt 1024 -or $Spec.crl.port -gt 65535 -or $Spec.crl.port -in @(443,9443) -or $Spec.crl.renewEnabled -ne $false) { throw 'Independent loopback CRL port and disabled automatic renewal required' }
    $paths = @($Spec.hostConfig,$Spec.managementConfig,$Spec.crl.path,$Spec.crl.issuerCertificatePath,$Spec.crl.checkpointPath)
    if(@($paths|ForEach-Object {[IO.Path]::GetFullPath($_).ToUpperInvariant()}|Select-Object -Unique).Count -ne $paths.Count){throw 'Configuration and public CRL/checkpoint paths must be distinct'}
    if([IO.Path]::GetExtension($Spec.crl.path) -ine '.crl' -or [IO.Path]::GetExtension($Spec.crl.issuerCertificatePath) -notin @('.cer','.der') -or [IO.Path]::GetExtension($Spec.crl.checkpointPath) -ine '.json'){throw 'Public CRL/issuer/checkpoint file types required'}
    $release=[IO.Path]::GetFullPath($Spec.releaseDirectory).TrimEnd('\')
    foreach($p in $paths){if([IO.Path]::GetFullPath($p).StartsWith($release+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Persistent paths must remain outside release'}}
    $definitions=@(
        @{name='KermariaVpnServerCrl';exe='crl/CrlService.exe';arguments=@('--Crl:ServiceName','KermariaVpnServerCrl','--Crl:Path',$Spec.crl.path,'--Crl:IssuerCertificatePath',$Spec.crl.issuerCertificatePath,'--Crl:IssuerSha256',$Spec.crl.issuerSha256,'--Crl:CheckpointPath',$Spec.crl.checkpointPath,'--Crl:RenewEnabled','false','--Urls',('http://127.0.0.1:'+$Spec.crl.port))},
        @{name='KermariaVpnServerEngine';exe='host/Kermaria.ServerProduction.Host.exe';arguments=@('--service','--config',$Spec.hostConfig)},
        @{name='KermariaVpnServerManagement';exe='api/Kermaria.ControlApi.exe';arguments=@('--service-production-edition','--config',$Spec.managementConfig)}
    )
    foreach($row in $definitions){
        $exe=Join-Path $release $row.exe
        $parts=@($exe)+$row.arguments
        if(@($parts|Where-Object {$_ -match '["\r\n]'}).Count){throw 'Unsafe service argument'}
        $command=($parts|ForEach-Object {'"'+$_+'"'}) -join ' '
        [pscustomobject]@{name=$row.name;executable=$exe;binaryPath=$command;commandLineSha256=(Get-KvpTextHash $command)}
    }
}
function Assert-KvpProtectedPath([string]$Path,[bool]$Directory=$false) {
    Assert-KvpLocalPath $Path
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if([bool]$item.PSIsContainer -ne $Directory){throw 'Protected path type mismatch'}
    $leaf=$true
    while($null -ne $item){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse point refused'}
        $acl=Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
        $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        if($owner -notin $trusted){throw 'Protected path owner invalid'}
        $writes=[Security.AccessControl.FileSystemRights]'Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
        if($leaf){$writes=$writes -bor [Security.AccessControl.FileSystemRights]::Write}
        foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($ace.AccessControlType -eq 'Allow' -and -not($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($ace.FileSystemRights -band $writes) -and $ace.IdentityReference.Value -notin $trusted){throw 'Protected path writable by untrusted identity'}
        }
        $item=if($item.PSIsContainer){$item.Parent}else{$item.Directory};$leaf=$false
    }
}
function Read-KvpInstallJournal([string]$Path,[string]$Binding) {
    if(-not(Test-Path -LiteralPath $Path)){return @()}
    Assert-KvpProtectedPath $Path
    $bytes=[IO.File]::ReadAllBytes($Path)
    if($bytes.Length -gt 1048576 -or $bytes.Length -eq 0 -or $bytes[-1] -ne 10){throw 'Journal incomplete or oversized; manual recovery required'}
    $events=@([Text.Encoding]::UTF8.GetString($bytes).TrimEnd("`n").Split("`n")|ForEach-Object {$_|ConvertFrom-Json -ErrorAction Stop})
    if($events[0].event -cne 'begin' -or $events[0].binding -cne $Binding){throw 'Journal binding mismatch'}
    foreach($event in $events){if($event.binding -cne $Binding -or $event.event -notin @('begin','create_intent','created','start_intent','started','stop_intent','stopped','delete_intent','deleted','installation_registered_pending_native_health','rollback_completed') -or ($event.service -ne '' -and $event.service -notin @('KermariaVpnServerCrl','KermariaVpnServerEngine','KermariaVpnServerManagement'))){throw 'Unknown journal operation/service'}}
    foreach($name in @('KermariaVpnServerCrl','KermariaVpnServerEngine','KermariaVpnServerManagement')){
        $created=@($events|Where-Object {$_.service -ceq $name -and $_.event -ceq 'created'}).Count
        $intent=@($events|Where-Object {$_.service -ceq $name -and $_.event -ceq 'create_intent'}).Count
        if($intent -ne $created -or $created -gt 1){throw 'Ambiguous service creation intent; manual ownership recovery required'}
    }
    return $events
}
function Invoke-KvpServerInstallation {
    [CmdletBinding()]
    param([ValidateSet('Validate','Install','Resume','Rollback')][string]$Operation='Validate',
        [Parameter(Mandatory)][string]$SpecPath,[Parameter(Mandatory)][string]$ReceiptPath,
        [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ReceiptSha256,
        [Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedCommit,
        [Parameter(Mandatory)][string]$JournalPath,[switch]$StartServices)
    $ErrorActionPreference='Stop'
    if(-not $IsWindows -or $env:COMPUTERNAME -ine 'KERMARIA-SRV-25'){throw 'Exact Windows server target required; no operation performed'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try{if(-not([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevated administrator required'}}finally{$identity.Dispose()}
    foreach($file in @($SpecPath,$ReceiptPath,$Bundle)){Assert-KvpProtectedPath $file}
    Assert-KvpLocalPath $JournalPath
    Assert-KvpProtectedPath ([IO.Path]::GetDirectoryName($JournalPath)) $true
    $specBytes=[IO.File]::ReadAllBytes($SpecPath);if($specBytes.Length -gt 65536){throw 'Specification oversized'}
    $spec=[Text.Encoding]::UTF8.GetString($specBytes)|ConvertFrom-Json -ErrorAction Stop
    $commands=@(Get-KvpInstallationCommands $spec)
    $requiredRoot=[IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'Kermaria VPN/Server')).TrimEnd('\')
    if(-not([IO.Path]::GetFullPath($spec.releaseDirectory)).StartsWith($requiredRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Release directory outside Kermaria VPN Server'}
    if((Get-FileHash -LiteralPath $ReceiptPath).Hash -ine $ReceiptSha256){throw 'Receipt digest mismatch'}
    $receipt=Get-Content -LiteralPath $ReceiptPath -Raw|ConvertFrom-Json
    if($receipt.schema -cne 'kermaria-production-postcleanup-receipt-v2' -or $receipt.newServices.Count -ne 3){throw 'Post-cleanup v2/new service binding required'}
    foreach($command in $commands){$match=@($receipt.newServices|Where-Object {$_.name -ceq $command.name -and $_.commandLineSha256 -ieq $command.commandLineSha256});if($match.Count -ne 1){throw 'Service commands differ from approved receipt'}}
    $source=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    & (Join-Path $PSScriptRoot 'Verify-ProductionBundle.ps1') -Bundle $Bundle -ExpectedCommit $ExpectedCommit|Out-Null
    $archive=[IO.Compression.ZipFile]::OpenRead($Bundle)
    try{foreach($name in @('manifest.json','manifest.p7s')){$entry=$archive.GetEntry($name);$stream=$entry.Open();try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream));if((Get-FileHash -LiteralPath (Join-Path $source $name)).Hash -ine $hash){throw 'Extracted manifest differs from verified bundle'}}finally{$stream.Dispose()}}}finally{$archive.Dispose()}
    $manifest=Get-Content -LiteralPath (Join-Path $source 'manifest.json') -Raw|ConvertFrom-Json
    $expectedFiles=@('manifest.json','manifest.p7s')+@($manifest.files.path)
    $sourceFiles=@(Get-ChildItem -LiteralPath $source -File -Recurse|ForEach-Object {[IO.Path]::GetRelativePath($source,$_.FullName).Replace('\','/')})
    if(@(Compare-Object ($expectedFiles|Sort-Object) ($sourceFiles|Sort-Object)).Count){throw 'Extracted bundle contains missing or unexpected files'}
    foreach($file in $manifest.files){$path=Join-Path $source $file.path;Assert-KvpProtectedPath $path;if((Get-FileHash -LiteralPath $path).Hash -ine $file.sha256){throw 'Extracted bundle digest mismatch'}}
    foreach($pair in @(@($spec.hostConfig,$spec.hostConfigSha256),@($spec.managementConfig,$spec.managementConfigSha256))){Assert-KvpProtectedPath $pair[0];if((Get-FileHash -LiteralPath $pair[0]).Hash -ine $pair[1]){throw 'External configuration changed'}}
    foreach($path in @($spec.crl.path,$spec.crl.issuerCertificatePath,$spec.crl.checkpointPath)){Assert-KvpProtectedPath $path;if((Get-Item -LiteralPath $path).Length -eq 0){throw 'Existing CRL/checkpoint must not be initialized by installer'}}
    if((Get-FileHash -LiteralPath $spec.crl.issuerCertificatePath).Hash -ine $spec.crl.issuerSha256){throw 'CRL public issuer mismatch'}
    $packageHash=(Get-FileHash -LiteralPath $Bundle).Hash
    $binding=Get-KvpTextHash ($packageHash+':'+$ReceiptSha256+':'+(Get-KvpTextHash ([Convert]::ToBase64String($specBytes))))
    $guardExe=Join-Path $source 'guard/Kermaria.ProductionGuard.exe'
    $guard={param($phase) & $guardExe --check --receipt $ReceiptPath --receipt-sha256 $ReceiptSha256 --target KERMARIA-SRV-25.home.bzh --edition server --version 1.0.0 --package $Bundle --phase $phase|Out-Null;if($LASTEXITCODE -ne 0){throw 'Production guard refused; no next mutation'}}.GetNewClosure()
    $mutex=[Threading.Mutex]::new($false,'Global\KermariaVpnServerInstallation')
    try{$acquired=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$acquired=$true}
    if(-not $acquired){$mutex.Dispose();throw 'Another server installer owns the transaction'}
    try {
        $fresh=$Operation -in @('Validate','Install')
        & $guard $(if($fresh){'install'}else{'runtime'})
        if($Operation -eq 'Validate'){return [pscustomobject]@{status='PACKAGE_RECEIPT_AND_INSTALL_PREFLIGHT_VERIFIED_ONLY';nativeVpnQualified=$false;servicesChanged=$false}}
        . (Join-Path $PSScriptRoot 'WindowsScm.ps1')
        if($Operation -eq 'Install'){
            if((Test-Path -LiteralPath $JournalPath) -or (Test-Path -LiteralPath $spec.releaseDirectory)){throw 'Fresh journal and release required; use explicit recovery'}
            $parent=[IO.Path]::GetDirectoryName($spec.releaseDirectory)
            $ancestor=$parent;while(-not(Test-Path -LiteralPath $ancestor)){$ancestor=[IO.Path]::GetDirectoryName($ancestor)}
            Assert-KvpProtectedPath $ancestor $true
            if(-not(Test-Path -LiteralPath $parent)){
                New-Item -ItemType Directory -Path $parent -Force|Out-Null
                & icacls.exe $parent /setowner '*S-1-5-32-544' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;if($LASTEXITCODE -ne 0){throw 'Install parent ACL failed'}
            }
            Assert-KvpProtectedPath $parent $true
            New-Item -ItemType Directory -Path $spec.releaseDirectory|Out-Null
            & icacls.exe $spec.releaseDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;if($LASTEXITCODE -ne 0){throw 'Release ACL failed'}
            foreach($relative in $expectedFiles){$to=Join-Path $spec.releaseDirectory $relative;New-Item -ItemType Directory -Force ([IO.Path]::GetDirectoryName($to))|Out-Null;Copy-Item -LiteralPath (Join-Path $source $relative) -Destination $to}
            $journal=[IO.File]::Open($JournalPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            $journal.Dispose();& icacls.exe $JournalPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'|Out-Null;if($LASTEXITCODE -ne 0){throw 'Journal ACL failed'}
        } else { Assert-KvpProtectedPath $spec.releaseDirectory $true }
        foreach($file in $manifest.files){$path=Join-Path $spec.releaseDirectory $file.path;Assert-KvpProtectedPath $path;if((Get-FileHash -LiteralPath $path).Hash -ine $file.sha256){throw 'Installed release differs from signed payload'}}
        $events=if($Operation -eq 'Install'){@()}else{@(Read-KvpInstallJournal $JournalPath $binding)}
        if($Operation -ne 'Install' -and $events.Count -eq 0){throw 'Recovery journal missing'}
        $journalWrite={param($event,$service,$metadata) $record=[ordered]@{version=1;binding=$binding;utc=[DateTime]::UtcNow.ToString('o');event=$event;service=$service;metadata=$metadata};$bytes=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Depth 4 -Compress)+"`n");$stream=[IO.FileStream]::new($JournalPath,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough);try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()};return $true}.GetNewClosure()
        if($Operation -eq 'Install'){& $journalWrite 'begin' ''|Out-Null}
        $runtimeGuard={& $guard 'runtime';return $true}.GetNewClosure()
        if($Operation -eq 'Rollback'){
            foreach($command in @($commands)[($commands.Count-1)..0]){
                if(@($events|Where-Object {$_.event -ceq 'created' -and $_.service -ceq $command.name}).Count -and -not @($events|Where-Object {$_.event -ceq 'deleted' -and $_.service -ceq $command.name}).Count){
                    $created=@($events|Where-Object {$_.event -ceq 'created' -and $_.service -ceq $command.name})[0]
                    if($created.metadata.commandLineSha256 -ine $command.commandLineSha256){throw 'Created journal command differs from specification'}
                    $null=Invoke-KvpOwnedService -Name $command.name -ExpectedCommandSha256 $command.commandLineSha256 -ExpectedBinaryIdentity $created.metadata.binaryIdentity -TransactionCreatedJournalVerified $true -Operation Stop -CreatedByTransaction $true -Guard $runtimeGuard -Journal $journalWrite
                    $null=Invoke-KvpOwnedService -Name $command.name -ExpectedCommandSha256 $command.commandLineSha256 -ExpectedBinaryIdentity $created.metadata.binaryIdentity -TransactionCreatedJournalVerified $true -Operation Delete -CreatedByTransaction $true -Guard $runtimeGuard -Journal $journalWrite
                }
            }
            & $journalWrite 'rollback_completed' ''|Out-Null
            return [pscustomobject]@{status='TRANSACTION_SERVICES_REMOVED_DATA_AND_RELEASE_PRESERVED';nativeVpnQualified=$false}
        }
        foreach($command in $commands){
            if(-not @($events|Where-Object {$_.event -ceq 'created' -and $_.service -ceq $command.name}).Count){$null=New-KvpServerService -Name $command.name -BinaryPath $command.binaryPath -ExpectedCommandSha256 $command.commandLineSha256 -Guard $runtimeGuard -Journal $journalWrite}
            elseif($null -eq (Get-KvpScmRecord -Name $command.name)){throw 'Previously created service missing; manual recovery required'}
        }
        if($StartServices){
            $createdEvents=@(Read-KvpInstallJournal $JournalPath $binding)
            foreach($command in $commands){
                $created=@($createdEvents|Where-Object {$_.event -ceq 'created' -and $_.service -ceq $command.name})
                if($created.Count -ne 1 -or $created[0].metadata.commandLineSha256 -ine $command.commandLineSha256){throw 'Unique created ownership journal required before start'}
                $null=Invoke-KvpOwnedService -Name $command.name -ExpectedCommandSha256 $command.commandLineSha256 -ExpectedBinaryIdentity $created[0].metadata.binaryIdentity -TransactionCreatedJournalVerified $true -Operation Start -CreatedByTransaction $true -Guard $runtimeGuard -Journal $journalWrite
            }
        }
        & $journalWrite 'installation_registered_pending_native_health' ''|Out-Null
        [pscustomobject]@{status='SERVICES_REGISTERED_NATIVE_HEALTH_NOT_ATTESTED';nativeVpnQualified=$false;legacyMsiActionPerformed=$false;persistentDataOverwrittenByInstaller=$false}
    } finally { $mutex.ReleaseMutex();$mutex.Dispose() }
}
