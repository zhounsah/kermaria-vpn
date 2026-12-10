[CmdletBinding(DefaultParameterSetName='Fixture')]
param(
 [Parameter(Mandatory,ParameterSetName='Fixture')][string]$FixtureRoot,
 [Parameter(Mandatory,ParameterSetName='Fixture')][string]$EvidencePath,
 [Parameter(Mandatory,ParameterSetName='Child')][string]$ChildBackup,
 [Parameter(Mandatory,ParameterSetName='Child')][string]$ChildShadow
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../ProtectedBackup.ps1')
if($PSCmdlet.ParameterSetName -eq 'Child'){
 # This test-only hook pauses after writing the first plaintext file and applying its ACL.
 function Get-FileHash([string]$LiteralPath) {
  [Console]::WriteLine($LiteralPath)
  [Console]::Out.Flush()
  Start-Sleep -Seconds 90
  Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $LiteralPath
 }
 Test-ProtectedMigrationRestore -BackupDirectory $ChildBackup -ShadowRestoreRoot $ChildShadow|Out-Null
 throw 'Child should have been stopped before publication.'
}
if(Test-Path -LiteralPath $FixtureRoot){throw 'Fresh fixture root required.'}
New-Item -ItemType Directory -Path $FixtureRoot|Out-Null
$source=Join-Path $FixtureRoot 'live-inert-data';$backup=Join-Path $FixtureRoot 'protected-backup';$shadow=Join-Path $FixtureRoot 'shadow-restore'
New-PrivateBackupDirectory $source|Out-Null
foreach($file in @('profile.txt','policy.txt','anti-replay.txt')){[IO.File]::WriteAllText((Join-Path $source $file),'INERT NON_AUTHORIZATION TEST_FIXTURE 42')}
$capture=New-ProtectedMigrationBackup -DataRoot $source -RelativeFiles @('profile.txt','policy.txt','anti-replay.txt') -Destination $backup -Edition client
if($capture.privateKeysExported -or $capture.verifiedRestore){throw 'Backup advertised native qualification.'}
[IO.File]::WriteAllText((Join-Path $source 'anti-replay.txt'),'INERT NON_AUTHORIZATION TEST_FIXTURE 43')
$before=(Get-FileHash -LiteralPath (Join-Path $source 'anti-replay.txt')).Hash
$restore=Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot $shadow
if($restore.filesVerified -ne 3 -or $restore.liveDataOverwritten -or $restore.antiReplayStateRewound){throw 'Unsafe restore result'}
if((Get-FileHash -LiteralPath (Join-Path $source 'anti-replay.txt')).Hash -cne $before){throw 'Live journal fixture rewound'}
$raw=[IO.File]::ReadAllBytes((Join-Path $backup 'manifest.dpapi'))
if([Text.Encoding]::UTF8.GetString($raw).Contains('profile.txt')){throw 'Manifest is plaintext'}
$badKey=$false;try{Assert-BackupRelative 'server-key.key'|Out-Null}catch{$badKey=$true}
$badTraversal=$false;try{Assert-BackupRelative '../profile.txt'|Out-Null}catch{$badTraversal=$true}
$overwrite=$false;try{Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot $source|Out-Null}catch{$overwrite=$true}
$referenceRejected=$false;try{New-ProtectedMigrationBackup -DataRoot $source -RelativeFiles @('profile.txt') -Destination (Join-Path $FixtureRoot 'must-not-create') -Edition client -CngReferences @(@{store='LocalMachine/My';sha256=('a'*64);privateKey='INERT_FORBIDDEN_FIELD'})|Out-Null}catch{$referenceRejected=$true}
if(-not $referenceRejected -or (Test-Path -LiteralPath (Join-Path $FixtureRoot 'must-not-create'))){throw 'Private CNG dictionary payload accepted.'}
$storeRejected=$false;try{New-ProtectedMigrationBackup -DataRoot (Join-Path $FixtureRoot 'Microsoft/Crypto/Keys') -RelativeFiles @('opaque') -Destination (Join-Path $FixtureRoot 'must-not-create-store-copy') -Edition client|Out-Null}catch{if($_.Exception.Message -match 'key stores are reference-only'){$storeRejected=$true}else{throw}}
if(-not $storeRejected){throw 'Cryptographic store backup was not refused before reading.'}
$blob=Join-Path $backup '0001.dpapi';$original=[IO.File]::ReadAllBytes($blob);$tamper=$original.Clone();$tamper[25]=$tamper[25] -bxor 1;[IO.File]::WriteAllBytes($blob,$tamper)
$badBlob=$false;try{Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot (Join-Path $FixtureRoot 'tamper-shadow')|Out-Null}catch{$badBlob=$true}
if(-not ($badKey -and $badTraversal -and $overwrite -and $badBlob)){throw 'Unsafe backup input accepted'}
if(Test-Path -LiteralPath (Join-Path $FixtureRoot 'tamper-shadow')){throw 'Failed restore published a partial destination.'}
if(Get-ChildItem -LiteralPath $FixtureRoot -Filter '.kvp-restore-*' -Force){throw 'Failed restore left staging data.'}
if(Get-ChildItem -LiteralPath $FixtureRoot -Filter '.kvp-shadow-*' -Force){throw 'Completed restore or caught failure left a reservation.'}
[IO.File]::WriteAllBytes($blob,$original)
$retry=Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot (Join-Path $FixtureRoot 'tamper-shadow')
if($retry.filesVerified -ne 3){throw 'Retry after a rejected restore was incomplete.'}
$foreign=New-PrivateBackupDirectory (Join-Path $FixtureRoot ('.kvp-restore-'+[Guid]::NewGuid().ToString('N')))
$foreignFile=Join-Path $foreign 'unrelated.txt'
[IO.File]::WriteAllText($foreignFile,'INERT UNATTRIBUTED PREPARATION')
$foreignHash=(Get-FileHash -LiteralPath $foreignFile).Hash
$interruptedShadow=Join-Path $FixtureRoot 'interrupted-shadow'
$start=[Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
$start.UseShellExecute=$false
$start.CreateNoWindow=$true
$start.RedirectStandardOutput=$true
$start.RedirectStandardError=$true
foreach($argument in @('-NoLogo','-NoProfile','-NonInteractive','-File',$PSCommandPath,
    '-ChildBackup',$backup,'-ChildShadow',$interruptedShadow)){
 $start.ArgumentList.Add($argument)
}
$child=[Diagnostics.Process]::Start($start)
try {
 $preparedFile=$child.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(15)).GetAwaiter().GetResult()
 if(-not $preparedFile){throw ('Restore child failed before writing: '+$child.StandardError.ReadToEnd())}
 if($child.HasExited -or (Test-Path -LiteralPath $interruptedShadow) -or
    [IO.File]::ReadAllText($preparedFile) -cne 'INERT NON_AUTHORIZATION TEST_FIXTURE 42'){
  throw 'Child did not reach a live, unpublished plaintext preparation.'
 }
 $preparedHash=(Get-FileHash -LiteralPath $preparedFile).Hash
 $activeMessage=try {
  Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot $interruptedShadow|Out-Null
 } catch { $_.Exception.Message }
 if(-not $activeMessage -or $activeMessage -notmatch 'Shadow restore in progress' -or
    -not $activeMessage.Contains($interruptedShadow) -or $child.HasExited){
  throw 'A second restore did not recognize the live child reservation.'
 }
 $different=Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot (Join-Path $FixtureRoot 'other-shadow')
 if($different.filesVerified -ne 3 -or $child.HasExited){throw 'Live reservation prevented an unrelated restore.'}
 $child.Kill()
 if(-not $child.WaitForExit(10000) -or $child.ExitCode -eq 0){throw 'Child interruption was not observed.'}
 $childExitCode=$child.ExitCode
} finally {
 if(-not $child.HasExited){$child.Kill();$child.WaitForExit()}
 $child.Dispose()
}
$interruptedMessage=try {
 Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot $interruptedShadow|Out-Null
} catch { $_.Exception.Message }
if(-not $interruptedMessage -or $interruptedMessage -notmatch 'Interrupted shadow restore' -or
   -not $interruptedMessage.Contains($interruptedShadow) -or
   -not $interruptedMessage.Contains([IO.Path]::GetDirectoryName($preparedFile)) -or
   (Test-Path -LiteralPath $interruptedShadow) -or
   (Get-FileHash -LiteralPath $preparedFile).Hash -cne $preparedHash -or
   (Get-FileHash -LiteralPath $foreignFile).Hash -cne $foreignHash -or
   (Get-FileHash -LiteralPath (Join-Path $source 'anti-replay.txt')).Hash -cne $before){
 throw 'Interruption did not preserve the preparation, foreign data and live journal.'
}
$reservations=@(Get-ChildItem -LiteralPath $FixtureRoot -Filter '.kvp-shadow-*' -Force)
if($reservations.Count -ne 1 -or -not $interruptedMessage.Contains($reservations[0].FullName)){
 throw 'Expected only the exact interrupted reservation to survive.'
}
$reservation=$reservations[0].FullName
$publishedFile=Join-Path $interruptedShadow 'existing.txt'
[IO.Directory]::CreateDirectory($interruptedShadow)|Out-Null
[IO.File]::WriteAllText($publishedFile,'INERT EXISTING DESTINATION')
$existingMessage=try {
 Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot $interruptedShadow|Out-Null
} catch { $_.Exception.Message }
if($existingMessage -cne $interruptedMessage -or [IO.File]::ReadAllText($publishedFile) -cne 'INERT EXISTING DESTINATION'){
 throw 'Interrupted restore did not preserve an existing destination.'
}
$foreignShadow=Join-Path $FixtureRoot 'foreign-shadow'
$foreignKey=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes('FOREIGN-SHADOW')))
$foreignReservation=Join-Path $FixtureRoot ('.kvp-shadow-'+$foreignKey+'.dpapi')
[IO.File]::Copy($reservation,$foreignReservation)
$reservationHash=(Get-FileHash -LiteralPath $reservation).Hash
$unverifiedMessage=try {
 Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot $foreignShadow|Out-Null
} catch { $_.Exception.Message }
if(-not $unverifiedMessage -or $unverifiedMessage -notmatch 'Unverified shadow restore reservation' -or
   -not $unverifiedMessage.Contains($foreignReservation) -or
   $unverifiedMessage.Contains([IO.Path]::GetDirectoryName($preparedFile)) -or
   (Get-FileHash -LiteralPath $foreignReservation).Hash -cne $reservationHash -or
   (Get-FileHash -LiteralPath $reservation).Hash -cne $reservationHash -or
   (Get-FileHash -LiteralPath $preparedFile).Hash -cne $preparedHash -or
   (Get-FileHash -LiteralPath $foreignFile).Hash -cne $foreignHash -or (Test-Path -LiteralPath $foreignShadow)){
 throw 'An unrelated reservation or preparation was adopted or altered.'
}
[ordered]@{
 scope='INERT_FILES_NATIVE_WINDOWS_DPAPI_SHADOW_RESTORE'
 filesRestored=3;encryption='DPAPI CurrentUser';aclApplied=$true
 liveJournalAdvancedAndPreserved=$true;existingDataOverwriteRefused=$overwrite;privateKeyFileRefused=$badKey
 traversalRefused=$badTraversal;tamperedBlobRefused=$badBlob;retryFilesVerified=$retry.filesVerified
 partialDestinationSuppressed=$true;concurrentRestoreRecognized=$true;childExitCode=$childExitCode
 interruptedPreparationPreserved=$true;foreignArtifactsPreserved=$true;existingDestinationPreserved=$true
 interruptionDiagnostic=$interruptedMessage;unverifiedDiagnostic=$unverifiedMessage
 nativeCngKeyUsabilityQualified=$false;productionGoIssued=$false;productionDataRead=$false;servicesMutated=$false
}|ConvertTo-Json|Set-Content -LiteralPath $EvidencePath -Encoding utf8
'PASS native DPAPI restore and interruption recovery diagnostic (inert fixtures, child terminated with exit '+$childExitCode+')'
