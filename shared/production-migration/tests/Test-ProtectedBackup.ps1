param([Parameter(Mandatory)][string]$FixtureRoot,[Parameter(Mandatory)][string]$EvidencePath)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../ProtectedBackup.ps1')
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
$blob=Join-Path $backup '0000.dpapi';$tamper=[IO.File]::ReadAllBytes($blob);$tamper[25]=$tamper[25] -bxor 1;[IO.File]::WriteAllBytes($blob,$tamper)
$badBlob=$false;try{Test-ProtectedMigrationRestore -BackupDirectory $backup -ShadowRestoreRoot (Join-Path $FixtureRoot 'tamper-shadow')|Out-Null}catch{$badBlob=$true}
if(-not ($badKey -and $badTraversal -and $overwrite -and $badBlob)){throw 'Unsafe backup input accepted'}
[ordered]@{scope='INERT_FILES_NATIVE_WINDOWS_DPAPI_SHADOW_RESTORE';filesRestored=3;encryption='DPAPI CurrentUser';aclApplied=$true;liveJournalAdvancedAndPreserved=$true;existingDataOverwriteRefused=$overwrite;privateKeyFileRefused=$badKey;traversalRefused=$badTraversal;tamperedBlobRefused=$badBlob;nativeCngKeyUsabilityQualified=$false;productionGoIssued=$false;productionDataRead=$false;servicesMutated=$false}|ConvertTo-Json|Set-Content -LiteralPath $EvidencePath -Encoding utf8
'PASS native DPAPI encrypted backup/shadow restore, advanced live journal preserved, unsafe/altered inputs refused (inert fixtures)'
