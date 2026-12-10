Set-StrictMode -Version Latest

function Assert-BackupPath([string]$Path) {
 if(-not [IO.Path]::IsPathFullyQualified($Path) -or $Path.StartsWith('\\') -or $Path.Substring(2).Contains(':')){throw 'Local fixed absolute path required.'}
 $full=[IO.Path]::GetFullPath($Path).TrimEnd('\')
 if($full -notmatch '^[A-Za-z]:\\.+'){throw 'Non-root path required.'}
 for($cursor=$full;$cursor;$cursor=[IO.Path]::GetDirectoryName($cursor)){
  if(Test-Path -LiteralPath $cursor){if((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse path refused.'}}
 }
 return $full
}
function New-PrivateBackupDirectory([string]$Path) {
 $full=Assert-BackupPath $Path
 if(Test-Path -LiteralPath $full){throw 'Fresh private directory required.'}
 $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
 $current=[Security.Principal.WindowsIdentity]::GetCurrent().User;$acl.SetOwner($current)
 foreach($sid in @($current.Value,'S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
 [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($full),$acl)
 return $full
}
function Protect-MigrationBytes([byte[]]$Bytes) {
 return ,([Security.Cryptography.ProtectedData]::Protect($Bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))
}
function Unprotect-MigrationBytes([byte[]]$Bytes) {
 return ,([Security.Cryptography.ProtectedData]::Unprotect($Bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))
}
function Assert-BackupRelative([string]$Path) {
 $rel=$Path.Replace('\','/')
 if($rel -notmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$' -or $rel -match '(^|/)\.{1,2}(/|$)' -or
  $rel -match '(?i)(\.(pfx|p12|pem|pvk|key)$|(^|/)(id_rsa|id_ed25519)$|(^|/)Microsoft/Crypto(/|$))'){throw 'Private-key file or unsafe backup path refused; use CNG references only.'}
 return $rel
}
function New-ProtectedMigrationBackup {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$DataRoot,[Parameter(Mandatory)][string[]]$RelativeFiles,
  [Parameter(Mandatory)][string]$Destination,[Parameter(Mandatory)][ValidateSet('client','server')][string]$Edition,
  [object[]]$CngReferences=@())
 $ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
 $root=Assert-BackupPath $DataRoot;$dest=Assert-BackupPath $Destination
 if($root -match '(?i)\\Microsoft\\(Crypto|Protect)(\\|$)'){throw 'Windows cryptographic key stores are reference-only and must not be copied.'}
 if($dest.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase) -or $root.StartsWith($dest+'\',[StringComparison]::OrdinalIgnoreCase) -or $root -ieq $dest){throw 'Backup and live data overlap.'}
 if($RelativeFiles.Count -eq 0 -or $RelativeFiles.Count -gt 4096){throw 'Explicit bounded file inventory required.'}
 foreach($reference in $CngReferences){
  $referenceFields=if($reference -is [Collections.IDictionary]){@($reference.Keys)}else{@($reference.PSObject.Properties.Name)}
  if($reference.store -cne 'LocalMachine/My' -or $reference.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
   @($referenceFields|Where-Object {$_ -notin @('store','sha256','provider','uniqueName','keyAclSha256','nonExportableVerified')}).Count -ne 0){throw 'Only public CNG references accepted.'}
 }
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 $locks=[Collections.Generic.List[IO.FileStream]]::new();$paths=[Collections.Generic.List[string]]::new()
 try {
  foreach($relative in $RelativeFiles){
   $rel=Assert-BackupRelative $relative;if(-not $seen.Add($rel)){throw 'Duplicate backup path.'}
   $path=Assert-BackupPath (Join-Path $root $rel)
   if(-not $path.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Backup escaped data root.'}
   $stream=[IO.FileStream]::new($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
   if($stream.Length -gt 67108864){$stream.Dispose();throw 'Snapshot file exceeds bound.'}
   $locks.Add($stream);$paths.Add($rel)
  }
  $dest=New-PrivateBackupDirectory $dest
  $files=@();$total=0L
  for($i=0;$i -lt $locks.Count;$i++){
   $stream=$locks[$i];$total+=$stream.Length;if($total -gt 536870912){throw 'Snapshot exceeds total bound.'}
   $plain=[byte[]]::new([int]$stream.Length);$stream.ReadExactly($plain,0,$plain.Length)
   $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain));$blob=('{0:D4}.dpapi' -f $i)
   [IO.File]::WriteAllBytes((Join-Path $dest $blob),(Protect-MigrationBytes $plain))
   $acl=Get-Acl -LiteralPath (Join-Path $root $paths[$i])
   $sddl=$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Access,Owner,Group')
   $files += [ordered]@{relative=$paths[$i];blob=$blob;sha256=$digest;size=$plain.Length;sddl=$sddl}
   [Array]::Clear($plain,0,$plain.Length)
  }
  $manifest=[ordered]@{schema='kermaria-protected-backup-v1';edition=$Edition;machine=$env:COMPUTERNAME;sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;createdUtc=[DateTime]::UtcNow.ToString('o');files=$files;cngReferences=$CngReferences;privateKeysExported=$false;sourceDataModified=$false}
  $json=[Text.UTF8Encoding]::new($false).GetBytes(($manifest|ConvertTo-Json -Depth 7 -Compress))
  [IO.File]::WriteAllBytes((Join-Path $dest 'manifest.dpapi'),(Protect-MigrationBytes $json))
  [Array]::Clear($json,0,$json.Length)
  [ordered]@{backupDirectory=$dest;files=$files.Count;protectedWith='Windows DPAPI CurrentUser';privateKeysExported=$false;verifiedRestore=$false;sourceDataModified=$false}
 } finally {foreach($stream in $locks){$stream.Dispose()}}
}
function Stop-ForShadowRestoreReservation([string]$Reservation,[string]$Shadow) {
 $manual="Use the original Windows account and machine to verify ownership and ACLs before handling any artifacts. Remove a reservation or preparation only after confirming that it belongs to the stopped restore. Retry from the protected backup to a fresh destination."
 try {
  $null=Assert-BackupPath $Reservation
  # Readers can inspect an abandoned reservation together. The live writer denies read access.
  $probe=[IO.File]::Open($Reservation,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 } catch {
  $cause=$_.Exception.GetBaseException()
  if(($cause.HResult -band 0xffff) -eq 32){
   throw "Shadow restore in progress for '$Shadow'. Reservation '$Reservation' is held open. Wait for it to be released and retry."
  }
  throw "Shadow restore reservation could not be inspected for '$Shadow' at '$Reservation'. $manual"
 }
 try {
  try {
   if($probe.Length -lt 1 -or $probe.Length -gt 16384){throw 'Invalid reservation size.'}
   $sealed=[byte[]]::new([int]$probe.Length)
   $probe.ReadExactly($sealed,0,$sealed.Length)
   $record=[Text.Encoding]::UTF8.GetString((Unprotect-MigrationBytes $sealed))|ConvertFrom-Json
   if($record.schema -cne 'kermaria-shadow-restore-v1' -or
      -not [string]::Equals($record.shadow,$Shadow,[StringComparison]::OrdinalIgnoreCase) -or
      $record.id -isnot [string] -or $record.id -cnotmatch '^[a-f0-9]{32}$'){
    throw 'Reservation does not match the requested destination.'
   }
  } catch {
   throw "Unverified shadow restore reservation for '$Shadow' at '$Reservation'. No preparation can be safely attributed. $manual"
  }
  $prepared=Join-Path ([IO.Path]::GetDirectoryName($Reservation)) ('.kvp-restore-'+$record.id)
  throw "Interrupted shadow restore for '$Shadow'. Reservation '$Reservation' identifies preparation '$prepared', which may contain plaintext. Leave any published destination intact. $manual"
 } finally {
  $probe.Dispose()
 }
}

function Test-ProtectedMigrationRestore {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$BackupDirectory,[Parameter(Mandatory)][string]$ShadowRestoreRoot)
 $ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
 $backup=Assert-BackupPath $BackupDirectory;$shadow=Assert-BackupPath $ShadowRestoreRoot
 if($shadow.StartsWith($backup+'\',[StringComparison]::OrdinalIgnoreCase) -or $backup.StartsWith($shadow+'\',[StringComparison]::OrdinalIgnoreCase) -or $shadow -ieq $backup){throw 'Shadow and backup overlap.'}
 $parent=[IO.Path]::GetDirectoryName($shadow)
 $leaf=[IO.Path]::GetFileName($shadow)
 if($leaf.EndsWith('.') -or $leaf.EndsWith(' ')){throw 'Canonical shadow destination name required.'}
 # Keeping the reservation in the same parent also covers aliases of that parent.
 $destinationKey=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($leaf.ToUpperInvariant())))
 $reservation=Join-Path $parent ('.kvp-shadow-'+$destinationKey+'.dpapi')
 if(Test-Path -LiteralPath $reservation){Stop-ForShadowRestoreReservation $reservation $shadow}
 if(Test-Path -LiteralPath $shadow){throw 'Fresh private directory required.'}
 $current=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $raw=Unprotect-MigrationBytes ([IO.File]::ReadAllBytes((Join-Path $backup 'manifest.dpapi')))
 $manifest=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json
 if($manifest.schema -cne 'kermaria-protected-backup-v1' -or $manifest.machine -cne $env:COMPUTERNAME -or $manifest.sid -cne $current.Value){throw 'Backup machine/SID mismatch.'}
 [IO.Directory]::CreateDirectory($parent)|Out-Null
 $access=[Security.AccessControl.FileSecurity]::new()
 $access.SetAccessRuleProtection($true,$false)
 $access.SetOwner($current)
 foreach($sid in @($current.Value,'S-1-5-18','S-1-5-32-544')){
  $access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
   [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
 }
 try {
  $lease=[IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($reservation),[IO.FileMode]::CreateNew,
   [Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::Delete,4096,[IO.FileOptions]::None,$access)
 } catch {
  if(Test-Path -LiteralPath $reservation){Stop-ForShadowRestoreReservation $reservation $shadow}
  throw
 }
 $releaseReservation=$true
 $staging=$null
 try {
  if(Test-Path -LiteralPath $shadow){throw 'Fresh private directory required.'}

  # Record the exact private staging path before writing any plaintext.
  $id=[Guid]::NewGuid().ToString('N')
  $record=@{schema='kermaria-shadow-restore-v1';shadow=$shadow;id=$id}|ConvertTo-Json -Compress
  $sealed=Protect-MigrationBytes ([Text.Encoding]::UTF8.GetBytes($record))
  $lease.Write($sealed,0,$sealed.Length)
  $lease.Flush($true)
  $releaseReservation=$false
  $staging=New-PrivateBackupDirectory (Join-Path $parent ('.kvp-restore-'+$id))
  $count=0
  foreach($file in $manifest.files){
   $relative=Assert-BackupRelative $file.relative
   if($file.blob -notmatch '^[0-9]{4}\.dpapi$'){throw 'Backup blob path invalid.'}
   $plain=Unprotect-MigrationBytes ([IO.File]::ReadAllBytes((Join-Path $backup $file.blob)))
   if($plain.Length -ne $file.size -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain)) -cne $file.sha256){throw 'Backup content mismatch.'}
   $target=Assert-BackupPath (Join-Path $staging $relative)
   if(-not $target.StartsWith($staging+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Shadow path escaped.'}
   [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))|Out-Null
   [IO.File]::WriteAllBytes($target,$plain);[Array]::Clear($plain,0,$plain.Length)
   $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetSecurityDescriptorSddlForm($file.sddl,[Security.AccessControl.AccessControlSections]'Access,Owner,Group');Set-Acl -LiteralPath $target -AclObject $acl
   if((Get-FileHash -LiteralPath $target).Hash -cne $file.sha256){throw 'Shadow restoration verification failed.'}
   $restored=(Get-Acl -LiteralPath $target).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Access,Owner,Group')
   $expectedDescriptor=[Security.AccessControl.RawSecurityDescriptor]::new([string]$file.sddl)
   $actualDescriptor=[Security.AccessControl.RawSecurityDescriptor]::new($restored)
   $expectedDacl=[byte[]]::new($expectedDescriptor.DiscretionaryAcl.BinaryLength);$expectedDescriptor.DiscretionaryAcl.GetBinaryForm($expectedDacl,0)
   $actualDacl=[byte[]]::new($actualDescriptor.DiscretionaryAcl.BinaryLength);$actualDescriptor.DiscretionaryAcl.GetBinaryForm($actualDacl,0)
   # Windows may set the informational AUTO_INHERITED bit while applying an
   # otherwise identical inherited ACL. Compare every ACE, owner/group and all
   # other control flags, including DACL protection; never ignore permissions.
   $mask=-bnot [int][Security.AccessControl.ControlFlags]::DiscretionaryAclAutoInherited
   if($expectedDescriptor.Owner.Value -cne $actualDescriptor.Owner.Value -or $expectedDescriptor.Group.Value -cne $actualDescriptor.Group.Value -or
    ([int]$expectedDescriptor.ControlFlags -band $mask) -ne ([int]$actualDescriptor.ControlFlags -band $mask) -or
    [Convert]::ToBase64String($expectedDacl) -cne [Convert]::ToBase64String($actualDacl)){throw 'Shadow ACL restoration differs from snapshot.'}
   $count++
  }
  # Publication is one non-overwriting rename on the same volume.
  [IO.Directory]::Move($staging,$shadow)
  $releaseReservation=$true
 } catch {
  if($staging){
   $failure=$_
   try {
    $checked=Assert-BackupPath $staging
    if([IO.Directory]::Exists($checked)){[IO.Directory]::Delete($checked,$true)}
    $releaseReservation=$true
   } catch {
    throw "Shadow restore failed and preparation '$staging' could not be cleaned. Reservation '$reservation' is retained. Restore error: $($failure.Exception.Message) Cleanup error: $($_.Exception.Message)"
   }
  }
  throw
 } finally {
  try {
   # Mark for deletion while the lease is still open, so a contender cannot adopt it.
   if($releaseReservation){[IO.File]::Delete($reservation)}
  } finally {
   $lease.Dispose()
  }
 }
 [ordered]@{scope='SHADOW_RESTORE_ONLY';filesVerified=$count;contentVerified=$true;aclApplied=$true;liveDataOverwritten=$false;antiReplayStateRewound=$false;cngReferences=$manifest.cngReferences.Count;nativeKeyUsabilityVerified=$false;productionGoIssued=$false}
}
