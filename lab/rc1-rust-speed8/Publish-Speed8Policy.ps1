[CmdletBinding()]
param([Parameter(Mandatory)][string]$PolicyPath,[Parameter(Mandatory)][string]$SignaturePath,[Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedBaseSha256)
$ErrorActionPreference='Stop'
$bytes=[IO.File]::ReadAllBytes([IO.Path]::GetFullPath($PolicyPath));$sig=[IO.File]::ReadAllBytes([IO.Path]::GetFullPath($SignaturePath))
if($bytes.Length -gt 12000 -or $sig.Length -ne 64){throw 'POLICY_SIZE_OR_SIGNATURE_INVALID'}
$template={
 $p='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-rust-20261113-a1'
 if((Get-FileHash "$p\policy.json").Hash.ToLowerInvariant() -cne 'BASE_HASH'){throw 'PRESERVE_DIFFERENT_EFFECTIVE_POLICY'}
 $document=[Convert]::FromBase64String('POLICY_BASE64');$signature=[Convert]::FromBase64String('SIGNATURE_BASE64')
 $policy=[Text.Encoding]::UTF8.GetString($document)|ConvertFrom-Json
 if($policy.organization_id -ne 'org-lab' -or !$policy.lab_only -or $policy.revision -ne 2){throw 'LAB_POLICY_SCOPE_REQUIRED'}
 if(Test-Path "$p\policy.before-rev2.json"){throw 'PRESERVE_POLICY_BACKUP'}
 Copy-Item "$p\policy.json" "$p\policy.before-rev2.json";Copy-Item "$p\policy.sig" "$p\policy.before-rev2.sig"
 function DurableWrite($path,[byte[]]$data){$f=[IO.FileStream]::new($path,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough);try{$f.Write($data,0,$data.Length);$f.Flush($true)}finally{$f.Dispose()}}
 DurableWrite "$p\policy.sig" $signature;DurableWrite "$p\policy.json" $document
 [pscustomobject]@{mode='LAB_ONLY';publishedAt=[DateTimeOffset]::UtcNow.ToString('O');revision=$policy.revision;policySha256=(Get-FileHash "$p\policy.json").Hash;signatureSha256=(Get-FileHash "$p\policy.sig").Hash;revokedSubjects=$policy.revoked_subjects;probeState=(Get-ScheduledTask KVP-Speed8-Probe-20261112).State.ToString()}
}
$code=$template.ToString().Replace('BASE_HASH',$ExpectedBaseSha256).Replace('POLICY_BASE64',[Convert]::ToBase64String($bytes)).Replace('SIGNATURE_BASE64',[Convert]::ToBase64String($sig))
& (Join-Path $PSScriptRoot '../speed8-qualification/Invoke-Speed8Guest.ps1') -Role Controller -ScriptBlock ([ScriptBlock]::Create($code))
