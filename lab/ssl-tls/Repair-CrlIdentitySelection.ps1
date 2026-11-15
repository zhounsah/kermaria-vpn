[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$project='C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
$out=[IO.Path]::GetFullPath($EvidenceDirectory)
if(!$out.StartsWith($project+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'EVIDENCE_OUTSIDE_PROJECT'}
$old=@'
 $certs=@(Get-ChildItem Cert:\LocalMachine\My |Where-Object {$_.Subject -eq $subject -and $_.Issuer -like '*home-KERMARIA-SRV-03-CA*'})
'@
$source=Get-Content (Join-Path $PSScriptRoot '../speed8-qualification/Sync-Speed8SignedCrl.ps1') -Raw
$start=$source.IndexOf(' # Renewal deliberately')
$end=$source.IndexOf(' if($certs.Count', $start)
if($start -lt 0 -or $end -lt 0){throw 'SOURCE_PATCH_NOT_FOUND'}
$replacement=$source.Substring($start,$end-$start).TrimEnd("`r","`n")
$old64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($old.TrimEnd("`r","`n")))
$new64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($replacement))
foreach($role in @('Controller','Client')){
    $recipe={
        $file='C:\LAB_ONLY\speed8-tunnel-20261112\Sync-Speed8SignedCrl.ps1'
        $backup='C:\LAB_ONLY\certs90-g0-g8-20261114\crl-script-before.ps1'
        if(Test-Path $backup){throw 'PRESERVE_PRIOR_CRL_SCRIPT_BACKUP'}
        $old=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('OLD_BASE64'))
        $new=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('NEW_BASE64'))
        $current=[IO.File]::ReadAllText($file)
        if(([regex]::Matches($current,[regex]::Escape($old))).Count -ne 1){throw 'PRESERVE_DIFFERENT_VALIDATOR'}
        $before=(Get-FileHash $file).Hash
        Copy-Item -LiteralPath $file -Destination $backup
        [IO.File]::WriteAllText($file,$current.Replace($old,$new),[Text.UTF8Encoding]::new($false))
        $started=[DateTimeOffset]::UtcNow
        Start-ScheduledTask 'KVP-LAB-SignedCRL-Validate-20261111'
        $statusFile='C:\ProgramData\KermariaVPN\LAB-MTLS-20261111\crl-sync-state\last-status.json'
        $deadline=$started.AddSeconds(25)
        do {
            Start-Sleep -Milliseconds 500
            $status=Get-Content $statusFile -Raw|ConvertFrom-Json
        }while([DateTimeOffset]::Parse($status.stampUtc) -lt $started -and [DateTimeOffset]::UtcNow -lt $deadline)
        [pscustomobject]@{mode='LAB_ONLY';computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');beforeSha256=$before;afterSha256=(Get-FileHash $file).Hash;backup=$backup;status=$status;caOrTemplatesChanged=$false}|ConvertTo-Json -Depth 6
        if([DateTimeOffset]::Parse($status.stampUtc) -lt $started -or $status.state -ne 'ok'){throw 'CRL_SYNC_NOT_RECOVERED'}
    }
    $body=$recipe.ToString().Replace('OLD_BASE64',$old64).Replace('NEW_BASE64',$new64)
    $json=& (Join-Path $project '.codex/qualification/managed-adapters-chat-20261111/Invoke-KVP-LabGuest.ps1') -Role $role -ScriptBlock ([scriptblock]::Create($body))
    $null=$json|ConvertFrom-Json
    New-Item -ItemType Directory -Force $out|Out-Null
    [IO.File]::WriteAllText((Join-Path $out ($role.ToLowerInvariant()+'-crl-repair.json')),[string]$json+"`n",[Text.UTF8Encoding]::new($false))
    Write-Output "$role CRL validator repaired"
}
