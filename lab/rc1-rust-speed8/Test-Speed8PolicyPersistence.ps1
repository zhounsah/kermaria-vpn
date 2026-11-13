[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$guest=Join-Path $PSScriptRoot '../speed8-qualification/Invoke-Speed8Guest.ps1'
& $guest -Role Controller -ScriptBlock {
 $p='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-rust-20261113-a1'
 $id=[int](Get-Content "$p\engine.pid");$process=Get-Process -Id $id -ErrorAction Stop
 if($process.Path -cne "$p\kvp-server-lab.exe"){throw 'ENGINE_OWNER_MISMATCH'}
 Copy-Item "$p\engine-error.jsonl" "$p\engine-revocation-complete.jsonl"
 [IO.File]::WriteAllBytes("$p\shutdown.request",[byte[]]@(1))
 for($i=0;$i -lt 60;$i++){if(!(Get-Process -Id $id -ErrorAction SilentlyContinue)){break};Start-Sleep -Milliseconds 200}
 if(Get-Process -Id $id -ErrorAction SilentlyContinue){throw 'COOPERATIVE_SHUTDOWN_TIMEOUT'}
 if(Test-Path "$p\policy.revoked.saved.json"){throw 'PRESERVE_SAVED_POLICY'}
 Copy-Item "$p\policy.json" "$p\policy.revoked.saved.json";Copy-Item "$p\policy.sig" "$p\policy.revoked.saved.sig"
 $journalHash=(Get-FileHash "$p\policy-state").Hash
 Copy-Item "$p\policy.before-rev2.sig" "$p\policy.sig" -Force;Copy-Item "$p\policy.before-rev2.json" "$p\policy.json" -Force
 Start-ScheduledTask KVP-RC1-Rust-20261113
 Start-Sleep -Seconds 3
 if(Get-Process kvp-server-lab -ErrorAction SilentlyContinue){throw 'OLD_POLICY_UNEXPECTEDLY_RUNNING'}
 $udpAfterRefusal=@(Get-NetUDPEndpoint -LocalAddress 198.18.10.1 -LocalPort 4438 -ErrorAction SilentlyContinue).Count
 $refused=@(Get-Content "$p\engine-error.jsonl" -Encoding utf8)
 $unchanged=((Get-FileHash "$p\policy-state").Hash -ceq $journalHash)
 Copy-Item "$p\engine-error.jsonl" "$p\engine-old-policy-refused.jsonl"
 Copy-Item "$p\policy.revoked.saved.sig" "$p\policy.sig" -Force;Copy-Item "$p\policy.revoked.saved.json" "$p\policy.json" -Force
 Start-ScheduledTask KVP-RC1-Rust-20261113
 [pscustomobject]@{mode='LAB_ONLY';oldPolicyRefusal=$refused;antiReplayJournalUnchanged=$unchanged;journalSha256=$journalHash;restoredPolicySha256=(Get-FileHash "$p\policy.json").Hash;remainingUdpAfterRefusal=$udpAfterRefusal}
}
