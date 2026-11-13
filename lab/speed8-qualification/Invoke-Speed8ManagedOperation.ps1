[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Inspect','Publish','Apply','Connect','Disconnect')][string]$Action,
      [string]$Documents='C:\LAB_ONLY\speed8-tunnel-20261112\config-v2')
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KVP-MCTRL-LAB' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'28a326a2-2bb1-4480-899e-71825c2b9405'){throw 'CONTROLLER_VM_REQUIRED'}
$service=Get-Content C:/ProgramData/KermariaVPN/DEV/ControlApi/service.json -Raw|ConvertFrom-Json
$headers=@{Authorization='Bearer '+$service.adminToken}
$url='http://127.0.0.1:5088/api/v1/managed-adapters/KVP-SPEED8-CLI'
$state=Invoke-RestMethod -Uri $url -Headers $headers -TimeoutSec 10
if($Action -eq 'Inspect'){return $state}
if($state.snapshot.scope.machineId -ne 'KVP-SPEED8-CLI' -or $state.snapshot.scope.enrollmentId -ne '9f2c53e7-20cf-4845-8f8a-1e7a9fb5e837'){throw 'ENROLLMENT_MISMATCH'}
if($Action -eq 'Publish'){
    if($state.snapshot.desired -and $state.snapshot.desired.revision -ne 1){throw 'PRESERVE_OTHER_CONFIGURATION'}
    return Invoke-RestMethod -Uri ($url+'/configuration') -Headers $headers -Method Put -ContentType application/json -Body ([IO.File]::ReadAllBytes((Join-Path $Documents 'desired.json'))) -TimeoutSec 10
}
if(!$state.snapshot.desired -or $state.snapshot.desired.revision -ne 1){throw 'DESIRED_REVISION_MISSING'}
if($Action -ne 'Apply' -and $state.snapshot.applied.revision -ne 1){throw 'CONFIGURATION_NOT_CONFIRMED_APPLIED'}
$id=[guid]::NewGuid().ToString('D')
$scope=[ordered]@{organization_id='org-lab';machine_id='KVP-SPEED8-CLI';enrollment_id='9f2c53e7-20cf-4845-8f8a-1e7a9fb5e837'}
$target=if($Action -ne 'Apply'){[ordered]@{adapter_id='88111111-1111-4111-8111-111111111111';adapter_generation=1;profile_id='88222222-2222-4222-8222-222222222222'}}else{$null}
$session=$null
if($Action -eq 'Disconnect'){
    $sessions=@($state.snapshot.lastObservation.sessions|Where-Object {$_.target.adapterId -eq $target.adapter_id})
    if($sessions.Count -ne 1){throw 'CURRENT_SESSION_MISSING_OR_AMBIGUOUS'}
    $session=$sessions[0].id
}
$kind=if($Action -eq 'Apply'){'apply_configuration'}else{$Action.ToLowerInvariant()}
$op=[ordered]@{version=1;scope=$scope;id=$id;configuration_revision=1;kind=$kind;target=$target;expected_session_id=$session;disconnect_before_apply=$false;expires_at=[DateTimeOffset]::UtcNow.AddMinutes(10).ToString('O')}
$body=$op|ConvertTo-Json -Depth 8 -Compress
[IO.File]::WriteAllText((Join-Path $Documents ('operation-'+$id+'.json')),$body,[Text.UTF8Encoding]::new($false))
$headers['Idempotency-Key']=$id
Invoke-RestMethod -Uri ($url+'/operations') -Headers $headers -Method Post -ContentType application/json -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 10
