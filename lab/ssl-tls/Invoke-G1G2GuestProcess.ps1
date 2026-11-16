[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Controller','Client')][string]$Role,
      [Parameter(Mandatory)][ValidateSet('engine','crl','tunnel','serve-probes','probe')][string]$Kind,
      [Parameter(Mandatory)][string]$GuestBridge,
      [Parameter(Mandatory)][string]$CampaignRoot,
      [ValidatePattern('^KVP-[A-Za-z0-9-]+$')][string]$TaskPrefix='KVP-G1G2-20261115')
$ErrorActionPreference='Stop'
if($CampaignRoot -notmatch '^C:\\LAB_ONLY\\[A-Za-z0-9-]+$'){throw 'EXPLICIT_LAB_ROOT_REQUIRED'}
$code={
    $ErrorActionPreference='Stop'
    $root='CAMPAIGN_ROOT';$kind='PROCESS_KIND';$dir="$root\payload\fixture"
    $role=if($env:COMPUTERNAME -eq 'KVP-MCTRL-LAB'){'a'}elseif($env:COMPUTERNAME -eq 'KVP-SPEED8-CLI'){'b'}else{throw 'ISOLATED_LAB_GUEST_REQUIRED'}
    if($kind -in @('engine','crl') -and $role -ne 'a'){throw 'CONTROLLER_ONLY'}
    $name="TASK_PREFIX-$kind-$role"
    if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'PRESERVE_EXISTING_TASK'}
    $exe="$root\payload\native\Kermaria.NativeLab.exe"
    $arguments="$kind $dir\config-$role.json"
    if($kind -eq 'engine'){$exe="$root\payload\g1_g2_native.exe";$arguments="--independent-lab-fixture $dir KVP-MCTRL-LAB 18089 1800"}
    if($kind -eq 'crl'){$exe="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe";$arguments="-NoProfile -NonInteractive -File $root\payload\Serve-G1G2FixtureCrl.ps1 -Directory $dir -Address 10.203.0.1 -Port 18088"}
    $wrapper=@'
$ErrorActionPreference='Stop'
$root='ROOT_VALUE';$kind='KIND_VALUE';$role='ROLE_VALUE'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM_REQUIRED'}
$exe='EXE_VALUE';$arguments='ARGS_VALUE'
$process=Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory "$root\payload" -WindowStyle Hidden -PassThru -RedirectStandardOutput "$root\$kind-$role.out.jsonl" -RedirectStandardError "$root\$kind-$role.err.txt"
$null=$process.Handle
[pscustomobject]@{pid=$process.Id;startedUtc=$process.StartTime.ToUniversalTime().ToString('o');exe=$exe;sha256=(Get-FileHash $exe).Hash}|ConvertTo-Json|Set-Content "$root\$kind-$role.process.json" -Encoding UTF8
$process.WaitForExit()
$process.ExitCode|Set-Content "$root\$kind-$role.exit.txt"
'@
    $wrapper=$wrapper.Replace('ROOT_VALUE',$root).Replace('KIND_VALUE',$kind).Replace('ROLE_VALUE',$role).Replace('EXE_VALUE',$exe).Replace('ARGS_VALUE',$arguments)
    $file="$root\run-$kind-$role.ps1"
    [IO.File]::WriteAllText($file,$wrapper,[Text.UTF8Encoding]::new($false))
    $action=New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -NonInteractive -File $file"
    Register-ScheduledTask -TaskName $name -Action $action -Principal (New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest)|Out-Null
    Start-ScheduledTask -TaskName $name
    [pscustomobject]@{machine=$env:COMPUTERNAME;task=$name;kind=$kind;utc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json
}
$text=$code.ToString().Replace('CAMPAIGN_ROOT',$CampaignRoot).Replace('PROCESS_KIND',$Kind).Replace('TASK_PREFIX',$TaskPrefix)
& $GuestBridge -Role $Role -ScriptBlock ([scriptblock]::Create($text))
