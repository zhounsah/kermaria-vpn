param([ValidateSet('Stage','Status','Permit','Kill','Inspect','Purge','Ping','Update','Artifacts','CleanupTasks')][string]$Action='Status')
$ErrorActionPreference='Stop'
$root='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\client-protocols-20261110\source'
$secret=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\client-protocols-20261110\lab-runtime\windows-admin.secret'
$credential=[pscredential]::new('.\Administrateur',(ConvertTo-SecureString ([IO.File]::ReadAllText($secret).Trim()) -AsPlainText -Force))
$session=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
 if($Action -eq 'Stage'){
  $publish=Join-Path $root 'windows\server\Kermaria.NativeGateway.Policy.Tests\bin\Release\net10.0-windows\win-x64\publish'
  $zip=Join-Path $root 'windows\server\Kermaria.NativeGateway.Policy.Tests\bin\wfp-proof.zip'
  Compress-Archive -Path (Join-Path $publish '*') -DestinationPath $zip -Force
  Copy-Item -LiteralPath $zip -Destination 'F:\KermariaVPN\LAB-NativeWinGateway-20261110\wfp-proof.zip' -ToSession $session
 }
 if($Action -eq 'Update'){
  Copy-Item -LiteralPath (Join-Path $root 'windows\server\Kermaria.NativeGateway.Policy.Tests\bin\Release\net10.0-windows\win-x64\publish\Kermaria.NativeGateway.Policy.dll') -Destination 'F:\KermariaVPN\LAB-NativeWinGateway-20261110\wfp-policy-update.dll' -ToSession $session
  Copy-Item -LiteralPath (Join-Path $root 'windows\server\Kermaria.NativeGateway.Policy.Tests\bin\Release\net10.0-windows\win-x64\publish\Kermaria.NativeGateway.Policy.Tests.dll') -Destination 'F:\KermariaVPN\LAB-NativeWinGateway-20261110\wfp-tests-update.dll' -ToSession $session
 }
 Invoke-Command -Session $session -ArgumentList $credential,$Action -ScriptBlock {
  param($credential,$action)
  $ErrorActionPreference='Stop'
  if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne '4C4C4544-004C-4E10-8053-B7C04F563333'){throw 'Identité hôte refusée'}
  $vm=Get-VM -Id '453abdbd-cfe2-4d26-8db5-ba168b248606'
  if($vm.Name -cne 'KVP-NATIVE-WIN-GW-20261110' -or $vm.State -ne 'Running' -or (Get-VMNetworkAdapter -VM $vm).SwitchId -ne [guid]'610823e6-33aa-49dd-9772-bb9251439b64' -or (Get-VMSwitch -Id '610823e6-33aa-49dd-9772-bb9251439b64').SwitchType -ne 'Private'){throw 'Périmètre VM refusé'}
  if($action -eq 'Ping'){
   Invoke-Command -VMId 'd65dce9c-1f70-4285-b57d-f2cbeb847b72' -Credential $credential -ScriptBlock {
    if($env:COMPUTERNAME -cne 'KVP-SPEED8-CLI' -or (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne 'AD8B4D49-9FC3-420A-885F-636D2980675C'){throw 'Client refusé'}
    foreach($address in @('10.254.86.1','10.254.86.3')) { $output=& ping.exe -n 2 -w 1000 $address; [pscustomobject]@{address=$address;exit=$LASTEXITCODE;output=($output -join "`n");utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Compress }
   }
   return
  }
  $guest=New-PSSession -VMId $vm.Id -Credential $credential
  try {
   Invoke-Command -Session $guest -ScriptBlock {
    if($env:COMPUTERNAME -cne 'KVP-WIN-GW' -or (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne '2D11909A-9584-46B7-9903-40EC3DC5BB72'){throw 'Identité invitée refusée'}
   }
   if($action -eq 'Stage'){Copy-Item -LiteralPath 'F:\KermariaVPN\LAB-NativeWinGateway-20261110\wfp-proof.zip' -Destination 'C:\LAB_ONLY\wfp-proof.zip' -ToSession $guest}
   if($action -eq 'Update'){Copy-Item -LiteralPath 'F:\KermariaVPN\LAB-NativeWinGateway-20261110\wfp-policy-update.dll' -Destination 'C:\LAB_ONLY\wfp-policy-app\Kermaria.NativeGateway.Policy.dll' -ToSession $guest; Copy-Item -LiteralPath 'F:\KermariaVPN\LAB-NativeWinGateway-20261110\wfp-tests-update.dll' -Destination 'C:\LAB_ONLY\wfp-policy-app\Kermaria.NativeGateway.Policy.Tests.dll' -ToSession $guest}
   Invoke-Command -Session $guest -ArgumentList $action -ScriptBlock {
    param($action)
    $ErrorActionPreference='Stop'
    $dir='C:\LAB_ONLY\wfp-policy-20261110'; $exe='C:\LAB_ONLY\wfp-policy-app\Kermaria.NativeGateway.Policy.Tests.exe'; $config=Join-Path $dir 'config.json'
    if($action -eq 'Artifacts'){
     Get-FileHash 'C:\LAB_ONLY\wfp-policy-app\Kermaria.NativeGateway.Policy.dll','C:\LAB_ONLY\wfp-policy-app\Kermaria.NativeGateway.Policy.Tests.dll' | Select-Object Algorithm,Hash,Path | ConvertTo-Json -Compress
     return
    }
    if($action -eq 'CleanupTasks'){
     $purged=Get-Content -LiteralPath (Join-Path $dir 'purge-observed.json') -Raw|ConvertFrom-Json
     if($purged.ProviderPresent -or $purged.SublayerPresent -or @($purged.Filters|Where-Object Present).Count){throw 'Purge non prouvée'}
     if(Get-Process -Name 'Kermaria.NativeGateway.Policy.Tests' -ErrorAction SilentlyContinue | Where-Object {$_.Path -ceq $exe}){throw 'Processus WFP encore actif'}
     foreach($name in @('KVP-WFP-PROOF-20261110','KVP-WFP-INSPECT-20261110')){
      $task=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
      if($task){if($task.State -eq 'Running'){throw 'Tâche encore active'};Unregister-ScheduledTask -TaskName $name -Confirm:$false}
     }
     [pscustomobject]@{RemainingOwnTasks=@(Get-ScheduledTask -TaskName 'KVP-WFP-PROOF-20261110','KVP-WFP-INSPECT-20261110' -ErrorAction SilentlyContinue).Count;Utc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress
     return
    }
    if($action -eq 'Update'){
     $purged=Get-Content -LiteralPath (Join-Path $dir 'purge-observed.json') -Raw|ConvertFrom-Json
     if($purged.ProviderPresent -or $purged.SublayerPresent -or @($purged.Filters|Where-Object Present).Count){throw 'Purge non prouvée'}
     $archive=$dir+'-failed-'+[DateTime]::UtcNow.ToString('HHmmss')
     if([IO.Path]::GetFullPath($archive).StartsWith('C:\LAB_ONLY\wfp-policy-') -ne $true){throw 'Archive hors scope'}
     Move-Item -LiteralPath $dir -Destination $archive
     New-Item -ItemType Directory -Path $dir|Out-Null
     Copy-Item -LiteralPath (Join-Path $archive 'config.json'),(Join-Path $archive 'run.ps1') -Destination $dir
     Start-ScheduledTask -TaskName 'KVP-WFP-PROOF-20261110'
    }
    if($action -eq 'Stage'){
     if(Test-Path -LiteralPath $dir){throw 'Campagne existe déjà'}
     $adapter=Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq [guid]'a27d73da-42b3-404d-9b4e-57e6d89f0a06' }
     if(-not $adapter -or $adapter.ifIndex -ne 28 -or -not(Get-NetIPAddress -InterfaceIndex 28 -IPAddress '10.254.86.1' -ErrorAction SilentlyContinue)){throw 'Session WG observée absente'}
     Expand-Archive -LiteralPath 'C:\LAB_ONLY\wfp-proof.zip' -DestinationPath 'C:\LAB_ONLY\wfp-policy-app'
     New-Item -ItemType Directory -Path $dir | Out-Null
     $c=@{Mode='LAB_ONLY';MachineName='KVP-WIN-GW';Pools=@('10.254.86.0/24');Legacy=@('10.244.25.0/30');Client='10.254.86.2/32';Allowed=@('192.168.77.0/24');ControlAddress='10.254.86.1/32';ControlPort=443;InterfaceLuid=[uint64]14918723521478656;PrincipalCertificateSha256=('A'*64)}
     [IO.File]::WriteAllText($config,($c|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
     $runner=@'
& 'C:\LAB_ONLY\wfp-policy-app\Kermaria.NativeGateway.Policy.Tests.exe' --wfp-guest 'C:\LAB_ONLY\wfp-policy-20261110\config.json' 'C:\LAB_ONLY\wfp-policy-20261110' 1> 'C:\LAB_ONLY\wfp-policy-20261110\stdout.txt' 2> 'C:\LAB_ONLY\wfp-policy-20261110\stderr.txt'
[IO.File]::WriteAllText('C:\LAB_ONLY\wfp-policy-20261110\exit.txt',[string]$LASTEXITCODE)
'@
     [IO.File]::WriteAllText((Join-Path $dir 'run.ps1'),$runner,[Text.UTF8Encoding]::new($false))
     $taskAction=New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument '-NoProfile -NonInteractive -File C:\LAB_ONLY\wfp-policy-20261110\run.ps1'
     $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
     Register-ScheduledTask -TaskName 'KVP-WFP-PROOF-20261110' -Action $taskAction -Principal $principal | Out-Null
     Start-ScheduledTask -TaskName 'KVP-WFP-PROOF-20261110'
     'WFP proof scheduled'
    } elseif($action -eq 'Permit'){[IO.File]::WriteAllText((Join-Path $dir 'permit.signal'),'LAB_ONLY')} elseif($action -eq 'Kill'){
     $processes=@(Get-CimInstance Win32_Process | Where-Object {$_.ExecutablePath -ceq $exe -and $_.CommandLine -like '*--wfp-guest*'})
     if($processes.Count -ne 1){throw 'Un seul détenteur exact attendu'}
     Stop-Process -Id $processes[0].ProcessId -Force
     [pscustomobject]@{killedPid=$processes[0].ProcessId;utc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress
    } elseif($action -eq 'Inspect' -or $action -eq 'Purge'){
     $mode=if($action -eq 'Purge'){'--wfp-purge'}else{'--wfp-inspect'}
     $taskAction=New-ScheduledTaskAction -Execute $exe -Argument "$mode $config $dir"
     $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
     Register-ScheduledTask -TaskName 'KVP-WFP-INSPECT-20261110' -Action $taskAction -Principal $principal -Force | Out-Null
     Start-ScheduledTask -TaskName 'KVP-WFP-INSPECT-20261110'
    }
    foreach($file in Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Extension -in '.json','.txt' }) { try{$fileText=[IO.File]::ReadAllText($file.FullName)}catch{$fileText="[fichier actif verrouillé]"}; [pscustomobject]@{file=$file.Name;text=$fileText}|ConvertTo-Json -Compress -Depth 10 }
   }
  } finally {Remove-PSSession $guest}
 }
} finally {Remove-PSSession $session}





