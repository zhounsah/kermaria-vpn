param(
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$MsiSha256,
 [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$ExpectedVersion='0.6.1',
 [string]$RunDirectory='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\services-060-20261109'
)
$ErrorActionPreference='Stop'
$before=Get-Content (Join-Path $RunDirectory 'vm-before.json') -Raw|ConvertFrom-Json
if($before.id -ne 'f63fc396-0141-4d39-b064-9f852637a7c1' -or $before.vm -ne 'KVP-V213-CLIENT-CLEAN-20261108'){throw 'Relevé de VM différent'}
$resultPath=Join-Path $RunDirectory 'native-scenario.json'
if(Test-Path $resultPath){throw 'Scénario déjà engagé ; aucune répétition implicite'}
$report=[ordered]@{started=[DateTimeOffset]::UtcNow.ToString('o');success=$false;scenario='migration_cinq_services_ipc_sans_gui_recovery';productionTouched=$false}
$report|ConvertTo-Json|Set-Content $resultPath -Encoding UTF8
$credential=Import-Clixml (Join-Path (Split-Path $RunDirectory) 'mission-v2-13\private\Client.cred.xml')
try {
 $report.native=Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $credential,$before,$MsiSha256,$ExpectedVersion -ScriptBlock {
  param($cred,$baseline,$expectedHash,$version)
  $ErrorActionPreference='Stop'
  $vm=Get-VM -Id $baseline.id
  if($vm.Name -ne $baseline.vm -or -not(Get-VMSnapshot -VM $vm|Where-Object Id -eq ([guid]$baseline.checkpoint))){throw 'VM ou checkpoint différents'}
  Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $expectedHash,$baseline.state.files,$version -ScriptBlock {
   param($expectedHash,$beforeFiles,$version)
   $ErrorActionPreference='Stop'
   if($env:COMPUTERNAME -ne 'KVP-V213-C1' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'E11AA6A5-1CDA-4A87-BFE6-C1A63004D2E3'){throw 'Cible différente'}
   if(-not([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Session de qualification non administrative'}
   $stage='C:\KermariaVPN-Staging\V213\services-060-20261109'
   $msi=Join-Path $stage ('Kermaria-VPN-'+$version+'-native.msi')
   if((Get-FileHash -LiteralPath $msi).Hash -ine $expectedHash){throw 'MSI différent du paquet approuvé'}
   $baselineDns=@(Get-DnsClientServerAddress -AddressFamily IPv4|Select-Object InterfaceIndex,ServerAddresses)
   $baselineRoutes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue|Select-Object InterfaceIndex,NextHop,RouteMetric)
   $p=Start-Process msiexec.exe -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','/L*v',('"'+(Join-Path $stage ('installation-'+$version+'.log'))+'"')) -Wait -PassThru -WindowStyle Hidden
   if($p.ExitCode -ne 0){throw ('Installation MSI '+$p.ExitCode)}
   $names=@('KermariaVpnService','KermariaVpnTunnel','KermariaVpnTrayManager','KermariaVpnUpdater','KermariaVpnPolicy')
   $services=@(Get-CimInstance Win32_Service|Where-Object Name -like 'Kermaria*')
   if($services.Count -ne 5 -or @($services.Name|Where-Object {$_ -notin $names}).Count -ne 0){throw 'Nombre ou noms des services inattendus'}
   foreach($s in $services){if($s.StartName -ne 'LocalSystem' -or ($s.Name -ne 'KermariaVpnUpdater' -and ($s.State -ne 'Running' -or $s.StartMode -ne 'Auto')) -or ($s.Name -eq 'KermariaVpnUpdater' -and ($s.State -ne 'Stopped' -or $s.StartMode -ne 'Manual'))){throw ('État initial incorrect : '+$s.Name)}}
   $recovery=@{}
   foreach($name in $names){$text=(& sc.exe qfailure $name|Out-String);if($LASTEXITCODE -ne 0){throw 'Lecture récupération SCM impossible'};foreach($number in @('86400','10000','30000','60000')){if($text -notmatch ('\b'+$number+'\b')){throw ('Récupération SCM non conforme : '+$name)}};$recovery[$name]=$text}
   $products=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'|Where-Object DisplayName -like 'Kermaria*'|Select-Object DisplayName,DisplayVersion)
   if($products.Count -ne 1 -or $products[0].DisplayName -ne 'Kermaria VPN' -or $products[0].DisplayVersion -ne $version){throw 'Produit Windows unique non confirmé'}
   function Inspect([string]$suffix) {
    $output=Join-Path $stage ('inspect-'+$suffix+'.json');$errorOutput=Join-Path $stage ('inspect-'+$suffix+'.err')
    $probeArguments='/d /s /c ""C:\Program Files\Kermaria VPN\host\Kermaria.ServiceHost.exe" --inspect-client 1>"'+$output+'" 2>"'+$errorOutput+'""'
    $action=New-ScheduledTaskAction -Execute 'C:\Windows\System32\cmd.exe' -Argument $probeArguments
    $taskName='Kermaria-Services060-Inspect'
    $existing=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if($existing){$sid=if($existing.Principal.UserId -like 'S-1-*'){$existing.Principal.UserId}else{([Security.Principal.NTAccount]::new($existing.Principal.UserId)).Translate([Security.Principal.SecurityIdentifier]).Value};if($sid -ne 'S-1-5-18' -or $existing.Actions.Count -ne 1 -or $existing.Actions[0].Execute -ne 'C:\Windows\System32\cmd.exe'){throw 'Tâche de qualification différente'};Set-ScheduledTask -TaskName $taskName -Action $action|Out-Null}
    else {Register-ScheduledTask -TaskName $taskName -Action $action -Principal (New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest) -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 20))|Out-Null}
    Start-ScheduledTask -TaskName $taskName
    for($i=0;$i -lt 40;$i++){Start-Sleep -Milliseconds 500;if((Test-Path $output) -and (Get-Item $output).Length -gt 0){try{$r=Get-Content $output -Raw|ConvertFrom-Json;if($r.Info.ServicesHealth.Services.Count -eq 5){return $r}}catch{}}}
    throw "La sonde du superviseur n'a pas fourni de réponse complète"
   }
   $initial=Inspect 'initial'
   if($initial.State -ne 'Idle' -or $initial.Info.ProductVersion -ne $version -or $initial.Info.ServicesHealth.DataPlaneState -ne 'NotMeasured'){throw 'État IPC initial non confirmé'}
   if(@($initial.Info.ServicesHealth.Services|Where-Object {$_.Name -ne 'KermariaVpnUpdater' -and $_.IpcResponsive -ne $true}).Count -ne 0){throw 'Service IPC indisponible'}
   $policy=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnPolicy'"
   if($policy.State -ne 'Running' -or $policy.ProcessId -le 4 -or $policy.PathName -notlike '*Kermaria.ServiceHost.exe" --role policy'){throw 'Processus de politique différent'}
   $oldPid=$policy.ProcessId;$crashAt=[DateTimeOffset]::UtcNow
   Stop-Process -Id $oldPid -Force
   $restarted=$null
   for($i=0;$i -lt 60;$i++){Start-Sleep -Milliseconds 500;$s=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnPolicy'";if($s.State -eq 'Running' -and $s.ProcessId -gt 4 -and $s.ProcessId -ne $oldPid){$restarted=$s;break}}
   if($null -eq $restarted){throw 'Récupération du processus non observée'}
   $recovered=Inspect 'recovered'
   if($recovered.State -ne 'Idle' -or @($recovered.Info.ServicesHealth.Services|Where-Object {$_.Name -ne 'KermariaVpnUpdater' -and $_.IpcResponsive -ne $true}).Count -ne 0){throw 'IPC non rétabli après récupération'}
   $changed=@(foreach($f in $beforeFiles){if(-not(Test-Path -LiteralPath $f.path) -or (Get-FileHash -LiteralPath $f.path).Hash -ine $f.sha256){$f.path}})
   if($changed.Count -ne 0){throw 'Un fichier de configuration ou journal existant a changé'}
   $dns=@(Get-DnsClientServerAddress -AddressFamily IPv4|Select-Object InterfaceIndex,ServerAddresses)
   $routes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue|Select-Object InterfaceIndex,NextHop,RouteMetric)
   if(($baselineDns|ConvertTo-Json -Depth 4 -Compress) -cne ($dns|ConvertTo-Json -Depth 4 -Compress) -or ($baselineRoutes|ConvertTo-Json -Compress) -cne ($routes|ConvertTo-Json -Compress)){throw 'État réseau physique modifié'}
   @{success=$true;computer=$env:COMPUTERNAME;msiExitCode=$p.ExitCode;msiSha256=$expectedHash;products=$products;services=@($services|Select-Object Name,State,StartMode,PathName);scmRecovery=$recovery;initial=$initial;recovered=$recovered;recovery=@{oldPid=$oldPid;newPid=$restarted.ProcessId;crashAt=$crashAt.ToString('o');observedAt=[DateTimeOffset]::UtcNow.ToString('o')};preservedFiles=$beforeFiles.Count;guiRequired=$false;nativeVpnConnectionTested=$false;physicalDnsAndDefaultRouteUnchanged=$true}
  }
 }
 $report.success=$report.native.success -eq $true
}catch{$report.error=$_.Exception.Message;$report.stack=$_.ScriptStackTrace}
finally{$report.finished=[DateTimeOffset]::UtcNow.ToString('o');$report|ConvertTo-Json -Depth 16|Set-Content $resultPath -Encoding UTF8}
if(-not $report.success){throw ('Scénario de services incomplet : '+$report.error)}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBKm9AevlNPs1fZ
# vFEE+iI8unn9fqbvwfwb0EKxllzdCaCCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
# GowKlGPOAAAAAAR7MA0GCSqGSIb3DQEBCwUAME0xEzARBgoJkiaJk/IsZAEZFgNi
# emgxFDASBgoJkiaJk/IsZAEZFgRob21lMSAwHgYDVQQDExdob21lLUtFUk1BUklB
# LVNSVi0wMy1DQTAeFw0yNjExMDMxODE2MjFaFw0yNzExMDMxODE2MjFaMIGLMRMw
# EQYKCZImiZPyLGQBGRYDYnpoMRQwEgYKCZImiZPyLGQBGRYEaG9tZTEQMA4GA1UE
# CxMHS29Yb0FkbTEVMBMGA1UECxMMVXRpbGlzYXRldXJzMQ8wDQYDVQQLEwZNYWlz
# b24xETAPBgNVBAsTCEtlcm1hcmlhMREwDwYDVQQDEwh6aG91bnNhaDCCASIwDQYJ
# KoZIhvcNAQEBBQADggEPADCCAQoCggEBAMjrgztyurt3ceFtzwgEXEMyg8mvl286
# g2pe0amSw4oC0ZGxvsvso3lB2TohafOSmFuPUyhJ4rNg6NK78sxEouJEzEuBGZBJ
# 0tMdAtLUJ1QLSAAZFcWOThfAd7s4mlPB8De9O7Qw3LrLYRHZtqiruKP9z6VKO9Ch
# pDZF5iNX17Rpo6ZWc4GAlA4QVcae/tzSoeMq8QbrsJ0FD6N1AdtYPSyWxSSbdaj9
# //QtfNroci+UEt+vRk4IQot/v8/VhPGe9k8zA5tHVxuNdYVHxRpNyf0NPYr1aGu7
# JCf6lPUcw5pIsRDz9mf0cYgK5J5Hz0++g781Nd09mExod4o26L8rjY0CAwEAAaOC
# AuowggLmMD0GCSsGAQQBgjcVBwQwMC4GJisGAQQBgjcVCIbv6AaFjs4dgdWdFoG/
# 4nKEn+oIN4HK9VmB9qNKAgFkAgEEMBMGA1UdJQQMMAoGCCsGAQUFBwMDMA4GA1Ud
# DwEB/wQEAwIHgDAbBgkrBgEEAYI3FQoEDjAMMAoGCCsGAQUFBwMDMB0GA1UdDgQW
# BBRzRnSv1uDaOqCXIZe9sNXVxLBMtTAfBgNVHSMEGDAWgBT+Ycs6hD4uRur6CfNa
# uyzuI2VCGjCB2gYDVR0fBIHSMIHPMIHMoIHJoIHGhoHDbGRhcDovLy9DTj1ob21l
# LUtFUk1BUklBLVNSVi0wMy1DQSxDTj1LRVJNQVJJQS1TUlYtMjIsQ049Q0RQLENO
# PVB1YmxpYyUyMEtleSUyMFNlcnZpY2VzLENOPVNlcnZpY2VzLENOPUNvbmZpZ3Vy
# YXRpb24sREM9aG9tZSxEQz1iemg/Y2VydGlmaWNhdGVSZXZvY2F0aW9uTGlzdD9i
# YXNlP29iamVjdENsYXNzPWNSTERpc3RyaWJ1dGlvblBvaW50MIHGBggrBgEFBQcB
# AQSBuTCBtjCBswYIKwYBBQUHMAKGgaZsZGFwOi8vL0NOPWhvbWUtS0VSTUFSSUEt
# U1JWLTAzLUNBLENOPUFJQSxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1T
# ZXJ2aWNlcyxDTj1Db25maWd1cmF0aW9uLERDPWhvbWUsREM9YnpoP2NBQ2VydGlm
# aWNhdGU/YmFzZT9vYmplY3RDbGFzcz1jZXJ0aWZpY2F0aW9uQXV0aG9yaXR5MCwG
# A1UdEQQlMCOgIQYKKwYBBAGCNxQCA6ATDBF6aG91bnNhaEBob21lLmJ6aDBPBgkr
# BgEEAYI3GQIEQjBAoD4GCisGAQQBgjcZAgGgMAQuUy0xLTUtMjEtMTIyMjA2MDQz
# My0zNzc3NzM3OTEwLTI5MDI4Njg1NDktMTExOTANBgkqhkiG9w0BAQsFAAOCAQEA
# R0m1EyUlUVGzcXq3e7zy+uR7w4c/c5UUopkLSVIWaFkluoxpVRr1C68Xk7mUcDSJ
# N8AR/vGWO9/HZji+Ms8yViLLWP06iPQIR+zmJZxdvRU3ps9qVrdyIgtNTe9xjy2u
# q8p2b1OtkNOHwv7bZLEidkNLJ+vb4igg5QuiOxe0KXRTNCj1bbeLqd1SgL5INDkx
# /YJx2KeKjuVd0lmx+lm9ewegrfjl7erwuYziBkPrNZvHqilFyov7RAt4Pkd8iaxt
# NtEU/fsFYkirYGJVMjP3KOZzSWamMTSARl06sBCMfnS1wn2eviDvFYhJ+kTmq2bU
# sBuvIB+L1yV7aQ7quT7jfTGCAhYwggISAgEBMGQwTTETMBEGCgmSJomT8ixkARkW
# A2J6aDEUMBIGCgmSJomT8ixkARkWBGhvbWUxIDAeBgNVBAMTF2hvbWUtS0VSTUFS
# SUEtU1JWLTAzLUNBAhM2AAAEe8VcGowKlGPOAAAAAAR7MA0GCWCGSAFlAwQCAQUA
# oIGEMBgGCisGAQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZIhvcNAQkDMQwGCisG
# AQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcN
# AQkEMSIEILPR+rK3subFhBnKUdeCc0jhYcv681rDU+zAy3mpo8LyMA0GCSqGSIb3
# DQEBAQUABIIBABAxYOtwGGqtRqliXge73KVflZYlQFotQj9SHymnpZJt7h9vFvLz
# AnM8XqyCxmragciG3mJaSzMAqopIKv6w0ltTqlLFpGxPlPy2E49ZAQMlar8Kb8p1
# W+vsen7HNCvztnGwoPwCQXzsV7vGFkvJFFm/YvYV8exJrnO2h6Bod0+OwyKT74ZJ
# 6zpBm7N2je6NxhtjVO9hQvx33EzuG3NRPZyF97os2cQmC859ogT16HXSEu5Ho3+k
# tEryF7yCjXSauPRiXD7c9QBP+RslhnmZWrtU2xamWYwUhA2okWDj1u6kIlXTkzWJ
# sDGH9PxroEUoJYbiZycx9UY4+fzZt0UbKKE=
# SIG # End signature block
