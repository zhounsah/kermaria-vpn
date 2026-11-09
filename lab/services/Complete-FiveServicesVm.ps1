param([string]$RunDirectory='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\services-060-20261109')
$ErrorActionPreference='Stop'
$baseline=Get-Content (Join-Path $RunDirectory 'vm-before.json') -Raw|ConvertFrom-Json
$read=Get-Content (Join-Path $RunDirectory 'native-post-install-read.json') -Raw|ConvertFrom-Json
if($baseline.id -ne 'f63fc396-0141-4d39-b064-9f852637a7c1' -or $read.task.sid -ne 'S-1-5-18' -or @($read.events|Where-Object Id -eq 7031).Count -ne 1){throw 'Preuves de reprise différentes'}
$resultPath=Join-Path $RunDirectory 'native-completed.json'
if(Test-Path $resultPath){throw 'Vérification déjà finalisée'}
$credential=Import-Clixml (Join-Path (Split-Path $RunDirectory) 'mission-v2-13\private\Client.cred.xml')
$report=[ordered]@{started=[DateTimeOffset]::UtcNow.ToString('o');success=$false;scope='finalisation_du_meme_scenario_sans_reinstallation_ni_nouvelle_panne';productionTouched=$false}
try {
 $report.native=Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $credential,$baseline,$read.events -ScriptBlock {
  param($cred,$baseline,$events)
  $vm=Get-VM -Id $baseline.id;if($vm.Name -ne 'KVP-V213-CLIENT-CLEAN-20261108'){throw 'VM différente'}
  Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $baseline.state.files,$events -ScriptBlock {
   param($beforeFiles,$events)
   $ErrorActionPreference='Stop'
   if($env:COMPUTERNAME -ne 'KVP-V213-C1' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'E11AA6A5-1CDA-4A87-BFE6-C1A63004D2E3'){throw 'Invité différent'}
   $stage='C:\KermariaVPN-Staging\V213\services-060-20261109'
   $log=Get-Content (Join-Path $stage 'installation-0.6.1.log') -Raw
   if($log -notmatch 'MainEngineThread is returning 0'){throw 'Succès MSI non confirmé par son journal natif'}
   $initial=Get-Content (Join-Path $stage 'inspect-initial.json') -Raw|ConvertFrom-Json
   if($initial.Info.ProductVersion -ne '0.6.1' -or $initial.State -ne 'Idle'){throw 'État initial différent'}
   $taskName='Kermaria-Services060-Inspect';$task=Get-ScheduledTask -TaskName $taskName
   $sid=if($task.Principal.UserId -like 'S-1-*'){$task.Principal.UserId}else{([Security.Principal.NTAccount]::new($task.Principal.UserId)).Translate([Security.Principal.SecurityIdentifier]).Value}
   $expected='/d /s /c ""C:\Program Files\Kermaria VPN\host\Kermaria.ServiceHost.exe" --inspect-client 1>"'+(Join-Path $stage 'inspect-initial.json')+'" 2>"'+(Join-Path $stage 'inspect-initial.err')+'""'
   if($sid -ne 'S-1-5-18' -or $task.Principal.LogonType.ToString() -ne 'ServiceAccount' -or $task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ine 'C:\Windows\System32\cmd.exe' -or $task.Actions[0].Arguments -cne $expected){throw 'Définition de sonde différente de celle créée par le scénario'}
   $output=Join-Path $stage 'inspect-recovered.json';$errorOutput=Join-Path $stage 'inspect-recovered.err'
   if(Test-Path $output){throw 'Sortie de reprise déjà présente'}
   $probeArguments='/d /s /c ""C:\Program Files\Kermaria VPN\host\Kermaria.ServiceHost.exe" --inspect-client 1>"'+$output+'" 2>"'+$errorOutput+'""'
   Set-ScheduledTask -TaskName $taskName -Action (New-ScheduledTaskAction -Execute 'C:\Windows\System32\cmd.exe' -Argument $probeArguments)|Out-Null
   Start-ScheduledTask -TaskName $taskName
   $recovered=$null
   for($i=0;$i -lt 40;$i++){Start-Sleep -Milliseconds 500;if((Test-Path $output) -and (Get-Item $output).Length -gt 0){try{$recovered=Get-Content $output -Raw|ConvertFrom-Json;if($recovered.Info.ServicesHealth.Services.Count -eq 5){break}}catch{}}}
   if($null -eq $recovered -or $recovered.State -ne 'Idle' -or $recovered.Info.ServicesHealth.DataPlaneState -ne 'NotMeasured' -or @($recovered.Info.ServicesHealth.Services|Where-Object {$_.Name -ne 'KermariaVpnUpdater' -and $_.IpcResponsive -ne $true}).Count -ne 0){throw 'IPC après récupération non confirmé'}
   $names=@('KermariaVpnService','KermariaVpnTunnel','KermariaVpnTrayManager','KermariaVpnUpdater','KermariaVpnPolicy')
   $services=@(Get-CimInstance Win32_Service|Where-Object Name -like 'Kermaria*')
   if($services.Count -ne 5 -or @($services.Name|Where-Object {$_ -notin $names}).Count -ne 0){throw 'Services différents'}
   $recovery=@{}
   foreach($name in $names){$text=(& sc.exe qfailure $name|Out-String);foreach($n in @('86400','10000','30000','60000')){if($text -notmatch ('\b'+$n+'\b')){throw 'Délais de récupération différents'}};$recovery[$name]=$text}
   $changed=@(foreach($f in $beforeFiles){if(-not(Test-Path -LiteralPath $f.path) -or (Get-FileHash -LiteralPath $f.path).Hash -ine $f.sha256){$f.path}})
   if($changed.Count -ne 0){throw ('Fichiers protégés modifiés : '+($changed -join ','))}
   $products=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'|Where-Object DisplayName -like 'Kermaria*'|Select-Object DisplayName,DisplayVersion)
   if($products.Count -ne 1 -or $products[0].DisplayName -ne 'Kermaria VPN' -or $products[0].DisplayVersion -ne '0.6.1'){throw 'Produit différent'}
   @{success=$true;version='0.6.1';msiLogReportsExitZero=$true;initial=$initial;recovered=$recovered;services=@($services|Select-Object Name,State,StartMode,ProcessId,PathName);scmRecovery=$recovery;crashEvent=$events;products=$products;preservedFiles=$beforeFiles.Count;additionalInstallation=$false;additionalCrash=$false;guiRequired=$false;vpnConnectionTested=$false;adapters=@(Get-NetAdapter|Select-Object Name,Status);defaultRoutes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue|Select-Object InterfaceIndex,NextHop,RouteMetric)}
  }
 }
 $report.success=$report.native.success -eq $true
}catch{$report.error=$_.Exception.Message;$report.stack=$_.ScriptStackTrace}
finally{$report.finished=[DateTimeOffset]::UtcNow.ToString('o');$report|ConvertTo-Json -Depth 18|Set-Content $resultPath -Encoding UTF8}
if(-not $report.success){throw ('Finalisation incomplète : '+$report.error)}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA2W5AEz93QvZVz
# b8el7GQYaa+RVmpJWx3O1B0czfQZ+KCCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIGK3PoHhNFBFr8dy1c4t7viYqpkDbfn85kgNkz3u3Au5MA0GCSqGSIb3
# DQEBAQUABIIBABPWtncHMGpnMemlRSlwmi+i+Dd2ds9Khp2pKlgwPq1M5EtUlM9S
# v/M98D4BVu2hXgOKdpK3Z+LOfO3hetWXux0S5eSRS1+O/WlNhXoemHnTiKJcl5MI
# uHmVeh9VwEVbfxFpUVcbXn4lbzVy/Bc3csJ4M0SDrytCyZqhTDtwwRgQCXYRu0VJ
# 9zQ4Klf23K7qiqmcB9725/NojF3iaxAy/doQctsbKViwguP49FQx3kFnp33Hn0Ef
# zdsdqNM1yGUAstdA7/jaufEMVBAuV7Q5cDHa1T6fhoti2wACgK5YPgyiS1icoX4R
# l1GDcao9QIdBqPqXD2Bvs9apDR5AkTlbfz8=
# SIG # End signature block
