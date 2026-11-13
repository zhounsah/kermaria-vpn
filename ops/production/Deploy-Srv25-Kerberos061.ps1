$ErrorActionPreference='Stop'
$run='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\deploy-061-kerberos-20261109'
$archive=Join-Path $run 'api.zip';$hash=(Get-FileHash -LiteralPath $archive).Hash
$session=New-PSSession -ComputerName KERMARIA-SRV-25.home.bzh
try {
 $stage=Invoke-Command -Session $session -ScriptBlock {
  if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'B3DFA8ED-61F4-4C32-8580-FD1A54E94CE7'){throw 'Serveur différent'}
  $stage='C:\KermariaQualification\Deploy061Kerberos-20261109';if(Test-Path $stage){throw 'Déploiement déjà engagé'}
  New-Item -ItemType Directory $stage|Out-Null;Set-Acl $stage (Get-Acl 'C:\ProgramData\KermariaVPN\Candidate\ControlApi');$stage
 }
 Copy-Item -LiteralPath $archive -Destination ($stage+'\api.zip') -ToSession $session
 $result=Invoke-Command -Session $session -ArgumentList $hash,$stage -ScriptBlock {
  param($hash,$stage)
  $ErrorActionPreference='Stop'
  if((Get-FileHash ($stage+'\api.zip')).Hash -ine $hash){throw 'Archive différente'}
  $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'"
  $oldPath=$service.PathName;$config='C:\ProgramData\KermariaVPN\Candidate\ControlApi\service.json'
  $bindingsPath='C:\ProgramData\KermariaVPN\Candidate\NetworkAccessBeta\bindings.json'
  $bindings=Get-Content $bindingsPath -Raw|ConvertFrom-Json;$peer=@($bindings.peers|Where-Object clientId -eq 'rdc-07')
  if($service.StartName -ne 'LocalSystem' -or $service.State -ne 'Running' -or $peer.Count -ne 1 -or $peer[0].clientCertificateSha256 -ine 'B0E4E6183D87F0D5AAD3ED1E006AFC97ACED194F605A9AB0BF45538A12E19F8C'){throw 'État de départ différent'}
  Copy-Item -LiteralPath $bindingsPath -Destination ($stage+'\bindings-before.json')
  Copy-Item -LiteralPath $config -Destination ($stage+'\service-before.json')
  [IO.File]::WriteAllText($stage+'\service-path-before.txt',$oldPath)
  $program='C:\Program Files\KermariaVPN\Kerberos-061-20261109\api'
  if(Test-Path $program){throw 'Module déjà présent'}
  New-Item -ItemType Directory $program|Out-Null;Expand-Archive -LiteralPath ($stage+'\api.zip') -DestinationPath $program
  foreach($file in @('Kermaria.ControlApi.exe','Kermaria.ControlApi.dll','Kermaria.NetworkAccess.dll','Kermaria.Crl.dll')){$signature=Get-AuthenticodeSignature (Join-Path $program $file);if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'Module non approuvé'}}
  Copy-Item -LiteralPath 'C:\Program Files\KermariaVPN\ADCS-20261109\api\wwwroot' -Destination $program -Recurse
  if(-not(Test-Path (Join-Path $program 'wwwroot\index.html'))){throw 'Console statique absente'}
  $changed=$false
  try {
   Stop-Service KermariaVpnControlApiCandidate
   $peer[0]|Add-Member -NotePropertyName allowedWindowsUserSids -NotePropertyValue @('S-1-5-21-1222060433-3777737910-2902868549-1119') -Force
   $temporary=$bindingsPath+'.061-stage';if(Test-Path $temporary){throw 'Écriture partielle présente'}
   [IO.File]::WriteAllText($temporary,($bindings|ConvertTo-Json -Depth 9),[Text.UTF8Encoding]::new($false));[IO.File]::Replace($temporary,$bindingsPath,$stage+'\bindings-before-replace.json');$changed=$true
   $command='"'+(Join-Path $program 'Kermaria.ControlApi.exe')+'" --service-candidate --config "'+$config+'"'
   $change=Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{PathName=$command};if($change.ReturnValue -ne 0){throw 'Bascule SCM refusée'}
   Start-Service KermariaVpnControlApiCandidate
   Start-Sleep -Seconds 2
   $new=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'"
   if($new.State -ne 'Running' -or $new.PathName -ne $command){throw 'Nouvelle API non démarrée'}
   @{success=$true;utc=[DateTimeOffset]::UtcNow.ToString('o');version='0.6.1';path=$new.PathName;state=$new.State;allowedUserSid='S-1-5-21-1222060433-3777737910-2902868549-1119';clientId='rdc-07';replayJournalsReset=$false;privateKeysMoved=$false}
  }catch {
   Stop-Service KermariaVpnControlApiCandidate -ErrorAction SilentlyContinue
   if($changed){$temp=$bindingsPath+'.restore';[IO.File]::WriteAllBytes($temp,[IO.File]::ReadAllBytes($stage+'\bindings-before.json'));[IO.File]::Replace($temp,$bindingsPath,$stage+'\bindings-failed.json')}
   $null=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'") -MethodName Change -Arguments @{PathName=$oldPath}
   Start-Service KermariaVpnControlApiCandidate
   throw
  }
 }
 $result|ConvertTo-Json -Depth 5|Set-Content (Join-Path $run 'server-deployment-result.json') -Encoding UTF8
}finally{Remove-PSSession $session}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDlzDD5hwUZJh4E
# 0Cp3IgcxRcYAitpR2E25yUa7GX1m6KCCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIBstnuym3MujJzKLBF+AibGH9CIRRsDuAv37TwzOsMGlMA0GCSqGSIb3
# DQEBAQUABIIBAG57S8oQo6f5Jj8nweaxEGDny9V1g7npTqQLSgrJBYublfwjlJL8
# 9v138ido35Bi2w+AjiSif+9h/lFrH3PdOdROKLlMpwizWG6a/ttoQ6P42aLTriaK
# jef8kONupLtjJh5hsQUk2ZI6UjB9DwAdekUrrktb+lN2sCOVrB3B02kkjaJgLrZq
# sQcuebltSzZLG/u0UeYM4Lp6gC07l61I+Za8ALBsU1/uCdyFrBOlG6N994mKYgzO
# ABio0xa13RLzXPhGXrlcHNEaBXSbYza9MH9lLmbyGYrL4Z9yzN5SBe0bI6/xv/rB
# JvxTezdnkk/BRY3HJ8qJkGAySmjhmFJVShs=
# SIG # End signature block
