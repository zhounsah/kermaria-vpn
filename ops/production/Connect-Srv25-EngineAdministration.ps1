$ErrorActionPreference='Stop'
$run='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\engine-admin-20261109'
$archive=Join-Path $run 'bundle.zip';$hash=(Get-FileHash $archive).Hash
$session=New-PSSession -ComputerName KERMARIA-SRV-25.home.bzh
try {
 $stage=Invoke-Command -Session $session -ScriptBlock {
  if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'B3DFA8ED-61F4-4C32-8580-FD1A54E94CE7'){throw 'Serveur différent'}
  $p='C:\KermariaQualification\EngineAdmin062-20261109';if(Test-Path $p){throw 'Déploiement déjà engagé'}
  New-Item -ItemType Directory $p|Out-Null;Set-Acl $p (Get-Acl 'C:\ProgramData\KermariaVPN\Candidate\ControlApi');$p
 }
 Copy-Item -LiteralPath $archive -Destination ($stage+'\bundle.zip') -ToSession $session
 $result=Invoke-Command -Session $session -ArgumentList $stage,$hash -ScriptBlock {
  param($stage,$hash)
  $ErrorActionPreference='Stop'
  if((Get-FileHash ($stage+'\bundle.zip')).Hash -ine $hash){throw 'Archive différente'}
  $bundle=$stage+'\bundle';Expand-Archive -LiteralPath ($stage+'\bundle.zip') -DestinationPath $bundle
  foreach($file in @('core\kvp-server-active.exe','relay\Kermaria.QuicServiceL3Active.exe','relay\Kermaria.QuicServiceL3Active.dll','api\Kermaria.ControlApi.exe','api\Kermaria.ControlApi.dll')){$s=Get-AuthenticodeSignature (Join-Path $bundle $file);if($s.Status -ne 'Valid' -or $s.SignerCertificate.Thumbprint -ne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'Binaire non approuvé'}}
  $root='C:\ProgramData\KermariaVPN\L3RelayActive';$apiConfig='C:\ProgramData\KermariaVPN\Candidate\ControlApi\service.json';$relayConfig=Join-Path $root 'service.json'
  $relay=Get-Content $relayConfig -Raw|ConvertFrom-Json;$api=Get-Content $apiConfig -Raw|ConvertFrom-Json
  if($relay.organization -ne 'srv25-pilot' -or $api.organization -ne 'srv25-pilot' -or $api.enginePort){throw 'Contexte de première connexion différent'}
  if(@(Get-NetTCPConnection -State Listen -LocalPort 5192 -ErrorAction SilentlyContinue).Count){throw 'Port local déjà occupé'}
  $crl=if($relay.crlPath){$relay.crlPath}else{Join-Path $root 'client.crl'}
  $provision=& (Join-Path $bundle 'core\kvp-server-active.exe') --verify-provision (Join-Path $root 'server.der') (Join-Path $root 'server-key.der') (Join-Path $root 'client-ca.der') $crl (Join-Path $root 'policy.json') (Join-Path $root 'policy.sig') (Join-Path $root 'policy-public.bin') $relay.organization
  if($LASTEXITCODE -ne 0 -or -not($provision|ConvertFrom-Json).valid){throw 'Provisionnement existant refusé par le nouveau moteur'}
  $backup=$stage+'\before';New-Item -ItemType Directory $backup|Out-Null
  Copy-Item -LiteralPath $relayConfig -Destination ($backup+'\relay-service.json');Copy-Item -LiteralPath $apiConfig -Destination ($backup+'\api-service.json');Copy-Item -LiteralPath (Join-Path $root 'kvp-server-active.exe') -Destination ($backup+'\kvp-server-active.exe')
  $apiService=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'";$relayService=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnQuicL3Active'"
  $oldApiPath=$apiService.PathName;$oldRelayPath=$relayService.PathName
  @{api=$oldApiPath;relay=$oldRelayPath}|ConvertTo-Json|Set-Content ($backup+'\service-paths.json') -Encoding UTF8
  $preserve=@(foreach($name in @('journal-key.bin','policy-public.bin','policy.json','policy.sig','server-key.der','server.der','client-ca.der')){@{name=$name;hash=(Get-FileHash (Join-Path $root $name)).Hash}})
  $program='C:\Program Files\KermariaVPN\EngineAdmin-062-20261109';$admin='C:\ProgramData\KermariaVPN\EngineAdministration'
  if((Test-Path $program) -or (Test-Path $admin)){throw 'Répertoire de version ou administration déjà présent'}
  New-Item -ItemType Directory $program|Out-Null;Copy-Item -LiteralPath ($bundle+'\api'),($bundle+'\relay') -Destination $program -Recurse
  Copy-Item -LiteralPath ($bundle+'\web') -Destination ($program+'\api\wwwroot') -Recurse
  if(-not(Test-Path ($program+'\api\wwwroot\index.html'))){throw 'Console absente'}
  New-Item -ItemType Directory $admin|Out-Null;Set-Acl $admin (Get-Acl $root)
  function NewToken {$bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($bytes)}finally{$rng.Dispose()};[BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()}
  $readToken=NewToken;$controlToken=NewToken;if($readToken -eq $controlToken){throw 'Jetons non distincts'}
  $journal=$admin+'\control-journal.jsonl';$file=[IO.File]::Open($journal,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);$file.Flush($true);$file.Dispose()
  $settings=$admin+'\settings.json';[IO.File]::WriteAllText($settings,(@{schema='kermaria-active-administration-v1';port=5192;readToken=$readToken;controlToken=$controlToken;journalPath=$journal}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
  function ReplaceJson([string]$path,$value,[string]$backupPath){$temp=$path+'.engine-stage';if(Test-Path $temp){throw 'Écriture partielle présente'};[IO.File]::WriteAllText($temp,($value|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false));[IO.File]::Replace($temp,$path,$backupPath)}
  $changing=$false
  try {
   $changing=$true;Stop-Service KermariaVpnGatewayBeta;Stop-Service KermariaVpnQuicL3Active;Stop-Service KermariaVpnControlApiCandidate
   Copy-Item -LiteralPath ($bundle+'\core\kvp-server-active.exe') -Destination (Join-Path $root 'kvp-server-active.exe') -Force
   $relay.binarySha256=(Get-FileHash (Join-Path $root 'kvp-server-active.exe')).Hash;$relay|Add-Member -NotePropertyName administrationFile -NotePropertyValue $settings -Force
   ReplaceJson $relayConfig $relay ($backup+'\relay-before-replace.json')
   $api.enginePort=5192;$api.engineToken=$readToken;$api.controlToken=$controlToken;$api|Add-Member -NotePropertyName engineMode -NotePropertyValue 'ACTIVE_CANDIDATE' -Force
   ReplaceJson $apiConfig $api ($backup+'\api-before-replace.json')
   $relayPath='"'+$program+'\relay\Kermaria.QuicServiceL3Active.exe"';$apiPath='"'+$program+'\api\Kermaria.ControlApi.exe" --service-candidate --config "'+$apiConfig+'"'
   if((Invoke-CimMethod -InputObject $relayService -MethodName Change -Arguments @{PathName=$relayPath}).ReturnValue -ne 0){throw 'Bascule du relais refusée'}
   if((Invoke-CimMethod -InputObject $apiService -MethodName Change -Arguments @{PathName=$apiPath}).ReturnValue -ne 0){throw 'Bascule API refusée'}
   Start-Service KermariaVpnQuicL3Active
   $snapshot=Invoke-RestMethod 'http://127.0.0.1:5192/internal/v1/status?organization=srv25-pilot' -Headers @{Authorization='Bearer '+$readToken} -TimeoutSec 5
   if($snapshot.mode -ne 'ACTIVE_CANDIDATE' -or $snapshot.engineState -ne 'available'){throw 'État moteur local non confirmé'}
   Start-Service KermariaVpnControlApiCandidate;Start-Service KermariaVpnGatewayBeta
   foreach($f in $preserve){if((Get-FileHash (Join-Path $root $f.name)).Hash -ine $f.hash){throw 'Une clé ou politique existante a changé'}}
   $listener=@(Get-NetTCPConnection -State Listen -LocalPort 5192);if($listener.Count -ne 1 -or $listener[0].LocalAddress -ne '127.0.0.1'){throw 'Administration hors loopback'}
   @{success=$true;utc=[DateTimeOffset]::UtcNow.ToString('o');version='0.6.2';engineMode='ACTIVE_CANDIDATE';administrationAddress='127.0.0.1:5192';publicConsole='https://kermaria-srv-25.home.bzh:5090';services=@(Get-Service KermariaVpnQuicL3Active,KermariaVpnControlApiCandidate,KermariaVpnGatewayBeta|Select-Object Name,@{n='State';e={$_.Status.ToString()}});keysAndPolicyPreserved=$true;existingReplayJournalsReset=$false;newAdministrationJournal=$true;provisionVerifiedReadOnly=$true}
  }catch {
   if($changing){Stop-Service KermariaVpnGatewayBeta,KermariaVpnQuicL3Active,KermariaVpnControlApiCandidate -ErrorAction SilentlyContinue;Copy-Item -LiteralPath ($backup+'\kvp-server-active.exe') -Destination (Join-Path $root 'kvp-server-active.exe') -Force;foreach($pair in @(@($relayConfig,($backup+'\relay-service.json')),@($apiConfig,($backup+'\api-service.json')))){$temp=$pair[0]+'.restore';[IO.File]::WriteAllBytes($temp,[IO.File]::ReadAllBytes($pair[1]));[IO.File]::Replace($temp,$pair[0],$null)};$null=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnQuicL3Active'") -MethodName Change -Arguments @{PathName=$oldRelayPath};$null=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'") -MethodName Change -Arguments @{PathName=$oldApiPath};Start-Service KermariaVpnQuicL3Active;Start-Service KermariaVpnControlApiCandidate;Start-Service KermariaVpnGatewayBeta}
   throw
  }
 }
 $result|ConvertTo-Json -Depth 8|Set-Content (Join-Path $run 'deployment-result.json') -Encoding UTF8
}finally{Remove-PSSession $session}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDbo2XfI++SOIls
# 7YVnAxM3EEtyAnzKMJKSRTn9mfuqi6CCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIO0FmYpDXC4TY5pXv7LEJ7YzxCgtGiTcHHNslAH+OW44MA0GCSqGSIb3
# DQEBAQUABIIBAAsKLHHe6h5vPFjuSXjLsrDAVszqBHsa1Pz8u813SVUzdE5vPEgj
# 1eE3vS/tG9ezoqKWE6n9nVi7Ux/LfpctTsiVP2CXM4nckgm8DAIltkYX7RgzYYd9
# yQ0j0EZsJroVWfL4/hkEKXTVqV/RRN5f0WjypxMjDpe6fPZGADVSeU//fpBqbtoY
# yayAGZzxM+XYIgmLyGbV/EncECwT9+J/F9BoJT/FMl78Qri39yr2kkogknfQ85Av
# QWmMWBz5wqIY0XhiTo8yG2UqIzouFQawlE2WzynUGjIAu8KAnIrM/v5BLMo+edzI
# YRS/FkOGMgDCGv3d3RLXcVbMBeU6ZN7tjNs=
# SIG # End signature block
