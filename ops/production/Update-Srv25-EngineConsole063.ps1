# Correctif API/Web après le raccordement initial 0.6.2 ; aucun redémarrage du relais QUIC.
$ErrorActionPreference='Stop'
$run='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\engine-admin-20261109'
$archive=Join-Path $run 'patch-063.zip';$hash=(Get-FileHash $archive).Hash
if($hash -ne '12BD7ED3D2B602F4075E5263CFC92AEF3AD1D3BCFA6A95926957265E85322790'){throw 'Correctif différent du paquet publié'}
$session=New-PSSession -ComputerName KERMARIA-SRV-25.home.bzh
try {
 Copy-Item -LiteralPath $archive -Destination 'C:\KermariaQualification\EngineAdmin062-20261109\patch-063.zip' -ToSession $session
 $result=Invoke-Command -Session $session -ArgumentList $hash -ScriptBlock {
  param($hash)
  $ErrorActionPreference='Stop'
  if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'B3DFA8ED-61F4-4C32-8580-FD1A54E94CE7'){throw 'Serveur différent'}
  $archive='C:\KermariaQualification\EngineAdmin062-20261109\patch-063.zip';if((Get-FileHash $archive).Hash -ne $hash){throw 'Transfert différent'}
  $source='C:\Program Files\KermariaVPN\EngineAdmin-062-20261109\api';$destination='C:\Program Files\KermariaVPN\EngineAdmin-063-20261109'
  if(Test-Path $destination){throw 'Correctif déjà engagé'}
  New-Item -ItemType Directory $destination|Out-Null;Copy-Item -LiteralPath $source -Destination $destination -Recurse;$api=$destination+'\api';Expand-Archive -LiteralPath $archive -DestinationPath $api -Force
  foreach($file in @('Kermaria.ControlApi.exe','Kermaria.ControlApi.dll')){$signature=Get-AuthenticodeSignature (Join-Path $api $file);if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'Module non approuvé'}}
  $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'";$before=$service.PathName
  $after='"'+$api+'\Kermaria.ControlApi.exe" --service-candidate --config "C:\ProgramData\KermariaVPN\Candidate\ControlApi\service.json"'
  try {
   Stop-Service KermariaVpnControlApiCandidate
   if((Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{PathName=$after}).ReturnValue -ne 0){throw 'Bascule API refusée'}
   Start-Service KermariaVpnControlApiCandidate
   @{success=$true;apiVersion='0.6.3';engineRestarted=$false;state=(Get-Service KermariaVpnControlApiCandidate).Status.ToString();utc=[DateTimeOffset]::UtcNow.ToString('o')}
  }catch{Stop-Service KermariaVpnControlApiCandidate -ErrorAction SilentlyContinue;$null=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'") -MethodName Change -Arguments @{PathName=$before};Start-Service KermariaVpnControlApiCandidate;throw}
 }
 $result|ConvertTo-Json -Depth 4|Set-Content (Join-Path $run 'patch-deployment.json') -Encoding UTF8
}finally{Remove-PSSession $session}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA9btLulmSIYKJD
# 4i6XqiN/fSsF/L9fI0DuOW2lblyWt6CCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEID8Jb7knS8ckUytClI9+9y2PcAFC4L7XNCgaOdwkB4d1MA0GCSqGSIb3
# DQEBAQUABIIBAHoGKPzqLZ5Al0ONnkxBuHawPcJSqTCVznaAfkhUmBIceSPTjNSx
# qsWTAInnMri1qnl78QoIQwnkelH9LAjcPsGLxcoi4RAQhDr59m49ZTqkOQCZjDU5
# 7DFwnY+2pe4CPoxmMhwrAC+8U3ydVa+gAeWBXBqLEwcC9RrIOu/e9DraqELd7L1j
# 5fUHuI9f8JAXFVIJg8bqXrGTwWlshNMH/veyXYW/l9aCi3p5tIfRq7L1iJgnn+Yp
# rtpV/xqqux83d/tvS84UOIE4kafnmgoAN8ZQWCBzAgWqRy/qU32XKptXv3s2YfG5
# vWKtQZcyQ4yCd1s4qUADJBYRoyn4Q/ZbH3w=
# SIG # End signature block
