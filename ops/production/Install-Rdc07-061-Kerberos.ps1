$ErrorActionPreference='Stop'
$run='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\deploy-061-kerberos-20261109'
$result=[ordered]@{started=[DateTimeOffset]::UtcNow.ToString('o');success=$false;connectionAttempted=$false}
try {
 if($env:COMPUTERNAME -ne 'RDC-07' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'34410903-C889-9440-AC10-CD1F0112FE1E'){throw 'Poste différent du déploiement autorisé'}
 if(-not([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Élévation requise pour le MSI'}
 $msi=Join-Path (Split-Path $run) 'kermaria-vpn-0.6.1\Kermaria-VPN-0.6.1.msi'
 $signature=Get-AuthenticodeSignature -LiteralPath $msi
 if((Get-FileHash -LiteralPath $msi).Hash -ine '9541606EDBBB78E3FB8EDA11ACB275B185706C2F36282ABFFD755B09D675A5D5' -or $signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'Paquet différent du MSI validé en VM'}
 $root='C:\ProgramData\KermariaVpnL3Active';$profilePath=Join-Path $root 'profiles.json';$backup=Join-Path $root 'before-061-kerberos-20261109'
 if((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Configuration redirigée'}
 if(Test-Path -LiteralPath $backup){throw 'Migration déjà engagée'}
 $profiles=Get-Content -LiteralPath $profilePath -Raw|ConvertFrom-Json
 if($profiles.Mode -ne 'ACTIVE_CANDIDATE' -or $profiles.Profiles.Count -ne 1 -or $profiles.Profiles[0].Id -ne 'rdc-07' -or $profiles.Profiles[0].ServerName -ine 'KERMARIA-SRV-25.home.bzh' -or $profiles.Profiles[0].ClientSha256 -ine 'B0E4E6183D87F0D5AAD3ED1E006AFC97ACED194F605A9AB0BF45538A12E19F8C'){throw 'Profil réel différent de la paire AD CS approuvée'}
 $owner=Get-Content (Join-Path $root 'client-access.json') -Raw|ConvertFrom-Json
 if($owner.machineUuid -ne '34410903-C889-9440-AC10-CD1F0112FE1E' -or $owner.allowedUserSids -notcontains 'S-1-5-21-1222060433-3777737910-2902868549-1119'){throw 'Propriétaire local différent'}
 $runtime=Join-Path $root 'service-runtime.json'
 if((Test-Path $runtime) -and (Get-Content $runtime -Raw|ConvertFrom-Json).startupProfileId){throw 'Connexion au boot inattendue pour ce déploiement'}
 New-Item -ItemType Directory -Path $backup|Out-Null;Set-Acl -LiteralPath $backup -AclObject (Get-Acl -LiteralPath $root)
 Copy-Item -LiteralPath $profilePath -Destination (Join-Path $backup 'profiles.json')
 $files=@(Get-ChildItem -LiteralPath $root -File|Where-Object Name -ne 'profiles.json'|ForEach-Object {@{path=$_.FullName;sha256=(Get-FileHash -LiteralPath $_.FullName).Hash}})
 foreach($process in @(Get-Process Kermaria.L3Active.Client -ErrorAction SilentlyContinue|Where-Object Path -eq 'C:\Program Files\Kermaria VPN\Kermaria.L3Active.Client.exe')){if(-not $process.CloseMainWindow() -or -not $process.WaitForExit(5000)){throw 'Interface encore ouverte pendant la mise à niveau'}}
 Stop-Service KermariaVpnL3ActiveClient
 $install=Start-Process msiexec.exe -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','/L*v',('"'+(Join-Path $run 'client-install.log')+'"')) -Wait -PassThru -WindowStyle Hidden
 $result.msiExitCode=$install.ExitCode;if($install.ExitCode -ne 0){throw ('Installation MSI '+$install.ExitCode)}
 $endpoint='https://KERMARIA-SRV-25.home.bzh:5090/api/v1/client/windows-network-grant?clientId=rdc-07'
 $profiles.Profiles[0]|Add-Member -NotePropertyName WindowsAuthenticationEndpoint -NotePropertyValue $endpoint -Force
 $temp=$profilePath+'.061-stage';if(Test-Path $temp){throw 'Écriture de profil déjà présente'}
 [IO.File]::WriteAllText($temp,($profiles|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false));[IO.File]::Replace($temp,$profilePath,(Join-Path $backup 'profiles-before-replace.json'))
 foreach($f in $files){if((Get-FileHash -LiteralPath $f.path).Hash -ine $f.sha256){throw 'Un état protégé a changé pendant la pose du MSI'}}
 Set-Service KermariaVpnUpdater -StartupType Manual;Stop-Service KermariaVpnUpdater -ErrorAction SilentlyContinue
 $services=@(Get-CimInstance Win32_Service|Where-Object Name -in @('KermariaVpnService','KermariaVpnTunnel','KermariaVpnPolicy','KermariaVpnTrayManager','KermariaVpnUpdater'))
 if($services.Count -ne 5 -or @($services|Where-Object {$_.Name -ne 'KermariaVpnUpdater' -and $_.State -ne 'Running'}).Count -ne 0){throw 'Services de la nouvelle version incomplets'}
 $products=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'|Where-Object DisplayName -like 'Kermaria VPN*'|Select-Object DisplayName,DisplayVersion)
 if($products.Count -ne 1 -or $products[0].DisplayName -ne 'Kermaria VPN' -or $products[0].DisplayVersion -ne '0.6.1'){throw 'Produit installé non confirmé'}
 $result.products=$products;$result.services=@($services|Select-Object Name,State,StartMode,PathName);$result.preservedTopLevelFiles=$files.Count;$result.authentication='Kerberos';$result.success=$true
}catch{$result.error=$_.Exception.Message;$result.stack=$_.ScriptStackTrace;Stop-Service KermariaVpnTunnel -ErrorAction SilentlyContinue}
finally{$result.finished=[DateTimeOffset]::UtcNow.ToString('o');$result|ConvertTo-Json -Depth 8|Set-Content (Join-Path $run 'client-install-result.json') -Encoding UTF8}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBNKv3oIBC834hV
# skdVPR36/vQvrbpJJeGteJ2nXOrYv6CCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIEQUgHOmw7RH9CI1iuNVeS7uX1uZ1eJJ/7oI0mUtCffIMA0GCSqGSIb3
# DQEBAQUABIIBAITsmo0miYzgsObL3gr+ueLx4vUqcFdzN+gGjXpmrLT/xR2VeLrH
# 1/eAiTa2RR/28okk+aQ4LTUIn/wYDb4vBCenYDT88rxxIevhm3Gx4KlGD7BqKqus
# SZbiRk4JAWMA3zgTPXrTuw2j2dyQMN3BGQ067CAX3/SI7IyxHY5youf1TG/upDvd
# JeNJePQBn0e4nYWje7JkJPEE9+qWn1bYa0tknk0Uxi8aaJaRj+ZcCN/YENvOu6V4
# UTYbMY7RGyrBvJZphRnXaCGXBl8VQr+l5+eFD7aUBC8sraKqO92l9LP3PE6/Lze3
# mH0bkI18uiWETVqChgi0w1O6Z6x3vwRjN5o=
# SIG # End signature block
