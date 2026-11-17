$ErrorActionPreference='Stop'
$root='C:\ProgramData\KermariaVPN\Qualification\native-engine-20261117'
$resultPath=Join-Path $root 'native-preflight-comparison.json'
if(Test-Path $resultPath){throw 'Existing diagnostic result retained'}
try {
 if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'Wrong target or identity'}
 $configPath='C:\ProgramData\KermariaVPN\Server\engine-preparation-75aefc7f99e94c04a9a6b30caa4b5f07\engine.json'
 if((Get-FileHash $configPath).Hash -ne '913993695C4A694D7140FDEAA275C705F1E11EA2EF462B384DB0C1481D4CA4FC'){throw 'Prepared configuration changed'}
 $config=Get-Content $configPath -Raw|ConvertFrom-Json
 $beforeState=(Get-FileHash $config.policy_state).Hash
 $beforeJournal=(Get-FileHash $config.administration.journal_file).Hash
 $beforeService=[bool](Get-Service KermariaVpnServerEngine -ErrorAction SilentlyContinue)
 $beforeListeners=@(Get-NetTCPConnection -State Listen|Where-Object LocalPort -in 18443,19443).Count
 $checks=@()
 foreach($item in @(
  @{name='installed-1014';path='C:\Program Files\Kermaria VPN\Server\engine\kvp-server-production.exe';sha='3996B7BE56E5D0840BCBDB2ED024B059BE4F198C889E9F3F4DE4A874EF54E204'},
  @{name='qualification-candidate-1015';path=(Join-Path $root 'kvp-preflight-candidate-1015.exe');sha='55CB6FB2C93CC4306133615A52AE2D9768BA4898C1F0ECC51B663AB36F21FEB3'}
 )){
  if((Get-FileHash $item.path).Hash -ne $item.sha -or (Get-AuthenticodeSignature $item.path).Status -ne 'Valid'){throw 'Checked executable signature or hash differs'}
  $start=New-Object Diagnostics.ProcessStartInfo
  $start.FileName=$item.path;$start.Arguments='--check-config "'+$configPath+'"'
  $start.UseShellExecute=$false;$start.CreateNoWindow=$true
  $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
  $start.WorkingDirectory=[IO.Path]::GetDirectoryName($configPath)
  foreach($key in @($start.EnvironmentVariables.Keys)){if($key.StartsWith('KVPN_',[StringComparison]::OrdinalIgnoreCase)){$start.EnvironmentVariables.Remove($key)}}
  $p=[Diagnostics.Process]::Start($start)
  try{
   $stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync()
   if(-not $p.WaitForExit(20000)){$p.Kill();throw 'Bounded read-only check timed out'}
   $out=$stdout.Result;$err=$stderr.Result
   if($out.Length -gt 8192 -or $err.Length -gt 8192){throw 'Diagnostic output exceeded bound'}
   $checks+=@{name=$item.name;exitCode=$p.ExitCode;stdout=$out.Trim();stderr=$err.Trim();sha256=$item.sha}
  }finally{$p.Dispose()}
 }
 $issuer='C:\ProgramData\KermariaVPN\Server\policy-authority\authorities\authority-ff550940-a6aa-4bf8-a3b2-7f7cb92b5e9a\custody\issuer.dpapi'
 $acl=Get-Acl $issuer
 $receipt=[ordered]@{ok=$true;target=$env:COMPUTERNAME;identity='S-1-5-18';powerShell=$PSVersionTable.PSVersion.ToString();fullyQualifiedMethodAvailable=([IO.Path].GetMethods().Name -contains 'IsPathFullyQualified');checks=$checks;policyStateUnchanged=((Get-FileHash $config.policy_state).Hash -eq $beforeState);administrationJournalUnchanged=((Get-FileHash $config.administration.journal_file).Hash -eq $beforeJournal);issuerOwner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value;issuerAccess=@($acl.Access|ForEach-Object {[ordered]@{sid=$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;type=$_.AccessControlType.ToString();rights=$_.FileSystemRights.ToString()}});privateKeyExported=$false;engineServiceBefore=$beforeService;engineServiceAfter=[bool](Get-Service KermariaVpnServerEngine -ErrorAction SilentlyContinue);listenerCountBefore=$beforeListeners;listenerCountAfter=@(Get-NetTCPConnection -State Listen|Where-Object LocalPort -in 18443,19443).Count}
}catch{$receipt=[ordered]@{ok=$false;target=$env:COMPUTERNAME;error=$_.Exception.Message;privateKeyExported=$false;serviceCreated=$false;listenerStarted=$false}}
$receipt|ConvertTo-Json -Depth 7|Set-Content -LiteralPath $resultPath -Encoding UTF8
if(-not $receipt.ok){exit 1}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCClMEM8rLODZaY3
# 9nrsntib3R078dX52XiQY14W0iT5oKCCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIA2NWmjRY3GjKX/WE/0FwrZ+S0KuOXyZENW7os2azC7IMA0GCSqGSIb3
# DQEBAQUABIIBADNtJ97BPq1zVS3G752OLO3yeJ1ytCt0Q5TnFRISovx6gKZ6CrHk
# Ib6i5gGuZOWf+tRl+uMwYUjNeHkJlySRxVNJUA6ceZjmw/1KeC6BlgUeWk1O/O1b
# 8eOoceXxF7EpIwoGT9NJcLesRSX+6zAzYL78aRJRbbQVh4kK9Xvdf0i/T07e9JYt
# xX80/Rr8jGn1bDdcG9AWnGRaobzrAb6i2oqa4H3sHk8CsIwYptn0IGQAdrVQjxAY
# ejKbuLmPw/nf/OrJ9i0oPhl5sLCpCIJMN54d+Oa0k2bDSSktpWT2bWd9AtPaYxiJ
# XTfVyOnzR9DpUCWY8Gt5mBZOMe2J4KLKr98=
# SIG # End signature block
