$ErrorActionPreference='Stop'
$root='C:\ProgramData\KermariaVPN\Qualification\native-engine-20261117'
$result=Join-Path $root 'trust-placement-result.json'
if(Test-Path -LiteralPath $result){throw 'Existing placement result requires inspection'}
try {
 if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'Wrong target or execution identity'}
 $authority='authority-ff550940-a6aa-4bf8-a3b2-7f7cb92b5e9a'
 $organization='org-7dff84e7-3ebc-4fa1-8423-b77a0920af26'
 $source='C:\ProgramData\KermariaVPN\Server\policy-authority\authorities\'+$authority
 if((Get-FileHash -LiteralPath (Join-Path $source 'issuer.pub')).Hash -ne '806FDA9C1191F394E430C2E3399316299F999546EAF086D00DADCF69D81DF4BA'){throw 'Reviewed issuer public pin differs'}
 $stem=Join-Path $source ('custody\publications\'+$authority+'-revision-00000000000000000001')
 [byte[]]$anchorBytes=[IO.File]::ReadAllBytes($stem+'.trust-review.json')
 [byte[]]$checkpointBytes=[IO.File]::ReadAllBytes($stem+'.checkpoint-review.json')
 if($anchorBytes.Length -gt 65536 -or $checkpointBytes.Length -gt 65536){throw 'Public material bound exceeded'}
 $anchor=[Text.Encoding]::UTF8.GetString($anchorBytes)|ConvertFrom-Json
 $checkpoint=[Text.Encoding]::UTF8.GetString($checkpointBytes)|ConvertFrom-Json
 if($anchor.authority_id -ne $authority -or $anchor.organization_id -ne $organization -or $checkpoint.revision -ne 1 -or $anchor.genesis_sha256 -ne $checkpoint.publication_sha256){throw 'Publication scope differs'}
 $admin=New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
 $system=New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
 $anchorDir=Join-Path $root 'independent-anchor'
 $checkpointDir=Join-Path $root 'independent-checkpoint'
 foreach($path in @($anchorDir,$checkpointDir)){
  if(Test-Path -LiteralPath $path){throw 'Existing independent location requires review'}
  $security=New-Object Security.AccessControl.DirectorySecurity
  $security.SetOwner($admin);$security.SetAccessRuleProtection($true,$false)
  foreach($sid in @($system,$admin)){$security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))}
  $directory=New-Object IO.DirectoryInfo($path);$directory.Create($security)
 }
 $anchorPath=Join-Path $anchorDir 'anchor.json'
 $checkpointPath=Join-Path $checkpointDir 'checkpoint.json'
 foreach($entry in @(@($anchorPath,$anchorBytes),@($checkpointPath,$checkpointBytes))){
  $file=[IO.File]::Open($entry[0],[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$file.Write($entry[1],0,$entry[1].Length);$file.Flush($true)}finally{$file.Dispose()}
 }
 $receipt=[ordered]@{ok=$true;target=$env:COMPUTERNAME;identity='S-1-5-18';authorityId=$authority;organizationId=$organization;revision=1;trustPath=$anchorPath;trustSha256=(Get-FileHash $anchorPath).Hash.ToLowerInvariant();checkpointPath=$checkpointPath;checkpointSha256=(Get-FileHash $checkpointPath).Hash.ToLowerInvariant();publicationSha256=$checkpoint.publication_sha256;placementOnly=$true;chainValidationPerformed=$false;externalCustodyVerified=$false;privateKeyOpened=$false;engineModified=$false}
}catch{$receipt=[ordered]@{ok=$false;target=$env:COMPUTERNAME;error=$_.Exception.Message;privateKeyOpened=$false;engineModified=$false}}
$receipt|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $result -Encoding UTF8
if(-not $receipt.ok){exit 1}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDG82JqMBnm7pUY
# R4ETU9zBYsn5YTBLbpz8vo+6EWaLG6CCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIOZyassPZMNTB6slkv4MLliCLgVRtuXfSgbuMSNuLQQIMA0GCSqGSIb3
# DQEBAQUABIIBAJCaY85E0d6mXhShd5d6QvEZQuNoUinrAS8VSVfw11lGlAjL742G
# umKZsee/tJrO+crEkKhcm3ljvcA1lIlS+Z3LzTHfN6ycH0tVWhcbxLasrN/xiJzF
# 6qLyf0kRX/FmrjMc21MJKrNWGywRNKZo4LN6H/E2tlBu56vU9SIQYyayWxQ51V4a
# 5tWDEPLTbzja9j7OzNvSgiMjHo/49c8AAyhR0dLRADzUugkOcZ5X1mhX/CsuVcpU
# s9GgtoxMtWCv6ubYtdXaLBbNwQ59FXk0kOoyOMippSqFY2+cZiz1Tg6uxjJkC2Km
# XbzLCHPQAgd+mg82dv/YgFmHFq/pPsRwcYU=
# SIG # End signature block
