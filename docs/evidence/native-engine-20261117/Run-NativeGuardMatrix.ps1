$ErrorActionPreference='Stop'
$root='C:\ProgramData\KermariaVPN\Qualification\native-engine-20261117'
$result=Join-Path $root 'native-guard-matrix-v2-result.json'
if(Test-Path $result){throw 'Existing result retained'}
try {
 if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'Wrong target or identity'}
 if((Get-Service KermariaVpnServerEngine).Status -ne 'Stopped'){throw 'Engine must remain stopped'}
 $exe=Join-Path $root 'kvp-native-guard-tests.exe'
 if((Get-AuthenticodeSignature $exe).Status -ne 'Valid'){throw 'Diagnostic signature invalid'}
 $fixture=Join-Path $root 'native-guard-matrix-v2'
 if(Test-Path $fixture){throw 'Existing fixture retained'}
 New-Item -ItemType Directory -Path $fixture | Out-Null
 function Seal-Directory([string]$Path,[string]$Extra=''){
  $acl=New-Object Security.AccessControl.DirectorySecurity
  $acl.SetSecurityDescriptorSddlForm("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)$Extra")
  Set-Acl -LiteralPath $Path -AclObject $acl
 }
 function Public-File([string]$Name,[string]$Extra=''){
  $dir=Join-Path $fixture $Name
  New-Item -ItemType Directory -Path $dir | Out-Null
  Seal-Directory $dir
  $path=Join-Path $dir 'public.der'
  Copy-Item -LiteralPath (Join-Path $root 'root.der') -Destination $path
  $acl=New-Object Security.AccessControl.FileSecurity
  $acl.SetSecurityDescriptorSddlForm("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)$Extra")
  Set-Acl -LiteralPath $path -AclObject $acl
  return $path
 }
 Seal-Directory $fixture
 $safe=Public-File 'safe'
 $readable=Public-File 'readable' '(A;;FR;;;BU)'
 $writable=Public-File 'writable' '(A;;FW;;;BU)'
 $parentWrite=Public-File 'parent-write'
 Seal-Directory (Split-Path $parentWrite) '(A;;FW;;;BU)'
 $ancestorWrite=Public-File 'ancestor-write'
 $child=Join-Path (Split-Path $ancestorWrite) 'child'
 New-Item -ItemType Directory -Path $child | Out-Null
 Seal-Directory $child
 Copy-Item -LiteralPath $safe -Destination (Join-Path $child 'public.der')
 Seal-Directory (Split-Path $ancestorWrite) '(A;;FW;;;BU)'
 $ancestorDelete=Public-File 'ancestor-delete'
 $childDelete=Join-Path (Split-Path $ancestorDelete) 'child'
 New-Item -ItemType Directory -Path $childDelete | Out-Null
 Seal-Directory $childDelete
 Copy-Item -LiteralPath $safe -Destination (Join-Path $childDelete 'public.der')
 Seal-Directory (Split-Path $ancestorDelete) '(A;;0x40;;;BU)'
 $junction=Join-Path $fixture 'reparse'
 New-Item -ItemType Junction -Path $junction -Target (Split-Path $safe) | Out-Null
 $cases=@(
  @{path=$safe;confidential=$false;expected=$true},
  @{path=$safe;confidential=$true;expected=$true},
  @{path=$readable;confidential=$false;expected=$true},
  @{path=$readable;confidential=$true;expected=$false},
  @{path=$writable;confidential=$false;expected=$false},
  @{path=$parentWrite;confidential=$false;expected=$false},
  @{path=(Join-Path $child 'public.der');confidential=$false;expected=$true},
  @{path=(Join-Path $childDelete 'public.der');confidential=$false;expected=$false},
  @{path=(Join-Path $junction 'public.der');confidential=$false;expected=$false},
  @{path=($safe+':stream');confidential=$false;expected=$false},
  @{path=(Join-Path $fixture 'absent.der');confidential=$false;expected=$false}
 )
 $env:KVP_NATIVE_GUARD_CASES=ConvertTo-Json -InputObject $cases -Compress
 $env:KVP_READONLY_NATIVE_CONFIG='C:\ProgramData\KermariaVPN\Server\engine-provision\engine.json'
 $runs=@()
 foreach($test in @('storage_guard::platform::tests::native_fixture_matrix','commercial::client_pki_watch_tests::native_readonly_watch_check')){
  $info=New-Object Diagnostics.ProcessStartInfo
  $info.FileName=$exe;$info.Arguments="--exact $test --ignored --nocapture"
  $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
  $p=[Diagnostics.Process]::Start($info)
  try {
   $stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync()
   if(-not $p.WaitForExit(45000)){$p.Kill();throw 'Diagnostic timed out'}
   $runs+=@{test=$test;exitCode=$p.ExitCode;stdout=$stdout.Result;stderr=$stderr.Result}
  }finally{$p.Dispose()}
 }
 $receipt=@{ok=(@($runs|Where-Object {$_.exitCode -ne 0}).Count -eq 0);target=$env:COMPUTERNAME;identity='S-1-5-18';runs=$runs;scope='isolated public fixtures and read-only actual configuration; no listeners or policy writes'}
}catch{$receipt=@{ok=$false;target=$env:COMPUTERNAME;error=$_.Exception.Message}}
$receipt | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $result -Encoding UTF8
if(-not $receipt.ok){exit 1}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCZTH4s1j2L6Cw6
# /7m39GZ0Hmq/VXUuiOCuuBfzLnMbGaCCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIElaJcDM3Ne+oYhYbdJ9hBCHxWxGomGiXLhCJYeb+DSQMA0GCSqGSIb3
# DQEBAQUABIIBAILJbiLeN0ok0TnihksZMsf+TBw749dUU+TJmrsRl9zGfsIfnY3/
# tBo3Re986a8TibaRYGFHRoAOCEan9JmavYkwLl+kbZQJaOL2HAuCsDLIzdArnuuE
# OjsmEzy7lBNxStB42yhzTND0KvmrzaP919hQqP5A8ztb3biC7kbO9vJo1xLYV8cu
# BxvqNywdrkg+LPgVh/d8Vtfc0Yl9x3rakHOnBSpuaHGMZYusn9MuLaP/aBaCEksv
# QNMbnT6HFXUVn5d7F+Kh7BFlfG7+d6frPmbMYlpLgk7N4HLpQwm5yMk3HkkFKRVj
# vMC+cMUUaHIKE3QfUM0kysPRRzrmQPZ4XTc=
# SIG # End signature block
