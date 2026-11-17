$ErrorActionPreference='Stop'
$root='C:\ProgramData\KermariaVPN\Qualification\native-engine-20261117'
$result=Join-Path $root 'pki-guard-latency.json'
if(Test-Path $result){throw 'Existing diagnostic retained'}
try{
 if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'Wrong target or identity'}
 if((Get-Service KermariaVpnServerEngine).Status -ne 'Stopped'){throw 'Engine must remain stopped for this diagnostic'}
 $path='C:\ProgramData\KermariaVPN\Server\engine-provision\engine.json'
 $c=Get-Content $path -Raw|ConvertFrom-Json
 $encoded=[IO.File]::ReadAllText((Join-Path $root 'guard-command-base64.txt'))
 $environment=@{SystemRoot=$env:WINDIR;WINDIR=$env:WINDIR;KVP_CONFIG=$path;KVP_CERT=$c.server_certificate_der;KVP_POLICY=$c.policy_document;KVP_SIGNATURE=$c.policy_signature;KVP_PUBLIC=$c.policy_public_key;KVP_HISTORY=$c.production_authority.history;KVP_TRUST=$c.production_authority.trust_anchor;KVP_CHECKPOINT=$c.production_authority.checkpoint;KVP_STATE=$c.policy_state;KVP_JOURNAL_KEY=$c.policy_journal_key;KVP_LISTENERS=$c.listeners_file;KVP_READ=$c.administration.read_token_file;KVP_CONTROL=$c.administration.control_token_file;KVP_ADMIN_JOURNAL=$c.administration.journal_file;KVP_BROKER_TOKEN='';KVP_BROKER_IMAGE='';KVP_CLIENT_CA=$c.client_pki.ca_der;KVP_CLIENT_CRL=$c.client_pki.base_crl_der}
 $stateBefore=(Get-FileHash $c.policy_state).Hash
 $hold=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $samples=@()
  foreach($number in 1..3){
   $info=New-Object Diagnostics.ProcessStartInfo
   $info.FileName=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
   $info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded
   $info.WorkingDirectory=[IO.Path]::GetDirectoryName($path)
   $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
   $info.EnvironmentVariables.Clear();foreach($key in $environment.Keys){$info.EnvironmentVariables[$key]=[string]$environment[$key]}
   $watch=[Diagnostics.Stopwatch]::StartNew();$p=[Diagnostics.Process]::Start($info)
   try{
    $stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync()
    if(-not $p.WaitForExit(10000)){$p.Kill();throw 'Read-only guard diagnostic exceeded ten seconds'}
    $watch.Stop();$out=$stdout.Result;$err=$stderr.Result
    if($out.Length -gt 8192 -or $err.Length -gt 8192){throw 'Diagnostic output bound exceeded'}
    $samples+=@{sample=$number;exitCode=$p.ExitCode;elapsedMs=$watch.ElapsedMilliseconds;exceededRuntime1500Ms=($watch.ElapsedMilliseconds -gt 1500);stderr=$err.Trim()}
   }finally{$p.Dispose()}
  }
 }finally{$hold.Dispose()}
 $receipt=@{ok=$true;target=$env:COMPUTERNAME;identity='S-1-5-18';scope='verbatim protection script with runtime environment and shared-read config lock';samples=$samples;clientCaSha256=(Get-FileHash $c.client_pki.ca_der).Hash;clientCrlSha256=(Get-FileHash $c.client_pki.base_crl_der).Hash;policyStateUnchanged=((Get-FileHash $c.policy_state).Hash -eq $stateBefore);serviceChanged=$false;privateKeyExported=$false}
}catch{$receipt=@{ok=$false;target=$env:COMPUTERNAME;error=$_.Exception.Message;serviceChanged=$false;privateKeyExported=$false}}
$receipt|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $result -Encoding UTF8
if(-not $receipt.ok){exit 1}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAKrSMuXQrAm89I
# ke8vWaXQ0whlbM+WXdiQNhySx/SlX6CCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIJXITaxIYJzRQrYETJFX2o8owq6JzmjEo+x/Z5aaV352MA0GCSqGSIb3
# DQEBAQUABIIBAF1Jm78Hd5l3yqI8YPlZ5jugAKD9XDXZHldsSUY94MvbPfuqDSrS
# vF8NCVqKKoT7rA9+yYhE95rDGc2aZHfE1LtVBHJdEhfmKNPA2uUA7SxIR08JnRj1
# 22G3/Y/Al28OrZxOs91OeWIePkBkwaKRC9rIw8hzmair9ArNaLTHvQAhhakgGnuc
# xCmQfiYw3vUpUMCz2bGpDUB4w1OeLJSf8aEJYLpkRyKcnBhN6wYx7d5db2FSzMBe
# 2LpT/faH1VmYf+bHcnfu9qRNjPo1EJ3zQOzR1tiIwkvzl4PU8ElGwvCCxg8pLvQV
# 7J4x762MALXKrV0+tO2PHuoUkukM6pD3BOg=
# SIG # End signature block
