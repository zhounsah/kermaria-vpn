$ErrorActionPreference='Stop'
$run='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\deploy-061-kerberos-20261109'
$path=Join-Path $run 'native-connection.json'
if(Test-Path $path){throw 'Essai déjà engagé ; aucune répétition implicite'}
$report=[ordered]@{started=[DateTimeOffset]::UtcNow.ToString('o');success=$false;connectCommands=0;execution='LOCAL_STANDARD_USER'}
function Save {$report|ConvertTo-Json -Depth 10|Set-Content $path -Encoding UTF8}
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles; public static class Kerberos061PipeIdentity { [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetNamedPipeServerProcessId(SafePipeHandle h,out uint pid); }'
function Control([string]$operation) {
 $rights=[IO.Pipes.PipeAccessRights]::ReadData -bor [IO.Pipes.PipeAccessRights]::WriteData -bor [IO.Pipes.PipeAccessRights]::ReadAttributes -bor [IO.Pipes.PipeAccessRights]::ReadExtendedAttributes -bor [IO.Pipes.PipeAccessRights]::ReadPermissions -bor [IO.Pipes.PipeAccessRights]::Synchronize
 $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','KermariaVpnControlV2',$rights,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Impersonation,[IO.HandleInheritability]::None)
 try {
  $pipe.Connect(5000);[uint32]$serverPid=0
  if(-not [Kerberos061PipeIdentity]::GetNamedPipeServerProcessId($pipe.SafePipeHandle,[ref]$serverPid)){throw 'Identité IPC inconnue'}
  $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnService'"
  if($service.ProcessId -ne $serverPid -or $service.StartName -ne 'LocalSystem'){throw 'Serveur IPC non fiable'}
  $reader=[IO.StreamReader]::new($pipe,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true);$writer=[IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false),4096,$true);$writer.AutoFlush=$true
  try {$challenge=$reader.ReadLine();if($challenge -cnotmatch '^[A-F0-9]{64}$'){throw 'Défi invalide'};$request=@{Version=1;Challenge=$challenge;Operation=$operation};if($operation -eq 'Connect'){$request.ProfileId='rdc-07'};$writer.WriteLine(($request|ConvertTo-Json -Compress));$reply=$reader.ReadLine()|ConvertFrom-Json;if($reply.Version -ne 1 -or $reply.Mode -ne 'ACTIVE_CANDIDATE' -or $reply.Result -ne 'accepted'){throw 'Réponse du service invalide'};$reply}finally{$reader.Dispose();$writer.Dispose()}
 }finally{$pipe.Dispose()}
}
try {
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent();$report.userSid=$identity.User.Value;$report.elevated=([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
 if($env:COMPUTERNAME -ne 'RDC-07' -or $report.elevated -or $report.userSid -ne 'S-1-5-21-1222060433-3777737910-2902868549-1119'){throw 'Essai hors session utilisateur prévue'}
 $info=Control ClientInfo
 if($info.State -ne 'Idle' -or $info.Info.ProductVersion -ne '0.6.1' -or $info.Info.Profiles[0].Authentication -ne 'Kerberos'){throw 'Client non prêt pour le seul essai Kerberos'}
 $report.productVersion=$info.Info.ProductVersion;$report.configuredAuthentication=$info.Info.Profiles[0].Authentication;Save
 $report.connectCommands=1;$state=Control Connect
 for($i=0;$i -lt 60 -and $state.State -eq 'Connecting';$i++){Start-Sleep -Milliseconds 500;$state=Control Status}
 if($state.State -ne 'Connected'){throw ('État VPN '+$state.State)}
 $address=Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.244.25.1'
 $report.connection=@{state=$state.State;ip=$address.IPAddress;interfaceIndex=$address.InterfaceIndex;dns=@((Get-DnsClientServerAddress -InterfaceIndex $address.InterfaceIndex -AddressFamily IPv4).ServerAddresses)};Save
 $socket=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Tcp)
 try {$pending=$socket.BeginConnect([Net.IPAddress]::Parse('192.168.100.217'),445,$null,$null);if(-not $pending.AsyncWaitHandle.WaitOne(5000)){throw 'Délai de connexion au serveur'};$socket.EndConnect($pending);if($socket.LocalEndPoint.Address.ToString() -ne '10.244.25.1'){throw 'Accès serveur hors VPN'};$report.serverAccess=@{connected=$socket.Connected;source=$socket.LocalEndPoint.ToString();target=$socket.RemoteEndPoint.ToString();sourceExplicitlyBound=$false;authenticatedSmb=$false}}finally{$socket.Dispose()}
 $report.finalState=(Control Status).State;$report.success=$report.finalState -eq 'Connected'
}catch{$report.error=$_.Exception.Message;$report.stack=$_.ScriptStackTrace;try{$report.cleanup=(Control Disconnect).State}catch{}}
finally{$report.finished=[DateTimeOffset]::UtcNow.ToString('o');Save}
if(-not $report.success){throw ('Essai unique incomplet : '+$report.error)}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBeMS/ZaSolTXl5
# O1ZrBwP/p7h+7gp/M6jplUHJJRRAzKCCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIAOkVz65s2MRcYwKh3JWAalaIPX5txKA5cSkq+Xpeg73MA0GCSqGSIb3
# DQEBAQUABIIBAJxoFhCel9SeolBtSxwl6VI53V27bQTAqs3GiiQdLyaLbZkHPRP1
# UKx0qrv10ADt0TujraGEUq2+a4IfuW88UAsmdNojDUcnwpuI0k24vgUiF0qMAeXy
# Di76COQ6brVJouk/eF0P5lJDm5602Bf6JBnAhFYxgsITAIjt3HJ27r3PjZdlJ0o5
# j7OeZTX6f7sWjBuBLqVhaheByteOsLyiM/kPotMOmYpUOBVDNDyjNJnyEjDsV/Ms
# RwTmC/IXhn/F4kgHAkCuCjD3MLUd3CL7AK6AVUZseBj6e3wMHP8mPBjRvbK5H1D1
# O5xNhW2ey3W/4YVHQpV9fJNLtOBt6ph6GTw=
# SIG # End signature block
