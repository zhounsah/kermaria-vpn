$ErrorActionPreference='Stop'
$root='C:\ProgramData\KermariaVPN\Qualification\native-engine-20261117'
$result=Join-Path $root 'isolated-watch-cases-v3.json'
if(Test-Path $result){throw 'Existing isolated diagnostic retained'}
try{
 Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Diagnostics;
using Microsoft.Win32.SafeHandles;

public static class KermariaQualificationJob
{
    [StructLayout(LayoutKind.Sequential)] private struct BasicLimits { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] private struct IoCounters { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
    [StructLayout(LayoutKind.Sequential)] private struct ExtendedLimits { public BasicLimits BasicLimitInformation; public IoCounters IoInfo; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref ExtendedLimits info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    public static SafeFileHandle Create()
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid) throw new System.ComponentModel.Win32Exception();
        var limits = new ExtendedLimits { BasicLimitInformation = new BasicLimits { LimitFlags = 0x2000 } };
        if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<ExtendedLimits>())) { job.Dispose(); throw new System.ComponentModel.Win32Exception(); }
        return job;
    }
    public static void Assign(SafeFileHandle job, Process process) { if (!AssignProcessToJobObject(job, process.Handle)) throw new System.ComponentModel.Win32Exception(); }
}

'@
 if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'Wrong target or identity'}
 if((Get-Service KermariaVpnServerEngine).Status -ne 'Stopped'){throw 'Attributed service must remain stopped'}
 if(@(Get-NetTCPConnection -State Listen|Where-Object LocalPort -in 18444,19444).Count){throw 'Isolated loopback ports occupied'}
 $exe=Join-Path $root 'kvp-watch-diagnostic.exe'
 if((Get-AuthenticodeSignature $exe).Status -ne 'Valid'){throw 'Diagnostic executable signature invalid'}
 $original=Get-Content 'C:\ProgramData\KermariaVPN\Server\engine-provision\engine.json' -Raw|ConvertFrom-Json
 $stateHash=(Get-FileHash $original.policy_state).Hash;$journalHash=(Get-FileHash $original.administration.journal_file).Hash
 $cases=@()
 foreach($useJob in @($false,$true)){
  $name=if($useJob){'with-job'}else{'without-job'}
  $directory=Join-Path $root ('watch-isolated-'+$name)
  if(Test-Path $directory){throw 'Existing isolated journal copies retained'}
  $security=New-Object Security.AccessControl.DirectorySecurity
  $system=New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
  $admin=New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
  $security.SetOwner($system);$security.SetAccessRuleProtection($true,$false)
  foreach($sid in @($system,$admin)){$security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))}
  (New-Object IO.DirectoryInfo($directory)).Create($security)
  $c=Get-Content 'C:\ProgramData\KermariaVPN\Server\engine-provision\engine.json' -Raw|ConvertFrom-Json
  $c.bind_ip='127.0.0.1';$c.port=18444;$c.administration.port=19444
  $c.policy_state=Join-Path $directory 'policy-state-copy';$c.administration.journal_file=Join-Path $directory 'administration-journal-copy'
  [IO.File]::WriteAllBytes($c.policy_state,[IO.File]::ReadAllBytes($original.policy_state))
  [IO.File]::WriteAllBytes($c.administration.journal_file,[IO.File]::ReadAllBytes($original.administration.journal_file))
  $c.listeners_file=Join-Path $directory 'listeners.json'
  $listeners=@{schema_version=1;revision=1;listeners=@(@{id='ssl-tls-0';enabled=$true;type='tls_tcp';bind='127.0.0.1';port=18444;certificate_ref='configured'})}
  [IO.File]::WriteAllText($c.listeners_file,($listeners|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
  $config=Join-Path $directory 'diagnostic-config.json'
  [IO.File]::WriteAllText($config,($c|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
  $info=New-Object Diagnostics.ProcessStartInfo
  $info.FileName=$exe;$info.Arguments='--run-service "'+$config+'"';$info.WorkingDirectory=$directory
  $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
  $job=$null;$p=[Diagnostics.Process]::Start($info)
  try{
   if($useJob){$job=[KermariaQualificationJob]::Create();[KermariaQualificationJob]::Assign($job,$p)}
   $stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync()
   $alive=$false;$forced=$false
   if(-not $p.WaitForExit(8000)){
    $alive=$true
    try{$p.StandardInput.BaseStream.WriteByte(1);$p.StandardInput.BaseStream.Flush();$p.StandardInput.Close()}catch{}
    if(-not $p.WaitForExit(5000)){$forced=$true;if($job){$job.Dispose();$job=$null}else{$p.Kill()};$p.WaitForExit()}
   }
   $out=$stdout.Result;$err=$stderr.Result
   if($out.Length -gt 32768 -or $err.Length -gt 32768){throw 'Diagnostic output bound exceeded'}
   $cases+=@{case=$name;aliveAfterEightSeconds=$alive;exitCode=$p.ExitCode;forcedStop=$forced;stdout=$out;stderr=$err}
  }finally{if(-not $p.HasExited){if($job){$job.Dispose();$job=$null}else{$p.Kill()};[void]$p.WaitForExit(2000)};if($job){$job.Dispose()};$p.Dispose()}
  Start-Sleep -Milliseconds 250
  if(@(Get-NetTCPConnection -State Listen|Where-Object LocalPort -in 18444,19444).Count){throw 'Isolated listener still active'}
 }
 $receipt=@{ok=$true;target=$env:COMPUTERNAME;identity='S-1-5-18';scope='isolated journal copies, loopback 18444/19444; no attributed service changed';cases=$cases;realPolicyStateUnchanged=((Get-FileHash $original.policy_state).Hash -eq $stateHash);realAdministrationJournalUnchanged=((Get-FileHash $original.administration.journal_file).Hash -eq $journalHash);privateKeyExported=$false;attributedService=(Get-Service KermariaVpnServerEngine).Status.ToString()}
}catch{$receipt=@{ok=$false;target=$env:COMPUTERNAME;error=$_.Exception.Message}}
$receipt|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $result -Encoding UTF8
if(-not $receipt.ok){exit 1}

# SIG # Begin signature block
# MIIJFgYJKoZIhvcNAQcCoIIJBzCCCQMCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBJaU4AydjRJ1o6
# q0NKPADhB8g9liDCKyJiYett/Reg8qCCBlYwggZSMIIFOqADAgECAhM2AAAEe8Vc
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
# AQkEMSIEIF6dJORuWwaLb75CSSy19Idb3ScYRZAaLo8gyo6AlAyXMA0GCSqGSIb3
# DQEBAQUABIIBAK2ioci8ReqrsB8ma4pdcfAG5NkMhfHJu+XDNL+SQifFAUYXrng4
# E+sL72AnSUEMHP+4skTit4sKlVMQ5jkF6QnVu/W7k1/y+R5yCnkXp1cVckb8lHCY
# gdUsFskNO+BY63wl7p74tNOZ0/zlH07pTESPU9OfrRQS2cwoT9MWVTe5J7RfsJth
# R95zoAgqG12LWtYeWRK+nwp92TZrGxe17N3Hcf8oYTJAsIbCHIa+H6O0irs8E1j7
# FN53OotTfkQNF+sdy4NLtgiuKskxCifeNb2fNQMHX6BdMV6hM1wmJ1TmihwQm5Q5
# JNnPJqK/0vCk7EvYpU011qlioOALnxvICuI=
# SIG # End signature block
