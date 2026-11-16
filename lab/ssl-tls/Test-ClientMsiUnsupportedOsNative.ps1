#requires -Version 7.2
param([Parameter(Mandatory)][ValidatePattern('^C:\\LAB_ONLY\\[A-Za-z0-9_.\\-]+\.msi$')][string]$Msi,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256,
 [Parameter(Mandatory)][ValidatePattern('^C:\\LAB_ONLY\\[A-Za-z0-9_.\\-]+\.log$')][string]$LogPath)
$ErrorActionPreference='Stop';$env:PSModulePath=Join-Path $PSHOME 'Modules'
if(-not $IsWindows -or [Environment]::MachineName -cne 'KVP-MCTRL-LAB' -or (Get-CimInstance Win32_ComputerSystemProduct).UUID -ine '28a326a2-2bb1-4480-899e-71825c2b9405' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or (Get-CimInstance Win32_OperatingSystem).ProductType -eq 1){throw 'Exact authorized isolated Server target required'}
if((Get-FileHash -LiteralPath $Msi).Hash -ine $ExpectedSha256 -or (Test-Path -LiteralPath $LogPath)){throw 'Pinned MSI and fresh log required'}
$sig=Get-AuthenticodeSignature -LiteralPath $Msi
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetCertHashString('SHA256') -ine 'C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4'){throw 'MSI signature mismatch'}
$chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
try{$chain.ChainPolicy.RevocationMode='Online';$chain.ChainPolicy.RevocationFlag='EntireChain';$chain.ChainPolicy.VerificationFlags='NoFlag';$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))|Out-Null;if(-not $chain.Build($sig.SignerCertificate)){throw 'MSI signer trust or revocation failed'}}finally{$chain.Dispose()}
function Snapshot {
    [ordered]@{services=@(Get-CimInstance Win32_Service -Filter "Name LIKE 'Kermaria%'"|Sort-Object Name|Select-Object Name,State,StartMode,PathName);clientDirectoryExists=(Test-Path 'C:\Program Files\Kermaria VPN\Client');clientRegistrationExists=(Test-Path 'HKLM:\SOFTWARE\Kermaria\VpnClient')}
}
$before=Snapshot
$p=Start-Process msiexec.exe -ArgumentList "/i $Msi /qn /norestart /l*v $LogPath" -WindowStyle Hidden -PassThru
if(-not $p.WaitForExit(60000)){throw 'Native MSI refusal did not complete in 60 seconds'}
$p.Refresh();$after=Snapshot
$unchanged=(($before|ConvertTo-Json -Depth 5 -Compress) -ceq ($after|ConvertTo-Json -Depth 5 -Compress))
$log=[IO.File]::ReadAllText($LogPath)
if($p.ExitCode -ne 1603 -or -not $unchanged -or $log -notmatch 'Windows client x64 requis' -or $log -match 'Action start [^\r\n]*InstallInitialize'){throw 'Expected native unsupported OS refusal or preservation not established'}
[ordered]@{utc=[DateTime]::UtcNow.ToString('o');os=(Get-CimInstance Win32_OperatingSystem).Caption;msiSha256=$ExpectedSha256;nativeMsiexecExitCode=$p.ExitCode;unsupportedServerOsRefused=$true;beforeInstallInitialize=$true;servicesAndClientPathsUnchanged=$true;receiptSupplied=$false;windows11LifecycleQualified=$false}|ConvertTo-Json -Depth 4
