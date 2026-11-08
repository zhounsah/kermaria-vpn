param(
    [Parameter(Mandatory)][ValidateSet('3010','1641','observe')][string]$Scenario,
    [Parameter(Mandatory)][string]$ExpectedMachineName,
    [Parameter(Mandatory)][guid]$QualificationVmId,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [string]$MsiPath,
    [string]$ExpectedMsiSha256,
    [string]$CodeSignerSha256,
    [string]$ExpectedVersion,
    [string]$PolicyPayloadPath,
    [string]$PolicySignaturePath,
    [string]$PolicySignerSha256,
    [switch]$ConfirmImmediateReboot
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion -lt [version]'5.1' -or $env:KVPN_V213_NATIVE -cne 'LAB_ONLY') { throw 'PowerShell 5.1+ et KVPN_V213_NATIVE=LAB_ONLY requis' }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur requis' }
if (-not $ExpectedMachineName -or $env:COMPUTERNAME -cne $ExpectedMachineName -or $QualificationVmId -eq [guid]::Empty) { throw 'Cible explicite invalide' }
$system = Get-CimInstance Win32_ComputerSystem
if ($system.Manufacturer -ne 'Microsoft Corporation' -or $system.Model -ne 'Virtual Machine') { throw 'VM Hyper-V requise' }
$guestVmId = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineId).VirtualMachineId
if ([guid]$guestVmId -ne $QualificationVmId) { throw 'Identité de VM différente' }
if (@(Get-NetAdapter | Where-Object Status -eq 'Up').Count -ne 0) { throw 'Toutes les interfaces réseau doivent être déconnectées' }
$dir = [IO.Path]::GetFullPath($EvidenceDirectory)
if (-not [IO.Path]::IsPathRooted($dir) -or $dir.StartsWith('\\') -or -not (Test-Path -LiteralPath $dir -PathType Container) -or (Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Répertoire de preuve local existant requis' }
if ($Scenario -eq '1641' -and -not $ConfirmImmediateReboot) { throw '1641 peut redémarrer immédiatement ; commutateur explicite requis' }
if (-not ('V213OfflineNative' -as [type])) { Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class V213OfflineNative {
 [StructLayout(LayoutKind.Sequential)] public struct Boot { public Guid Id; public int Firmware; public ulong Flags; }
 [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int c, out Boot b, int size, out int returned);
 [DllImport("msi.dll", CharSet=CharSet.Unicode, EntryPoint="MsiEnumRelatedProductsW")] public static extern uint EnumRelated(string upgrade, uint reserved, uint index, StringBuilder product);
 [DllImport("msi.dll", CharSet=CharSet.Unicode, EntryPoint="MsiGetProductInfoW")] public static extern uint Info(string product, string property, StringBuilder value, ref uint length);
 [DllImport("msi.dll", CharSet=CharSet.Unicode, EntryPoint="MsiQueryProductStateW")] public static extern int State(string product);
 public static Guid CurrentBoot() { Boot b; int n; int s=Marshal.SizeOf(typeof(Boot)); if(NtQuerySystemInformation(90,out b,s,out n)!=0 || n<s || b.Id==Guid.Empty) throw new InvalidOperationException("Identité boot indisponible"); return b.Id; }
}
'@ }
function Write-NewJson([string]$name, [object]$value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Compress -Depth 8))
    $file = [IO.FileStream]::new((Join-Path $dir $name), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
    try { $file.Write($bytes,0,$bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
}
function Certificate-Sha256($cert) {
    if ($null -eq $cert) { return $null }
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hasher.ComputeHash($cert.RawData)).Replace('-','') } finally { $hasher.Dispose() }
}
function Observe-Product {
    $items = @()
    for ([uint32]$index=0; ; $index++) {
        $code = New-Object Text.StringBuilder 39
        $status = [V213OfflineNative]::EnumRelated('{765DFBBE-AB8C-4849-BB07-126909B0BE96}',0,$index,$code)
        if ($status -eq 259) { break }
        if ($status -ne 0 -or $index -ge 8) { throw 'Inventaire Windows Installer indisponible ou ambigu' }
        $value = New-Object Text.StringBuilder 256; [uint32]$length=256
        if ([V213OfflineNative]::Info($code.ToString(),'VersionString',$value,[ref]$length) -ne 0) { throw 'Version MSI indisponible' }
        $items += [ordered]@{ productCode=$code.ToString(); version=$value.ToString(); state=[V213OfflineNative]::State($code.ToString()) }
    }
    $services = @(foreach ($name in @('KermariaVpnL3ActiveClient','KermariaVpnL3ActiveUpdate')) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($null -eq $service) { [ordered]@{name=$name; state='Absent'} } else { [ordered]@{name=$name; state=$service.State; startMode=$service.StartMode; path=$service.PathName} }
    })
    $root = Join-Path $env:ProgramFiles 'Kermaria VPN Client L3 actif'
    $files = @(foreach ($relative in @('Kermaria.L3Active.Client.exe','service\Kermaria.Agent.exe','updater\Kermaria.Update.Service.exe')) {
        $path = Join-Path $root $relative
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { [ordered]@{path=$relative; present=$false} } else {
            $signature = Get-AuthenticodeSignature -LiteralPath $path
            [ordered]@{path=$relative; present=$true; sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash; fileVersion=[Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion; signatureStatus=$signature.Status.ToString(); signerSha256=(Certificate-Sha256 $signature.SignerCertificate) }
        }
    })
    $profile = Join-Path $env:ProgramData 'KermariaVpnL3Active\profiles.json'
    $profileHash = if (Test-Path -LiteralPath $profile -PathType Leaf) { (Get-FileHash -LiteralPath $profile -Algorithm SHA256).Hash } else { $null }
    return [ordered]@{ products=$items; services=$services; files=$files; profileSha256=$profileHash }
}
if ($Scenario -eq 'observe') {
    $before = Get-Content -LiteralPath (Join-Path $dir 'before.json') -Raw | ConvertFrom-Json
    $boot = [V213OfflineNative]::CurrentBoot().ToString('D')
    if ($before.schema -ne 'v213-client-offline-before-v1' -or $before.machine -cne $ExpectedMachineName -or [guid]$before.vmId -ne $QualificationVmId -or $before.bootId -eq $boot) { throw 'Témoin antérieur absent, cible différente ou boot inchangé' }
    $observed = Observe-Product
    $sameProduct = @($observed.products).Count -eq 1 -and $observed.products[0].productCode -ieq $before.productCode -and $observed.products[0].version -ceq $before.productVersion -and $observed.products[0].state -eq 5
    $profilePreserved = $null -ne $before.observation.profileSha256 -and $observed.profileSha256 -ceq $before.observation.profileSha256
    $servicesHealthy = @($observed.services).Count -eq 2 -and @($observed.services | Where-Object { $_.state -ne 'Running' -or $_.startMode -ne 'Auto' }).Count -eq 0
    $expectedFileVersion = [version]('1.' + $before.productVersion)
    $executablesVerified = @($observed.files).Count -eq 3
    foreach ($file in $observed.files) {
        if (-not $file.present -or $file.signatureStatus -ne 'Valid' -or $file.signerSha256 -cne $before.codeSignerSha256 -or -not $file.fileVersion -or [version]$file.fileVersion -ne $expectedFileVersion) { $executablesVerified = $false }
    }
    $exitPath = Join-Path $dir 'exit.json'
    $exitObservation = if (Test-Path -LiteralPath $exitPath -PathType Leaf) { Get-Content -LiteralPath $exitPath -Raw | ConvertFrom-Json } else { $null }
    Write-NewJson 'after.json' ([ordered]@{schema='v213-client-offline-after-v1'; machine=$env:COMPUTERNAME; vmId=$QualificationVmId.ToString('D'); beforeBootId=$before.bootId; afterBootId=$boot; utc=[DateTimeOffset]::UtcNow.ToString('O'); exitObserved=$exitObservation; checks=[ordered]@{installedProductMatches=$sameProduct; profilePreserved=$profilePreserved; servicesRunningAuto=$servicesHealthy; executableSignaturesAndVersions=$executablesVerified}; observation=$observed})
    return
}
if (-not $MsiPath -or $ExpectedMsiSha256 -notmatch '^[0-9a-fA-F]{64}$' -or $CodeSignerSha256 -notmatch '^[0-9a-fA-F]{64}$' -or $ExpectedVersion -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'MSI, hash, signataire et version attendue requis' }
$msi = [IO.Path]::GetFullPath($MsiPath)
if ($msi.StartsWith('\\') -or -not (Test-Path -LiteralPath $msi -PathType Leaf) -or (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -cne $ExpectedMsiSha256.ToUpperInvariant()) { throw 'MSI absent ou hash différent' }
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase($msi,0)
function Msi-Property([string]$name) {
    $view=$database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$name'"); $record=$null
    try { $view.Execute(); $record=$view.Fetch(); if ($null -eq $record) { throw 'Propriété MSI absente' }; return $record.StringData(1) }
    finally { if ($null -ne $record) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record) }; $view.Close(); [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view) }
}
try { $upgrade = Msi-Property 'UpgradeCode'; $product = Msi-Property 'ProductCode'; $version = Msi-Property 'ProductVersion' }
finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database); [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer) }
if ([guid]$upgrade -ne [guid]'765DFBBE-AB8C-4849-BB07-126909B0BE96' -or $version -cne $ExpectedVersion -or [guid]$product -eq [guid]::Empty) { throw 'MSI différent du client actif attendu' }
$policyHash = $null
if ($Scenario -eq '1641') {
    if (-not $PolicyPayloadPath -or -not $PolicySignaturePath -or $PolicySignerSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'Politique signée et empreinte du signataire requises' }
    $policyPath = [IO.Path]::GetFullPath($PolicyPayloadPath); $signaturePath = [IO.Path]::GetFullPath($PolicySignaturePath)
    if ($policyPath.StartsWith('\\') -or $signaturePath.StartsWith('\\')) { throw 'Politique locale requise' }
    $raw = [IO.File]::ReadAllBytes($policyPath); $signatureBytes = [IO.File]::ReadAllBytes($signaturePath)
    if ($raw.Length -eq 0 -or $raw.Length -gt 4096 -or $signatureBytes.Length -eq 0 -or $signatureBytes.Length -gt 16384) { throw 'Politique de qualification invalide' }
    Add-Type -AssemblyName System.Security
    $content = New-Object Security.Cryptography.Pkcs.ContentInfo -ArgumentList (,$raw)
    $cms = New-Object Security.Cryptography.Pkcs.SignedCms -ArgumentList $content,$true
    $cms.Decode($signatureBytes); $cms.CheckSignature($true)
    if ($cms.SignerInfos.Count -ne 1 -or $null -eq $cms.SignerInfos[0].Certificate) { throw 'Signataire de politique ambigu' }
    $cert = $cms.SignerInfos[0].Certificate
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $signerHash = [BitConverter]::ToString($hasher.ComputeHash($cert.RawData)).Replace('-',''); $policyHash = [BitConverter]::ToString($hasher.ComputeHash($raw)).Replace('-','') } finally { $hasher.Dispose() }
    $now = [DateTimeOffset]::UtcNow
    if ($signerHash -cne $PolicySignerSha256.ToUpperInvariant() -or $now.UtcDateTime -lt $cert.NotBefore.ToUniversalTime() -or $now.UtcDateTime -ge $cert.NotAfter.ToUniversalTime()) { throw 'Signataire local non autorisé ou expiré' }
    $text = [Text.UTF8Encoding]::new($false,$true).GetString($raw)
    $lines = $text.Split("`n")
    if ($lines.Count -ne 9 -or $lines[0] -cne 'KVP-V213-OFFLINE-1641-1' -or $lines[1] -cne 'LAB_ONLY' -or
        $lines[2] -cne $QualificationVmId.ToString('D') -or $lines[3] -cne $ExpectedMachineName -or
        $lines[4] -cne $ExpectedMsiSha256.ToUpperInvariant() -or $lines[5] -cne $ExpectedVersion -or $lines[8] -cne '') { throw 'Politique non liée à la VM et au paquet' }
    try { $notBefore = [DateTimeOffset]::ParseExact($lines[6],'O',[Globalization.CultureInfo]::InvariantCulture); $expires = [DateTimeOffset]::ParseExact($lines[7],'O',[Globalization.CultureInfo]::InvariantCulture) } catch { throw 'Dates de politique invalides' }
    if ($notBefore -ge $expires -or ($expires - $notBefore) -gt [TimeSpan]::FromHours(2) -or $now -lt $notBefore -or $now -ge $expires) { throw 'Politique de qualification hors période' }
}
$msiSignature = Get-AuthenticodeSignature -LiteralPath $msi
if ($msiSignature.Status -ne 'Valid' -or (Certificate-Sha256 $msiSignature.SignerCertificate) -cne $CodeSignerSha256.ToUpperInvariant()) { throw 'Signature MSI non vérifiée ou signataire différent' }
$boot = [V213OfflineNative]::CurrentBoot().ToString('D')
$log = Join-Path $dir 'msi.log'
foreach ($name in @('before.json','exit.json','after.json','msi.log')) { if (Test-Path -LiteralPath (Join-Path $dir $name)) { throw 'Dossier de preuve non vierge : refus de réutilisation' } }
Write-NewJson 'before.json' ([ordered]@{schema='v213-client-offline-before-v1'; scenario=$Scenario; machine=$env:COMPUTERNAME; vmId=$QualificationVmId.ToString('D'); bootId=$boot; msiSha256=$ExpectedMsiSha256.ToUpperInvariant(); codeSignerSha256=$CodeSignerSha256.ToUpperInvariant(); msiSignatureStatus=$msiSignature.Status.ToString(); policySha256=$policyHash; productCode=$product; productVersion=$version; utc=[DateTimeOffset]::UtcNow.ToString('O'); observation=(Observe-Product)})
$start = New-Object Diagnostics.ProcessStartInfo
$start.FileName = Join-Path $env:SystemRoot 'System32\msiexec.exe'; $start.UseShellExecute=$false; $start.CreateNoWindow=$true
$start.Arguments = '/i "' + $msi + '" /qn ' + $(if ($Scenario -eq '3010') { '/norestart ' } else { '' }) + '/L*v "' + $log + '"'
$process = [Diagnostics.Process]::Start($start); if ($null -eq $process) { throw 'Lancement MSI indisponible' }
try { $process.WaitForExit(); Write-NewJson 'exit.json' ([ordered]@{exitCode=$process.ExitCode; utc=[DateTimeOffset]::UtcNow.ToString('O')}) } finally { $process.Dispose() }
