# Inventaire natif consultatif. Aucun lancement, profil, socket ou admission.
Set-StrictMode -Version Latest

function Read-PinnedImage {
    param([string]$Path)
    # Chemin local classique uniquement ; aucune résolution PATH/UNC/ADS.
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(3).Contains(':') -or
        $Path -match '(?:^|[\\/])\.\.?(?:[\\/]|$)' -or
        $Path -match '(?i)(?:^|[\\/])OpenVPN Connect(?:[\\/]|$)') { throw 'InvalidImagePath' }
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 128MB) { throw 'InvalidImageSize' }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ReparseImagePath' }
    for ($ancestor=$item.Directory; $null -ne $ancestor; $ancestor=$ancestor.Parent) {
        if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ReparseImagePath' }
    }
    $stream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 128MB) { throw 'InvalidImageSize' }
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $digest=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','') } finally { $sha.Dispose() }
        $stream.Position=0
        $reader=New-Object IO.BinaryReader($stream)
        if ($reader.ReadUInt16() -ne 0x5a4d -or $stream.Length -lt 64) { throw 'InvalidPeImage' }
        $stream.Position=0x3c; $offset=$reader.ReadUInt32()
        if ($offset -gt $stream.Length-6) { throw 'InvalidPeImage' }
        $stream.Position=$offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw 'InvalidPeImage' }
        $machine=$reader.ReadUInt16()
        $signature=Get-AuthenticodeSignature -LiteralPath $item.FullName -ErrorAction Stop
        $publisher=$null; $thumbprint=$null
        if ($null -ne $signature.SignerCertificate) {
            $publisher=$signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
            $thumbprint=$signature.SignerCertificate.Thumbprint
        }
        $version=[Diagnostics.FileVersionInfo]::GetVersionInfo($item.FullName)
        [pscustomobject]@{Name=$item.Name;Bytes=$stream.Length;Sha256=$digest;PeMachine=$machine
            SignatureStatus=[string]$signature.Status;Publisher=$publisher;SignerThumbprint=$thumbprint
            ProductName=$version.ProductName;ProductVersion=$version.ProductVersion;FileVersion=$version.FileVersion}
    } finally { $stream.Dispose() }
}

function Get-KvpOpenVpnWindowsInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet('LAB_ONLY')][string]$Scope,
        [string]$Executable=(Join-Path $env:ProgramFiles 'OpenVPN\bin\openvpn.exe'),
        [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256
    )
    $ErrorActionPreference='Stop'
    $blockers=New-Object 'Collections.Generic.List[string]'
    $image=$null; $dependencies=@(); $services=@(); $drivers=@(); $adapters=@()
    $binaryStatus='Unavailable'; $dependencyStatus='Unavailable'; $serviceStatus='Unavailable'; $driverStatus='Unavailable'; $adapterStatus='Unavailable'
    try {
        if ([IO.Path]::GetFileName($Executable) -ine 'openvpn.exe') { throw 'WrongExecutableName' }
        $image=Read-PinnedImage -Path $Executable
        $binaryStatus='Observed'
        if ($image.PeMachine -ne 0x8664) { $blockers.Add('NotAmd64Image') }
        if ($image.SignatureStatus -ne 'Valid' -or $image.Publisher -cne 'OpenVPN Inc.') { $blockers.Add('UnverifiedOpenVpnPublisher') }
        if ($image.ProductName -notmatch '^OpenVPN(?:\s|$)') { $blockers.Add('UnrecognizedProductMetadata') }
        if (-not $ExpectedSha256) { $blockers.Add('ApprovedImageDigestNotProvided') }
        elseif ($image.Sha256 -ine $ExpectedSha256) { $blockers.Add('ImageDigestMismatch') }
        $files=@(Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($Executable)) -Filter '*.dll' -File -ErrorAction Stop)
        if ($files.Count -gt 64) { throw 'TooManyDependencies' }
        $dependencies=@($files | Sort-Object Name | ForEach-Object { Read-PinnedImage -Path $_.FullName })
        $dependencyStatus='ObservedDirectoryOnly'
    } catch {
        # Ne jamais recopier les diagnostics OS contenant un chemin privé.
        if ($null -eq $image) { $blockers.Add('ImageObservationUnavailable') }
        else { $blockers.Add('DependencyObservationUnavailable') }
    }
    try {
        $services=@(Get-CimInstance Win32_Service -Filter "Name LIKE 'OpenVPN%'" -ErrorAction Stop |
            Sort-Object Name | Select-Object Name,State,StartMode)
        $serviceStatus='Observed'
    } catch { $blockers.Add('ServiceObservationUnavailable') }
    try {
        $drivers=@(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass = 'NET'" -ErrorAction Stop |
            Where-Object { $_.DeviceName -match '(?i)OpenVPN|TAP-Windows|Wintun|ovpn' } |
            Sort-Object DeviceName | Select-Object DeviceName,DriverVersion,DriverProviderName,IsSigned,InfName)
        $driverStatus='Observed'
    } catch { $blockers.Add('DriverObservationUnavailable') }
    try {
        $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object { $_.InterfaceDescription -match '(?i)OpenVPN|TAP-Windows|Wintun|ovpn' } |
            Sort-Object ifIndex | ForEach-Object { [pscustomobject]@{Description=$_.InterfaceDescription;Status=[string]$_.Status;InterfaceIndex=$_.ifIndex} })
        $adapterStatus='Observed'
    } catch { $blockers.Add('AdapterObservationUnavailable') }
    # Ces manques sont inconditionnels : aucune combinaison de métadonnées,
    # signature ou empreinte fournie par l'appelant ne permet l'admission.
    foreach($reason in @('InstallerGpgProvenanceNotEstablishedByCollector','DependencyLoadClosureUnqualified',
        'AuthenticatedManagementUnavailable','AtomicContainedOpenVpnLaunchUnqualified','AuthorizedIdentityAndProfileUnqualified')) { $blockers.Add($reason) }
    [pscustomobject]@{
        Schema='kvp.openvpn.windows.inventory.v1';Scope=$Scope;ObservedAtUtc=[datetime]::UtcNow.ToString('o')
        Computer=$env:COMPUTERNAME;BinaryStatus=$binaryStatus;Binary=$image
        DependencyStatus=$dependencyStatus;DirectoryDependencies=$dependencies
        ServiceStatus=$serviceStatus;Services=$services;DriverStatus=$driverStatus;Drivers=$drivers
        AdapterStatus=$adapterStatus;Adapters=$adapters
        Readiness='AdmissionDenied';LaunchEnabled=$false;Connection='Unknown';Blockers=@($blockers.ToArray())
    }
}
Export-ModuleMember -Function Get-KvpOpenVpnWindowsInventory
