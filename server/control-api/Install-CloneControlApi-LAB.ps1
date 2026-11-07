param(
    [Parameter(Mandatory)] [string] $PackageZip,
    [Parameter(Mandatory)] [string] $ManifestPath,
    [Parameter(Mandatory)] [string] $CloneMarkerPath
)

$ErrorActionPreference = 'Stop'
$expectedVmId = 'f9361bd9-2e08-4f34-a573-7927442aeece'
$expectedCommit = '8ab58dac7b622851c3d418ba248da2d5ea018a07'
$expectedZip = '6C887F438183388E23471C485BB2027D81B2642CCADB1CC76B0C6905A0F199B0'
$serviceName = 'KermariaVpnControlApiLab'
$release = 'C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\v2-02-8ab58dac\api'
$configRoot = Join-Path $env:ProgramData 'KermariaVPN\DEV\ControlApi'
$systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-25') { throw 'Identité invitée inattendue.' }
$marker = Get-Content -LiteralPath $CloneMarkerPath -Raw | ConvertFrom-Json
if ($marker.cloneVmId -ne $expectedVmId -or $marker.scope -ne 'LAB_ONLY') { throw 'Marqueur du clone invalide.' }
if ((Get-FileHash -LiteralPath $PackageZip -Algorithm SHA256).Hash -ne $expectedZip) { throw 'Empreinte du paquet invalide.' }
$manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
if ($manifest.SourceCommit -ne $expectedCommit -or $manifest.Scope -ne 'LAB_ONLY' -or @($manifest.Files).Count -ne 344) {
    throw 'Manifeste du paquet invalide.'
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'Service déjà présent.' }
if (Test-Path -LiteralPath $release) { throw 'Release déjà présente.' }
if (Test-Path -LiteralPath $configRoot) { throw 'Configuration déjà présente.' }
if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'KermariaVPN')) { throw 'Racine ProgramData Kermaria déjà présente.' }
if (Get-NetTCPConnection -State Listen -LocalPort 5088 -ErrorAction SilentlyContinue) { throw 'Port 5088 déjà occupé.' }

function Protect-Directory([string] $path) {
    $acl = Get-Acl -LiteralPath $path
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($adminSid)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($systemSid, $adminSid)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}

function Protect-File([string] $path) {
    $acl = Get-Acl -LiteralPath $path
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($adminSid)
    foreach ($sid in @($systemSid, $adminSid)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}

New-Item -ItemType Directory -Path $release -Force | Out-Null
Expand-Archive -LiteralPath $PackageZip -DestinationPath $release
$actual = @(Get-ChildItem -LiteralPath $release -Recurse -File)
if ($actual.Count -ne @($manifest.Files).Count) { throw 'Nombre de fichiers différent du manifeste.' }
foreach ($item in $manifest.Files) {
    $target = Join-Path $release ($item.Path.Replace('/', '\'))
    $file = Get-Item -LiteralPath $target -ErrorAction Stop
    if ($file.Length -ne $item.Length -or (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $item.Sha256) {
        throw "Fichier différent du manifeste : $($item.Path)"
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $release 'wwwroot\index.html'))) { throw 'Console Web absente.' }

$root = Join-Path $env:ProgramData 'KermariaVPN'
$dev = Join-Path $root 'DEV'
$auditDir = Join-Path $configRoot 'audit'
foreach ($path in @($root, $dev, $configRoot, $auditDir)) {
    if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path | Out-Null }
    Protect-Directory $path
}
function New-IdentityToken {
    $bytes = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($bytes)
}
$adminToken = New-IdentityToken
$auditorToken = New-IdentityToken
$settings = [ordered]@{
    schema = 'kermaria-control-service-v1'; mode = 'LAB_ONLY'; organization = 'org-lab'
    port = 5088; adminToken = $adminToken; auditorToken = $auditorToken
    webOrigin = 'http://127.0.0.1:5088'; enginePort = $null; engineToken = ''
    controlToken = ''; enableUpdateStore = $false; machine = $null
}
$secretPath = Join-Path $configRoot 'service.json'
[IO.File]::WriteAllText($secretPath, ($settings | ConvertTo-Json -Compress))
Protect-File $secretPath
$auditPath = Join-Path $auditDir 'api-audit.jsonl'
[IO.File]::WriteAllText($auditPath, '')
Protect-File $auditPath

$exe = Join-Path $release 'Kermaria.ControlApi.exe'
$image = '"' + $exe + '" --service-lab'
New-Service -Name $serviceName -DisplayName 'Kermaria VPN Control API LAB_ONLY' -BinaryPathName $image -StartupType Automatic | Out-Null
$null = & sc.exe config $serviceName start= delayed-auto
if ($LASTEXITCODE -ne 0) { throw 'Configuration du démarrage différé échouée.' }
Start-Service -Name $serviceName -ErrorAction Stop
Start-Sleep -Seconds 5
$service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
if ($service.State -ne 'Running' -or $service.StartName -ne 'LocalSystem' -or $service.StartMode -ne 'Auto' -or
    (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName").DelayedAutoStart -ne 1 -or
    $service.PathName -ne $image) {
    throw 'État ou identité SCM invalide.'
}
$listeners = @(Get-NetTCPConnection -State Listen -LocalPort 5088 -ErrorAction Stop)
if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne '127.0.0.1' -or $listeners[0].OwningProcess -ne $service.ProcessId) {
    throw 'Écoute locale SCM invalide.'
}
[pscustomobject]@{
    service = $service.Name; state = $service.State; startName = $service.StartName
    startMode = $service.StartMode; processId = $service.ProcessId; image = $service.PathName
    localAddress = $listeners[0].LocalAddress; port = $listeners[0].LocalPort
    packageSha256 = $expectedZip; release = $release; mode = 'LAB_ONLY'
} | ConvertTo-Json -Compress
