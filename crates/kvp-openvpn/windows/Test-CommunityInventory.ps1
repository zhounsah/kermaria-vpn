# Contrôles de lecture natifs séparés des essais avec fichiers inertes.
# Aucune exécution de binaire ni modification réseau/service/politique.
param([switch]$NativeCommunity,
      [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'CommunityInventory.psm1') -Force
$module=Get-Module CommunityInventory
$checks=New-Object 'Collections.Generic.List[string]'
function Assert-Check([bool]$Condition,[string]$Name) {
    if(-not $Condition){throw "Inventory check failed: $Name"}
    $checks.Add($Name)
}

# Lectures natives de l'image système : ce n'est pas OpenVPN.
$systemImage=Join-Path $env:SystemRoot 'System32\kernel32.dll'
$observed=& $module {param($p) Read-PinnedImage -Path $p} $systemImage
Assert-Check ($observed.Sha256 -eq (Get-FileHash $systemImage -Algorithm SHA256).Hash) 'native-system-image-sha256'
Assert-Check ($observed.SignatureStatus -eq 'Valid') 'native-system-image-authenticode'
Assert-Check ($observed.PeMachine -eq 0x8664) 'native-system-image-amd64'
$invalidScopeRejected=$false
try { Get-KvpOpenVpnWindowsInventory -Scope 'PRODUCTION' | Out-Null } catch { $invalidScopeRejected=$true }
Assert-Check $invalidScopeRejected 'invalid-scope-refused'

# Fixtures explicites : fichiers inertes, jamais des exécutables lancés.
$directory=Join-Path ([IO.Path]::GetTempPath()) ('kvp-inventory-test-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $directory | Out-Null
try {
    $fake=Join-Path $directory 'openvpn.exe'
    [IO.File]::WriteAllBytes($fake,[byte[]](0x4d,0x5a,0,0))
    $rejected=$false
    try { & $module {param($p) Read-PinnedImage -Path $p} $fake | Out-Null } catch { $rejected=$true }
    Assert-Check $rejected 'fixture-truncated-pe-refused'
    foreach($path in @('openvpn.exe','\\localhost\share\openvpn.exe','C:\OpenVPN Connect\openvpn.exe','C:\lab\..\openvpn.exe','C:\lab\openvpn.exe:payload')){
        $rejected=$false
        try { & $module {param($p) Read-PinnedImage -Path $p} $path | Out-Null } catch { $rejected=$true }
        Assert-Check $rejected 'fixture-untrusted-path-refused'
    }
} finally {
    # Chemins exacts créés ci-dessus, aucune suppression récursive.
    Remove-Item -LiteralPath (Join-Path $directory 'openvpn.exe') -Force
    Remove-Item -LiteralPath $directory
}

if($NativeCommunity){
    if(-not $ExpectedSha256){throw 'Native Community requires approved digest'}
    $processesBefore=@(Get-Process -Name openvpn -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
    $routesBefore=Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric | ConvertTo-Json -Compress
    $inventory=Get-KvpOpenVpnWindowsInventory -Scope LAB_ONLY -ExpectedSha256 $ExpectedSha256
    Assert-Check ($inventory.BinaryStatus -eq 'Observed') 'native-community-observed'
    Assert-Check ($inventory.Binary.Sha256 -eq $ExpectedSha256) 'native-community-approved-digest'
    Assert-Check ($inventory.Binary.Publisher -ceq 'OpenVPN Inc.' -and $inventory.Binary.SignatureStatus -eq 'Valid') 'native-community-authenticode-publisher'
    Assert-Check ($inventory.Binary.ProductName -eq 'OpenVPN') 'native-community-product'
    Assert-Check ($inventory.DependencyStatus -eq 'ObservedDirectoryOnly' -and @($inventory.DirectoryDependencies).Count -gt 0) 'native-community-directory-dependencies-only'
    Assert-Check ($inventory.ServiceStatus -eq 'Observed' -and $inventory.DriverStatus -eq 'Observed' -and $inventory.AdapterStatus -eq 'Observed') 'native-community-os-observations'
    Assert-Check ($inventory.Readiness -eq 'AdmissionDenied' -and -not $inventory.LaunchEnabled -and $inventory.Connection -eq 'Unknown') 'native-community-admission-still-denied'
    $mismatch=Get-KvpOpenVpnWindowsInventory -Scope LAB_ONLY -ExpectedSha256 ('0'*64)
    Assert-Check ($mismatch.Blockers -contains 'ImageDigestMismatch' -and -not $mismatch.LaunchEnabled) 'native-community-wrong-digest-denied'
    $processesAfter=@(Get-Process -Name openvpn -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
    Assert-Check (($processesBefore -join ',') -ceq ($processesAfter -join ',')) 'native-community-no-process-created'
    $routesAfter=Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric | ConvertTo-Json -Compress
    Assert-Check ($routesBefore -ceq $routesAfter) 'native-community-routes-unchanged'
}
[pscustomobject]@{Schema='kvp.openvpn.windows.inventory.tests.v1';ObservedAtUtc=[datetime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;NativeCommunity=[bool]$NativeCommunity;Passed=$checks.Count;Checks=@($checks.ToArray())} | ConvertTo-Json -Depth 4
