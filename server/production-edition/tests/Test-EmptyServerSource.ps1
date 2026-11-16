$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '../install'
$scratch=Join-Path (Join-Path ((Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path) '.codex/neutral-install-20261116') ('kvp-empty-test-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    Copy-Item (Join-Path $source 'Install-EmptyServer.ps1'),(Join-Path $source 'ManagementEndpoint.ps1') $scratch
    Set-Content (Join-Path $scratch 'Verify-ProductionBundle.ps1') 'if ($global:rejectBundle) { throw "Simulated signature rejection" }; $global:verifiedBundle=$true'
    $bundle=Join-Path $scratch 'bundle.zip'
    Set-Content $bundle 'fixture only'
    $installer=Join-Path $scratch 'Install-EmptyServer.ps1'
    $installParams=@{Bundle=$bundle;ExpectedCommit='fixture';ExpectedSignerCertificateSha256=('a'*64);ReleaseDirectory=(Join-Path $scratch 'release');DataDirectory=(Join-Path $scratch 'data');ManagementUrl='http://127.0.0.1:18888'}
    function Get-Service { if ($global:existingService) { [pscustomobject]@{Name='KermariaVpnServerManagement'} } }
    function Assert-Rejected([scriptblock]$Action,[string]$Expected) {
        try { & $Action | Out-Null } catch { if ($_.Exception.Message -like "*$Expected*") { return }; throw }
        throw "Expected rejection: $Expected"
    }
    $global:verifiedBundle=$false
    $result=& $installer @installParams
    if (-not $global:verifiedBundle -or $result.status -cne 'EMPTY_INSTALL_PREFLIGHT_ONLY' -or $result.dataAdmission -ne $false -or $result.networkObjects.Count -ne 0 -or $result.servicesChanged -ne $false) { throw 'Empty validation contract failed' }
    $global:verifiedBundle=$false
    $result=& $installer @installParams -OwnerApproval 'unused' -OwnerApprovalSha256 'legacy-unused'
    if (-not $global:verifiedBundle -or $result.status -cne 'EMPTY_INSTALL_PREFLIGHT_ONLY') { throw 'Deprecated arguments affected validation' }
    New-Item -ItemType Directory $installParams.DataDirectory | Out-Null
    if ((& $installer @installParams).status -cne 'EMPTY_INSTALL_PREFLIGHT_ONLY') { throw 'Existing empty data directory refused' }
    $dataEntry=Join-Path $installParams.DataDirectory 'retained.txt'
    Set-Content $dataEntry 'preserved data'
    foreach ($operation in @('Validate','Install')) {
        Assert-Rejected { & $installer @installParams -Operation $operation } 'PreserveExistingData'
    }
    Assert-Rejected { & $installer @installParams -PreserveExistingData:$false } 'PreserveExistingData'
    $reuse=& $installer @installParams -PreserveExistingData
    if ($reuse.status -cne 'DATA_REUSE_INSTALL_PREFLIGHT_ONLY' -or $null -ne $reuse.networkObjects -or (Get-Content $dataEntry -Raw).Trim() -cne 'preserved data') { throw 'Explicit reuse must preserve data without claiming an empty configuration' }
    (Get-Item -LiteralPath $dataEntry).Attributes='Hidden'
    Assert-Rejected { & $installer @installParams } 'PreserveExistingData'
    (Get-Item -LiteralPath $dataEntry -Force).Attributes='Normal'
    Remove-Item -LiteralPath $dataEntry
    New-Item -ItemType Directory (Join-Path $installParams.DataDirectory 'retained-directory') | Out-Null
    Assert-Rejected { & $installer @installParams } 'PreserveExistingData'
    Remove-Item -LiteralPath (Join-Path $installParams.DataDirectory 'retained-directory')
    Remove-Item -LiteralPath $installParams.DataDirectory
    Set-Content $installParams.DataDirectory 'not a directory'
    Assert-Rejected { & $installer @installParams -PreserveExistingData } 'directory'
    Remove-Item -LiteralPath $installParams.DataDirectory
    $global:rejectBundle=$true
    Assert-Rejected { & $installer @installParams } 'Simulated signature rejection'
    $global:rejectBundle=$false
    $global:existingService=$true
    Assert-Rejected { & $installer @installParams } 'Existing service'
    Assert-Rejected { & $installer @installParams -PreserveExistingData } 'Existing service'
    $global:existingService=$false
    $release=$installParams.ReleaseDirectory; $data=$installParams.DataDirectory
    foreach ($pair in @(@($release,$release),@($release,(Join-Path $release 'data')),@((Join-Path $data 'release'),$data))) {
        $installParams.ReleaseDirectory=$pair[0]; $installParams.DataDirectory=$pair[1]
        Assert-Rejected { & $installer @installParams } 'separate'
        Assert-Rejected { & $installer @installParams -PreserveExistingData } 'separate'
    }
    $installParams.ReleaseDirectory=$release; $installParams.DataDirectory=$data
    New-Item -ItemType Directory $release | Out-Null
    Assert-Rejected { & $installer @installParams } 'Fresh release'
    $text=Get-Content $installer -Raw
    if ($text -notmatch 'WindowsBuiltInRole\]::Administrator' -or $text -notmatch 'New-Service\b[^\r\n]*-StartupType Manual' -or $text -match '(?m)^\s*Start-Service\b') { throw 'Installation service guards changed' }
    'PASS: absent/empty/populated data, explicit reuse, both operation guards, verifier and service guards (simulated; no install)'
} finally {
    Remove-Variable verifiedBundle,rejectBundle,existingService -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
