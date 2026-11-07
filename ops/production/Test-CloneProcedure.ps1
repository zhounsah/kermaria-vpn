$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\CloneCommon.ps1"
function Assert-Throws([scriptblock]$Action) { $thrown = $false; try { & $Action } catch { $thrown = $true }; if (-not $thrown) { throw 'Refus attendu absent.' } }
$root = Join-Path ([IO.Path]::GetTempPath()) ('kvp-clone-test-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $pkg = Join-Path $root 'package'
    New-Item -ItemType Directory -Path $pkg | Out-Null
    [IO.File]::WriteAllText((Join-Path $pkg 'Kermaria.ControlApi.exe'), 'fixture')
    [IO.File]::WriteAllText((Join-Path $pkg 'other.dll'), 'fixture2')
    $manifest = Join-Path $root 'manifest.json'
    & "$PSScriptRoot\New-CloneManifest.ps1" -PackageDirectory $pkg -ManifestPath $manifest | Out-Null
    $hash = (Get-FileHash $manifest -Algorithm SHA256).Hash
    Assert-Manifest $pkg $manifest $hash
    Assert-Throws { Assert-Manifest $pkg $manifest ('0' * 64) }
    [IO.File]::WriteAllText((Join-Path $pkg 'other.dll'), 'modified')
    Assert-Throws { Assert-Manifest $pkg $manifest $hash }
    [IO.File]::WriteAllText((Join-Path $pkg 'other.dll'), 'fixture2')
    [IO.File]::WriteAllText((Join-Path $pkg 'extra.dll'), 'extra')
    Assert-Throws { Assert-Manifest $pkg $manifest $hash }
    Assert-Throws { & "$PSScriptRoot\New-CloneManifest.ps1" -PackageDirectory $pkg -ManifestPath (Join-Path $pkg 'inside.json') }
    $savedName = $env:COMPUTERNAME
    try {
        $env:COMPUTERNAME = 'KVP-TEST-CLONE'
        function Get-CimInstance { [pscustomobject]@{ PartOfDomain = $false } }
        function Get-ItemProperty { [pscustomobject]@{ MachineGuid = '11111111-1111-1111-1111-111111111111' } }
        function Get-NetRoute { @() }
        Assert-CloneIdentity 'KVP-TEST-CLONE' '11111111-1111-1111-1111-111111111111'
        Assert-Throws { Assert-CloneIdentity 'KERMARIA-SRV-24' '11111111-1111-1111-1111-111111111111' }
        Assert-Throws { Assert-CloneIdentity 'KVP-TEST-CLONE' '22222222-2222-2222-2222-222222222222' }
        function Get-NetRoute { [pscustomobject]@{ DestinationPrefix = '0.0.0.0/0' } }
        Assert-Throws { Assert-CloneIdentity 'KVP-TEST-CLONE' '11111111-1111-1111-1111-111111111111' }
        function Get-CimInstance { [pscustomobject]@{ PartOfDomain = $true } }
        Assert-Throws { Assert-CloneIdentity 'KVP-TEST-CLONE' '11111111-1111-1111-1111-111111111111' }
        function Get-NetTCPConnection { [pscustomobject]@{ LocalPort = 5443; LocalAddress = '0.0.0.0'; OwningProcess = 42 } }
        Assert-Throws { Assert-FreePorts 5088 5443 42 }
        function Get-NetTCPConnection { [pscustomobject]@{ LocalPort = 5088; LocalAddress = '127.0.0.1'; OwningProcess = 42 } }
        Assert-FreePorts 5088 5443 42
        Assert-Throws { Assert-FreePorts 5088 5443 43 }
    } finally { $env:COMPUTERNAME = $savedName }
    $tokens = $null; $errors = $null
    Get-ChildItem $PSScriptRoot -Filter '*.ps1' | ForEach-Object {
        [Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$tokens,[ref]$errors) | Out-Null
        if ($errors.Count) { throw "Erreur de syntaxe : $($_.Name)" }
    }
    foreach ($name in @('Test-CloneReadiness.ps1','CloneCommon.ps1')) {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $name),[ref]$tokens,[ref]$errors)
        $commands = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        if (@($commands | Where-Object { $_ -match '^(sc(\.exe)?|Start-Service|Stop-Service|Set-Service|New-Service|Remove-Service|Set-Item.*|Remove-Item|Copy-Item|Move-Item|New-Item|Invoke-RestMethod|Invoke-WebRequest)$' }).Count) { throw "Commande interdite dans $name" }
    }
    Write-Output 'PASS : manifeste, altérations, identité clone, routes, conflits TCP et syntaxe (doubles locaux).'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
