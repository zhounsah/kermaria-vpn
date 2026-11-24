#requires -Version 5.1
param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$RuntimeDirectory)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsSystem) { throw 'LocalSystem is required' }

$dir = (Get-Item -LiteralPath $RuntimeDirectory).FullName
$managementRegistration = Join-Path (Split-Path -Parent $dir) 'site-to-site-windows.json'
if (Test-Path -LiteralPath $managementRegistration) { return }

$config = Join-Path $dir 'strongswan.conf'
$command = Join-Path $dir 'swanctl.exe'
$socket = 'unix://' + ((Join-Path $dir 'vici.sock').Replace('\','/'))
$env:STRONGSWAN_CONF = $config
Add-Type -AssemblyName System.Security
$scope = [Security.Cryptography.DataProtectionScope]::LocalMachine
$enrollment = Join-Path $dir 'deployed-tunnel.dat'

function Invoke-Swanctl {
    param([string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $lines = @(& $command @Arguments --uri $socket 2>&1 | ForEach-Object { [string]$_ })
    [pscustomobject]@{ Code = $LASTEXITCODE; Lines = $lines }
}

$state = Invoke-Swanctl @('--list-sas')
if ($state.Code -ne 0) { throw 'Private VICI socket unavailable' }
if ($state.Lines -match ', INSTALLED, TUNNEL') { return }

$sealed = [IO.File]::ReadAllBytes($enrollment)
$plain = [Security.Cryptography.ProtectedData]::Unprotect($sealed, $null, $scope)
$temp = Join-Path $dir ('load-' + [Guid]::NewGuid().ToString('N') + '.conf')
try {
    $document = [Text.Encoding]::UTF8.GetString($plain) | ConvertFrom-Json
    if ($document.Child -cnotmatch '^kvp-[a-zA-Z0-9_-]{1,48}-net-1$' -or
        [string]::IsNullOrEmpty($document.Configuration)) { throw 'Invalid deployed IPsec enrollment' }
    [IO.File]::WriteAllText($temp, $document.Configuration, [Text.UTF8Encoding]::new($false))
    $result = Invoke-Swanctl @('--load-all', '--file', $temp, '--noprompt', '--clear')
    if ($result.Code -ne 0) { throw 'Protected IPsec configuration could not be loaded' }
}
finally {
    [Array]::Clear($plain, 0, $plain.Length)
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp }
}

if ((Invoke-Swanctl @('--initiate', '--child', $document.Child, '--timeout', '18')).Code -ne 0) {
    throw 'IPsec negotiation did not complete'
}
