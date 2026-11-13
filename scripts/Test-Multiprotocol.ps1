param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
if(-not $IsWindows){throw 'Windows requis pour cette recette locale.'}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(-not $output.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Nouveau dossier de preuves sous le worktree requis.'}
New-Item -ItemType Directory -Path $output | Out-Null
$checks=@(
    @{Name='service-build';Arguments=@('build','windows/client/Kermaria.ServiceHost','-c','Release','--nologo')},
    @{Name='sessions';Arguments=@('run','--project','windows/client/Kermaria.Agent.Tests','-c','Release','--','--multiprotocol')},
    @{Name='selection';Arguments=@('run','--project','windows/client/Kermaria.Agent.Tests','-c','Release','--no-build','--','--protocol-selection')},
    @{Name='grants';Arguments=@('run','--project','windows/client/Kermaria.Agent.Tests','-c','Release','--no-build','--','--native-grants')},
    @{Name='winsock-loopback-no-packets';Arguments=@('run','--project','windows/client/Kermaria.Agent.Tests','-c','Release','--no-build','--','--native-socket-binding')},
    @{Name='managed-grants';Arguments=@('run','--project','windows/client/Kermaria.ManagedNative.Tests','-c','Release')},
    @{Name='ras-fixtures';Arguments=@('run','--project','windows/client/Kermaria.NativeRas.Tests','-c','Release')},
    @{Name='wireguard-fixtures';Arguments=@('run','--project','windows/client/Kermaria.NativeWireGuard.Tests','-c','Release')},
    @{Name='agent-regression';Arguments=@('run','--project','windows/client/Kermaria.Agent.Tests','-c','Release','--no-build')}
)
$results=@()
Push-Location $root
try {
    foreach($check in $checks){
        $arguments=$check.Arguments
        & dotnet @arguments *> (Join-Path $output ($check.Name+'.txt'))
        $code=$LASTEXITCODE
        $results+=@{name=$check.Name;exitCode=$code}
        if($code -ne 0){throw "Échec de $($check.Name) : consulter la preuve locale."}
    }
}finally{
    $results|ConvertTo-Json -Depth 3|Set-Content -LiteralPath (Join-Path $output 'results.json')
    Pop-Location
}
Write-Output 'PASS : recette locale ; aucune session VPN ni VM démarrée.'
