param([string]$LinuxTarget = '/tmp/kvp-real-interop-target')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$linuxRoot = (& wsl.exe --exec wslpath -a $root).Trim()
if ($LASTEXITCODE -ne 0 -or -not $linuxRoot.StartsWith('/')) { throw 'Conversion du chemin WSL impossible.' }
$cargoHome = (& wsl.exe --exec wslpath -a (Join-Path $env:USERPROFILE '.cargo')).Trim()
if ($LASTEXITCODE -ne 0 -or -not $cargoHome.StartsWith('/')) { throw 'Cache Cargo absent.' }
& wsl.exe --cd $linuxRoot --exec env "CARGO_HOME=$cargoHome" "CARGO_TARGET_DIR=$LinuxTarget" cargo build -p kvp-server --bin kvp-server-lab --offline --locked
if ($LASTEXITCODE -ne 0) { throw "Compilation serveur Linux échouée : $LASTEXITCODE" }
& dotnet run --project (Join-Path $PSScriptRoot 'Interop.csproj') -c Release -- '--full-wsl' "$linuxRoot/lab/interop/full_server_wsl.py" "$LinuxTarget/debug/kvp-server-lab"
if ($LASTEXITCODE -ne 0) { throw "Interop serveur complet échouée : $LASTEXITCODE" }
