param([string]$LinuxTarget = '/tmp/kvp-dual-v3-target')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$linuxRoot = (& wsl.exe --exec wslpath -a $root).Trim()
if ($LASTEXITCODE -ne 0 -or -not $linuxRoot.StartsWith('/')) { throw 'Conversion du chemin WSL impossible.' }
$cargoCache = (& wsl.exe --exec wslpath -a (Join-Path $env:USERPROFILE '.cargo')).Trim()
if ($LASTEXITCODE -ne 0 -or -not $cargoCache.StartsWith('/')) { throw 'Cache Cargo absent.' }
& wsl.exe --cd $linuxRoot --exec env "CARGO_HOME=$cargoCache" "CARGO_TARGET_DIR=$LinuxTarget" cargo build -p kvp-server --bin kvp-server-lab --offline --locked
if ($LASTEXITCODE -ne 0) { throw "Compilation serveur Linux échouée : $LASTEXITCODE" }
& dotnet run --project (Join-Path $PSScriptRoot 'DualV3.csproj') -c Release -- "$linuxRoot/lab/interop/tests/dual_v3_server.py" "$LinuxTarget/debug/kvp-server-lab"
if ($LASTEXITCODE -ne 0) { throw "Interop V3 deux clients échouée : $LASTEXITCODE" }
