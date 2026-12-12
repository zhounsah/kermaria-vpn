# Local signed-policy fixture. No driver, installed service or external listener.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$CargoTargetDirectory
)

$ErrorActionPreference = 'Stop'
$output = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CargoTargetDirectory)
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$fixture = Join-Path $repo 'crates/kvp-server/tests'
$source = Join-Path $output 'ssl_tls_fabric_and_profile.rs'
$original = Get-Content -LiteralPath (Join-Path $fixture 'ssl_tls_fabric.rs') -Raw
$profile = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'profile_wss_fabric.rs') -Raw
[IO.File]::WriteAllText($source, $original + [Environment]::NewLine + $profile)
$support = (New-Item -ItemType Directory -Path (Join-Path $output 'support')).FullName
Copy-Item -LiteralPath (Join-Path $fixture 'support/ipv6_frames.rs') -Destination $support

Push-Location -LiteralPath $repo
try {
    $metadata = cargo test --locked --offline --release -j 1 -p kvp-server --test ssl_tls_fabric --no-run `
        --message-format=json --target-dir $target | ForEach-Object { ConvertFrom-Json $_ }
    if ($LASTEXITCODE) { throw 'TLS fabric dependency build failed.' }
    $binary = Join-Path $output 'profile_wss_fabric.exe'
    $dependencies = Join-Path $target 'release/deps'
    $compiler = @('--edition=2021','--test','-D','warnings','-O','-L',"dependency=$dependencies",'-o',$binary)
    $libraries = @(
        'kvp_server','kvp_policy','rcgen','ring','tempfile','serde_json','rustls',
        'kvp_transport_quic','tokio','tokio_rustls','tokio_tungstenite','futures_util','kvp_protocol'
    )
    foreach ($name in $libraries) {
        $library = @($metadata | Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -eq $name } |
            ForEach-Object filenames | Where-Object { $_.EndsWith('.rlib') })
        if ($library.Count -ne 1) { throw "Expected a unique library for $name." }
        $compiler += @('--extern',"$name=$($library[0])")
    }
    $paths = $metadata | Where-Object reason -eq 'build-script-executed' |
        ForEach-Object linked_paths | Where-Object { $_ } | Sort-Object -Unique
    foreach ($path in $paths) { $compiler += @('-L',$path) }
    & rustc @compiler $source
    if ($LASTEXITCODE) { throw 'WSS profile build failed.' }
    $raw = & $binary profile_tls_wss_receipt_windows --exact --nocapture
    if ($LASTEXITCODE) { throw 'WSS profile failed.' }
    $csv = @($raw | Where-Object { $_ -match '^(pass,transport,|[1-3],(tls|wss|wss-nodelay),)' })
    if ($csv.Count -ne 19) { throw 'WSS profile did not yield 18 directional windows.' }
    $report = Join-Path $output 'wss-loopback.csv'
    $csv | Set-Content -LiteralPath $report -Encoding UTF8
    $report
}
finally {
    Pop-Location
}
