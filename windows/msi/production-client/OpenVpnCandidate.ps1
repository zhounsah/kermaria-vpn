# Packaging helpers only. The worker is an owned source build, not Community itself.
function Assert-OpenVpnPackagingMode {
 param([bool]$Candidate, [bool]$LabOnly, [bool]$SkipTests, [bool]$Reboot, [bool]$Dirty, [string]$Scope)
 if ($Candidate -and ($LabOnly -or $SkipTests -or $Reboot -or $Dirty -or $Scope -cne 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED')) {
  throw 'OpenVPN LAB refuse SSL LabOnly, SkipTests, reboot, dirty et le scope préproduction.'
 }
}

function Invoke-OpenVpnMsiExtraction {
 param([string]$WixExe, [string]$Msi, [string]$Output, [string]$ProductVersion, [string]$SourceCommit, [string]$Root)
 & $WixExe msi decompile $Msi -o (Join-Path $Output 'msi-inspection.wxs') -x (Join-Path $Output 'msi-inspection')
 if ($LASTEXITCODE -ne 0) { throw 'Extraction MSI OpenVPN LAB échouée.' }
 & python -B (Join-Path $Root 'shared/packaging/Test-OpenVpnMsiExtraction.py') client $Output $ProductVersion $SourceCommit
 if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $Output 'extraction-verification.json') -PathType Leaf)) { throw 'Vérification extraction OpenVPN LAB échouée.' }
}

function Test-OpenVpnCompilationMode {
 param([string]$Root, [bool]$Candidate)
 # These are the three projects containing the conditional client code. Check
 # evaluation before publication so a missing opt-in or ambient symbol fails closed.
 foreach ($project in @('windows/client/Kermaria.Agent/Kermaria.Agent.csproj', 'shared/Kermaria.NetworkAccess/Kermaria.NetworkAccess.csproj', 'shared/Kermaria.ServiceProtocol/Kermaria.ServiceProtocol.csproj')) {
  $args = @('msbuild', (Join-Path $Root $project), '-nologo', '-getProperty:DefineConstants', '-p:Configuration=Release')
  $args += if ($Candidate) { '-p:KermariaOpenVpnCommunityCandidate=true' } else { '-p:KermariaOpenVpnCommunityCandidate=false' }
  $constants = @(& dotnet @args)
  if ($LASTEXITCODE -ne 0) { throw 'Évaluation MSBuild impossible ; paquet refusé.' }
  $hasSymbol = (($constants -join ';') -split ';' | Where-Object { $_.Trim() -ceq 'KVP_OPENVPN_CANDIDATE' }).Count -gt 0
  if ($hasSymbol -ne $Candidate) { throw "Symbole OpenVPN incohérent dans $project ; paquet refusé." }
 }
}

function Assert-OpenVpnWorkerNeutral {
 param([string]$Path, [string]$Root)
 $bytes = [IO.File]::ReadAllBytes($Path)
 $binary = [Text.Encoding]::Latin1.GetString($bytes)
 $identifiers = @($env:USERPROFILE, $env:USERNAME, $env:COMPUTERNAME, $Root) | Where-Object { $_ -and $_.Length -ge 4 } | Select-Object -Unique
 foreach ($identifier in $identifiers) {
  foreach ($value in @($identifier, $identifier.Replace('\','/'), ($identifier -replace '[^a-zA-Z0-9]', '_'))) {
   foreach ($encoding in @([Text.Encoding]::UTF8, [Text.Encoding]::Unicode)) {
    $needle = [Text.Encoding]::Latin1.GetString($encoding.GetBytes($value))
    if ($binary.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'Identifiant ou chemin local détecté dans le worker ; paquet refusé.' }
   }
  }
 }
}

function Build-OpenVpnCandidateWorker {
 param([string]$Root, [string]$Output, [string]$Payload)
 $cargoVersion = @(& cargo --version)
 if ($LASTEXITCODE -ne 0 -or $cargoVersion.Count -ne 1 -or $cargoVersion[0] -notmatch '^cargo [0-9]') { throw 'Cargo indisponible ou version invalide.' }
 $rustVersion = @(& rustc --version)
 if ($LASTEXITCODE -ne 0 -or $rustVersion.Count -ne 1 -or $rustVersion[0] -notmatch '^rustc [0-9]') { throw 'Rust indisponible ou version invalide.' }
 $rustInfo = @(& rustc -vV)
 if ($LASTEXITCODE -ne 0) { throw 'Cible Rust inaccessible.' }
 $hosts = @($rustInfo | Where-Object { $_ -match '^host: ' })
 if ($hosts.Count -ne 1 -or $hosts[0] -cnotmatch '^host: (x86_64-pc-windows-(msvc|gnu))$') { throw 'Toolchain Rust Windows x64 requis.' }
 $targetTriple = $Matches[1]
 $target = Join-Path $Output 'cargo-openvpn-worker'
 if (Test-Path -LiteralPath $target) { throw 'Répertoire de compilation worker neuf requis.' }
 $worker = Join-Path $target "$targetTriple/release/kvp-openvpn-client-worker.exe"
 $destination = Join-Path $Payload 'service/kvp-openvpn-client-worker.exe'
 if (Test-Path -LiteralPath $destination) { throw 'Worker préexistant refusé.' }
 # Do not place local build paths in the executable. Restore the calling shell's
 # flags afterward; encoded flags prevent whitespace in Windows paths splitting.
 $previous = $env:CARGO_ENCODED_RUSTFLAGS
 $previousFlags = $env:RUSTFLAGS
 try {
  $maps = @(@($Root, '/_src/kermaria'), @($Output, '/_build'), @($env:USERPROFILE, '/_user'), @($env:CARGO_HOME, '/_cargo'), @([IO.Path]::GetTempPath(), '/_temp'))
  # GNU linkers may emit absolute-path-derived symbols even after path remapping.
  $flags = @('-C', 'strip=symbols')
  foreach ($map in $maps) { if ($map[0]) { $flags += '--remap-path-prefix'; $flags += ("{0}={1}" -f [IO.Path]::GetFullPath($map[0]).TrimEnd('\','/'), $map[1]) } }
  $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
  $env:RUSTFLAGS = $null
  & cargo build --locked --offline --release --target $targetTriple --target-dir $target --manifest-path (Join-Path $Root 'crates/kvp-openvpn/Cargo.toml') --features community-worker --bin kvp-openvpn-client-worker | Out-Host
  if ($LASTEXITCODE -ne 0) { throw 'Compilation hors ligne du worker OpenVPN échouée ; paquet refusé.' }
 } finally {
  $env:CARGO_ENCODED_RUSTFLAGS = $previous
  $env:RUSTFLAGS = $previousFlags
 }
 $file = Get-Item -LiteralPath $worker -ErrorAction Stop
 if ($file.PSIsContainer -or $file.Length -le 0 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Worker compilé invalide.' }
 Assert-OpenVpnWorkerNeutral -Path $worker -Root $Root
 Copy-Item -LiteralPath $worker -Destination $destination -ErrorAction Stop
 if ((Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash) { throw 'Copie du worker incohérente.' }
 return [ordered]@{ source='crates/kvp-openvpn'; lock='crates/kvp-openvpn/Cargo.lock'; features=@('community-worker'); target=$targetTriple; profile='release'; locked=$true; offline=$true; cargo=$cargoVersion[0]; rustc=$rustVersion[0]; payload='service/kvp-openvpn-client-worker.exe'; unsigned_sha256=(Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash }
}
