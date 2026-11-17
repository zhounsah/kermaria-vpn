<## Compare les SID calculés par Windows aux trois identités de build du pilote.
Ce diagnostic ne lit aucun jeton de service et n'ouvre aucun périphérique. #>
$ErrorActionPreference = 'Stop'
$driver = Split-Path -Parent $PSScriptRoot
$source = Get-Content -Raw -LiteralPath (Join-Path $driver 'kvp_service_auth_lab.c')
$branches = [regex]::Match($source, '(?ms)^#if defined\(KVP_PRODUCTION_ADAPTER\) && KVP_PRODUCTION_ADAPTER\r?\n(?<production>.*?)^#elif defined\(KVP_LAB_MANAGED_TUNNEL_SERVICE\)\r?\n(?<managed>.*?)^#else\r?\n(?<lab>.*?)^#endif')
if (-not $branches.Success) { throw 'Sélecteur explicite production/LAB introuvable' }
$sidAuthority = [regex]::Matches($source, '(?m)^\s*\*RtlSubAuthoritySid\(service_sid,\s*0\)\s*=\s*80;')
if ($sidAuthority.Count -ne 1) { throw 'Autorité de SID de service invalide' }
foreach ($case in @(
    @{ Branch='production'; Service='KermariaVpnClientTunnel' },
    @{ Branch='managed'; Service='KermariaVpnTunnel' },
    @{ Branch='lab'; Service='KermariaVpnLabAgent' }
)) {
    $parts = @('80') + @(foreach ($index in 1..5) {
        $pattern = '(?m)^\s*\*RtlSubAuthoritySid\(service_sid,\s*' + $index + '\)\s*=\s*(\d+)(?:UL)?;'
        $values = [regex]::Matches($branches.Groups[$case.Branch].Value, $pattern)
        if ($values.Count -ne 1) { throw "Sous-autorité $index ambiguë ou absente : $($case.Branch)" }
        $values[0].Groups[1].Value
    })
    $sourceSid = 'S-1-5-' + ($parts -join '-')
    $result = & "$env:SystemRoot\System32\sc.exe" showsid $case.Service
    if ($LASTEXITCODE -ne 0) { throw "sc.exe showsid a échoué : $LASTEXITCODE" }
    $matchesSid = [regex]::Matches(($result -join "`n"), 'S-1-5-80(?:-\d+){5}')
    if ($matchesSid.Count -ne 1) { throw 'SID Windows ambigu ou introuvable' }
    $windowsSid = $matchesSid[0].Value
    if ($sourceSid -cne $windowsSid) { throw "SID différent : source=$sourceSid Windows=$windowsSid" }
    Write-Output "PASS : $($case.Service) : $sourceSid"
}
Write-Output 'Limite : aucun jeton effectif de service, accès IPC ou pilote chargé vérifié.'
