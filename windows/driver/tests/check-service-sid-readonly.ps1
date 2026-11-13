<## LAB_ONLY : compare le SID calculé par Windows aux constantes du pilote.
Ce diagnostic ne lit aucun jeton de service et n'ouvre aucun périphérique. #>
$ErrorActionPreference = 'Stop'
$driver = Split-Path -Parent $PSScriptRoot
$source = Get-Content -Raw -LiteralPath (Join-Path $driver 'kvp_service_auth_lab.c')
$parts = foreach ($index in 0..5) {
    $pattern = '(?m)^\s*\*RtlSubAuthoritySid\(service_sid,\s*' + $index + '\)\s*=\s*(\d+)(?:UL)?;'
    $match = [regex]::Match($source, $pattern)
    if (-not $match.Success) { throw "Sous-autorité $index introuvable dans la source" }
    $match.Groups[1].Value
}
$sourceSid = 'S-1-5-' + ($parts -join '-')
$result = & sc.exe showsid KermariaVpnLabAgent
if ($LASTEXITCODE -ne 0) { throw "sc.exe showsid a échoué : $LASTEXITCODE" }
$matchesSid = [regex]::Matches(($result -join "`n"), 'S-1-5-80(?:-\d+){5}')
if ($matchesSid.Count -ne 1) { throw "SID Windows ambigu ou introuvable" }
$windowsSid = $matchesSid[0].Value
if ($sourceSid -cne $windowsSid) { throw "SID différent : source=$sourceSid Windows=$windowsSid" }
Write-Output "PASS : SID source et SID calculé par Windows identiques : $sourceSid"
Write-Output 'Limite : aucun jeton effectif de service, accès IPC ou pilote chargé vérifié.'
