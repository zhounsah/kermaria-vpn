param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$ConfirmLab,
    [Parameter(Mandatory)][string]$Destination
)
$ErrorActionPreference = 'Stop'

# Run only in the separately controlled Speed8 Windows client. The server's
# read-only endpoint accepts only the isolated client and server addresses.
$clientIp = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '198.18.90.2' -ErrorAction SilentlyContinue)
if ($clientIp.Count -ne 1) { throw 'Adresse cliente LAB_ONLY attendue absente ou ambiguë.' }
$dest = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $dest) { throw 'Destination déjà présente : aucun écrasement.' }
New-Item -ItemType Directory -Path $dest | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl.SetOwner($owner)
foreach ($sid in @($owner.Value, 'S-1-5-18', 'S-1-5-32-544')) {
    $rule = New-Object Security.AccessControl.FileSystemAccessRule(
        (New-Object Security.Principal.SecurityIdentifier($sid)),
        'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $dest -AclObject $acl
$fetch = New-Object Net.WebClient
$fetch.Proxy = $null
try {
    foreach ($name in @('server-results.json', 'protocol-traces.log')) {
        $fetch.DownloadFile(('http://198.18.90.1:8082/' + $name), (Join-Path $dest $name))
    }
} finally {
    $fetch.Dispose()
}
$results = Get-Content -LiteralPath (Join-Path $dest 'server-results.json') -Raw | ConvertFrom-Json
if ($results.scope -ne 'LAB_ONLY_HYPERV_GUEST' -or
    $results.resources.smbiosUuid -ne 'ee094c5c-0dd3-49cc-b040-d5a3a8811dea' -or
    $results.resources.logicalProcessors -ne 8) {
    throw 'Identité du JSON serveur incorrecte ; fichiers conservés pour diagnostic.'
}
$trace = Get-Content -LiteralPath (Join-Path $dest 'protocol-traces.log') -Raw
foreach ($marker in @('LAB_ONLY_SAMPLE_UTC=', 'IPSEC_SAS', 'WIREGUARD_HANDSHAKES', 'PPP_INTERFACES_AND_COUNTERS')) {
    if (-not $trace.Contains($marker)) { throw 'Journal de traces incomplet ; fichiers conservés pour diagnostic.' }
}
Get-ChildItem -LiteralPath $dest -File | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; Bytes = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
}
