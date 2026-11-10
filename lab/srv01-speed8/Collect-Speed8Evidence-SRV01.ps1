param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$ConfirmLab,
    [Parameter(Mandatory)][System.Management.Automation.PSCredential]$ClientCredential
)
$ErrorActionPreference = 'Stop'
$clientId = [guid]'d65dce9c-1f70-4285-b57d-f2cbeb847b72'
$serverId = [guid]'f4a2b1ce-d6e3-46c1-9318-7079afdd1765'
$private = 'F:\KermariaVPN\LAB-Speed8-20261110\SERVER\private'
$client = Get-VM -Id $clientId
$server = Get-VM -Id $serverId
if ($client.Name -ne 'KVP-SPEED8-CLIENT-20261110' -or $client.State -ne 'Running' -or
    $server.Name -ne 'KVP-SPEED8-SERVER-20261110' -or $server.State -ne 'Running' -or
    -not (Get-Acl -LiteralPath $private).AreAccessRulesProtected) {
    throw 'Identité, état ou protection LAB_ONLY inattendu.'
}
$dest = Join-Path $private ('evidence-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'))
if (Test-Path -LiteralPath $dest) { throw 'Destination déjà présente.' }
New-Item -ItemType Directory -Path $dest | Out-Null
$session = $null
try {
    $session = New-PSSession -VMId $clientId -Credential $ClientCredential
    foreach ($name in @('server-results.json', 'protocol-traces.log')) {
        # The client is only a transport: files are read in memory, with no
        # Linux or client filesystem write and no credentials in output.
        $item = Invoke-Command -Session $session -ArgumentList $name -ScriptBlock {
            param($FileName)
            $ip = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '198.18.90.2' -ErrorAction SilentlyContinue)
            if ($ip.Count -ne 1) { throw 'Adresse cliente LAB_ONLY absente ou ambiguë.' }
            if ($FileName -notin @('server-results.json', 'protocol-traces.log')) { throw 'Fichier refusé.' }
            $wc = New-Object Net.WebClient
            $wc.Proxy = $null
            try { [byte[]]$data = $wc.DownloadData(('http://198.18.90.1:8082/' + $FileName)) }
            finally { $wc.Dispose() }
            if ($data.Length -gt 16MB) { throw 'Fichier trop volumineux.' }
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $hash = ([BitConverter]::ToString($sha.ComputeHash($data))).Replace('-', '') }
            finally { $sha.Dispose() }
            [pscustomobject]@{ Base64 = [Convert]::ToBase64String($data); SHA256 = $hash; Length = $data.Length }
        }
        $file = Join-Path $dest $name
        [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($item.Base64))
        if ((Get-Item -LiteralPath $file).Length -ne $item.Length -or
            (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $item.SHA256) {
            throw 'Empreinte de transfert incorrecte.'
        }
    }
} finally {
    if ($null -ne $session) { Remove-PSSession -Session $session }
}
$results = Get-Content -LiteralPath (Join-Path $dest 'server-results.json') -Raw | ConvertFrom-Json
if ($results.scope -ne 'LAB_ONLY_HYPERV_GUEST' -or
    $results.resources.smbiosUuid -ne 'ee094c5c-0dd3-49cc-b040-d5a3a8811dea' -or
    $results.resources.logicalProcessors -ne 8) {
    throw 'Identité du JSON serveur incorrecte ; copie conservée pour diagnostic.'
}
$trace = Get-Content -LiteralPath (Join-Path $dest 'protocol-traces.log') -Raw
foreach ($marker in @('LAB_ONLY_SAMPLE_UTC=', 'IPSEC_SAS', 'WIREGUARD_HANDSHAKES', 'PPP_INTERFACES_AND_COUNTERS')) {
    if (-not $trace.Contains($marker)) { throw 'Journal incomplet ; copie conservée pour diagnostic.' }
}
[pscustomobject]@{
    Destination = $dest
    Records = @($results.speedtests).Count
    Files = @(Get-ChildItem -LiteralPath $dest -File | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; Bytes = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
    })
}
