[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ProbeExe,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ProbeSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$TransportSha256,
    [Parameter(Mandatory)][System.Net.IPAddress]$LocalEndpoint,
    [Parameter(Mandatory)][System.Net.IPAddress]$PeerEndpoint
)
$ErrorActionPreference = 'Stop'
if (-not [IO.Path]::IsPathFullyQualified($ProbeExe)) { throw 'Chemin absolu du probe requis.' }
if ($LocalEndpoint.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
    $PeerEndpoint.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
    $LocalEndpoint.Equals($PeerEndpoint)) { throw 'Deux adresses IPv4 distinctes sont requises.' }
$probe = Get-Item -LiteralPath $ProbeExe
$transport = Get-Item -LiteralPath (Join-Path $probe.DirectoryName 'Kermaria.NativeGateway.Transport.dll')
foreach ($file in @($probe, $transport)) {
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Fichier du probe invalide.'
    }
}
if ((Get-FileHash -LiteralPath $probe.FullName -Algorithm SHA256).Hash -ne $ProbeSha256 -or
    (Get-FileHash -LiteralPath $transport.FullName -Algorithm SHA256).Hash -ne $TransportSha256) {
    throw 'Empreinte du probe ou du composant Transport différente de la version fournie.'
}
# Lecture BFE locale uniquement. Aucun secret, paquet, certificat ou adresse n'est écrit par le probe.
# Les ports NAT-T sont les nombres bruts des champs Win32, non une preuve par datagramme.
$json = & $probe.FullName '--observe-l2tp-ipsec' $LocalEndpoint.ToString() $PeerEndpoint.ToString()
if ($LASTEXITCODE -ne 0) { throw "Énumération IPsec impossible (sortie $LASTEXITCODE)." }
$result = $json | ConvertFrom-Json
if ($result.Schema -ne 'kermaria-l2tp-kernel-observation-v1' -or
    $result.PacketAssociationAvailable -ne $false) { throw 'Réponse de diagnostic inattendue.' }
$json
