param([Parameter(Mandatory=$true)][string]$PackageDirectory)
$ErrorActionPreference = 'Stop'
# Contrôle en lecture seule : ce manifeste ne décrit que le paquet AVANT signature.
$expected = @(
    @{Name='KermariaVpnLabDataTrial.inf'; Size=1414; Hash='1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'},
    @{Name='KermariaVpnLabDataTrial.sys'; Size=73216; Hash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'},
    @{Name='kermariavpnlabdatatrial.cat'; Size=1285; Hash='BF64E94E198770FDC9FC4377F516669EDD53B56BCE38084680C3455751BF9FD4'}
)
$files = @(foreach ($entry in $expected) {
    $file = Get-Item -LiteralPath (Join-Path $PackageDirectory $entry.Name)
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash
    if ($file.Length -ne $entry.Size -or $hash -ne $entry.Hash) { throw "Empreinte ou taille inattendue : $($entry.Name)" }
    [pscustomobject]@{Name=$file.Name; Length=$file.Length; SHA256=$hash; Authenticode=[string](Get-AuthenticodeSignature -LiteralPath $file.FullName).Status}
})
[pscustomobject]@{ HistoricalFilesMatch=$true; InstallGate='NO_GO'; Reason='Fichiers historiques non signés ; ce contrôle ne valide ni signature ni retour arrière'; Files=$files } | ConvertTo-Json -Depth 4
