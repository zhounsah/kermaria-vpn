[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory,[switch]$UseExportEvidence)
$ErrorActionPreference = 'Stop'
$guest = Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'
$proofName = if ($UseExportEvidence) { 'local-export.json' } else { 'local-publish.json' }
$publish = @(Get-Content -LiteralPath (Join-Path $EvidenceDirectory $proofName) -Raw | ConvertFrom-Json)
$profile = @($publish | Where-Object step -CEQ 'L2Profile')
if ($profile.Count -ne 1 -or $profile[0].observedRevision -notmatch '^[1-9][0-9]{0,8}$' -or
    $profile[0].profileFile -cne "C:\Kermaria-P0-Staging\ssl-p0-l2-r$($profile[0].observedRevision).json" -or
    $profile[0].profileSha256 -notmatch '^[A-F0-9]{64}$') {
    throw 'Profil L2 exporté et application des droits non attestés.'
}
$public = & $guest -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $profile[0] -ScriptBlock {
    param($source)
    if ($source.observedRevision -notmatch '^[1-9][0-9]{0,8}$') { throw 'Révision de profil inattendue.' }
    $name = "ssl-p0-l2-r$($source.observedRevision).json"
    $path = Join-Path 'C:\Kermaria-P0-Staging' $name
    if ((Get-FileHash -LiteralPath $path).Hash -cne $source.profileSha256 -or (Get-Item -LiteralPath $path).Length -gt 65536) {
        throw 'Fichier de profil différent de la preuve.'
    }
    $bytes = [IO.File]::ReadAllBytes($path)
    [pscustomobject]@{content=[Convert]::ToBase64String($bytes); sha256=$source.profileSha256; name=$name}
}
$result = & $guest -Role Client -EvidenceDirectory $EvidenceDirectory -ArgumentList $public -ScriptBlock {
    param($incoming)
    $ErrorActionPreference = 'Stop'
    $dir = 'C:\Kermaria-P0-Staging'
    if ($incoming.name -notmatch '^ssl-p0-l2-r[1-9][0-9]{0,8}\.json$') { throw 'Nom de profil inattendu.' }
    $file = Join-Path $dir $incoming.name
    if ((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint -or
        -not (Get-Acl -LiteralPath $dir).AreAccessRulesProtected) { throw 'Répertoire de profil non protégé.' }
    if (-not (Test-Path -LiteralPath $file)) {
        [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($incoming.content))
    }
    if ((Get-FileHash -LiteralPath $file).Hash -cne $incoming.sha256) { throw 'Copie du profil client différente.' }
    $exe = 'C:\Program Files\Kermaria VPN\Client\Kermaria.L3Active.Client.exe'
    if ((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'Valid') { throw 'Assistant client signé absent.' }
    $sessions = & quser.exe
    if ($LASTEXITCODE -ne 0 -or -not ($sessions -match 'KvpP0Ui')) { throw 'Session graphique de recette indisponible.' }
    $name = 'KVP-SSL-P0-ClientImport'
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if (-not $task) {
        $action = New-ScheduledTaskAction -Execute $exe -Argument '--import-profile' -WorkingDirectory $dir
        $principal = New-ScheduledTaskPrincipal -UserId 'KVP-P0-CLIENT\KvpP0Ui' -LogonType Interactive -RunLevel Highest
        $task = Register-ScheduledTask -TaskName $name -Action $action -Principal $principal
    }
    if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -cne $exe -or
        $task.Actions[0].Arguments -cne '--import-profile' -or $task.Actions[0].WorkingDirectory -cne $dir -or
        $task.Principal.RunLevel -ne 'Highest') { throw 'Tâche graphique différente.' }
    Start-ScheduledTask -TaskName $name
    [pscustomobject]@{computer=$env:COMPUTERNAME; file=$file; sha256=$incoming.sha256; scheduledTask=$name}
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'client-import-opened.json') -Encoding utf8
$result | ConvertTo-Json -Depth 5
