# Corrélation hors ligne : la vérification cryptographique est celle du
# contrôleur natif ; ce script relie document, bail et instants du relevé.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference='Stop'
$record=Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
if($record.Scenario -ne 'Revoke' -or $null -ne $record.Failure){throw 'Successful native revocation record required'}
function Read-Document($envelopeText){
    $envelope=$envelopeText | ConvertFrom-Json
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($envelope.document)) | ConvertFrom-Json
}
function Read-Instant($value){
    # Les versions récentes de ConvertFrom-Json matérialisent les ISO UTC en
    # DateTime. Ne pas les convertir en texte local puis appeler Parse().
    if($value -is [datetimeoffset]){return $value}
    if($value -is [datetime]){return [DateTimeOffset]::new($value)}
    [DateTimeOffset]::Parse([string]$value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)
}
$active=Read-Document $record.Admission.Records.server.Envelope
$revoked=Read-Document $record.Admission.RevokedEnvelope
if($revoked.revision -le $active.revision -or @($revoked.revoked_subjects).Count -ne 2 -or @($revoked.openvpn_tunnels).Count -ne 0){throw 'Revocation document does not remove the active permissions'}
foreach($permission in $active.openvpn_tunnels){
    if($permission.certificate_sha256 -notin $revoked.revoked_subjects){throw 'Active certificate not revoked'}
}
$timing=@(foreach($side in 'server','wpf'){
    $entries=@($record.Revocation | Where-Object Side -eq $side)
    if($entries.Count -ne 1){throw 'Revocation timing absent or ambiguous'}
    $entry=$entries[0]
    $published=Read-Instant $entry.PublishedUtc
    $exited=Read-Instant $entry.ExitUtc
    $remaining=[double]$record.Admission.Records.$side.Expires-($published.ToUnixTimeMilliseconds()/1000.0)
    $elapsed=($exited-$published).TotalMilliseconds
    if($remaining -le 0 -or $remaining -gt 90 -or $elapsed -lt 0 -or $elapsed -gt 12000 -or [Math]::Abs($elapsed-$entry.ElapsedMilliseconds) -gt 1){throw 'Revocation outside active lease or inconsistent timing'}
    [pscustomobject]@{Side=$side;ActiveLeaseRemainingAtPublicationSeconds=$remaining;ElapsedMilliseconds=$entry.ElapsedMilliseconds}
})
[pscustomobject]@{Result='PASS';ActivePolicyRevision=$active.revision;RevokedPolicyRevision=$revoked.revision;RevokedSubjects=@($revoked.revoked_subjects).Count;RemainingTunnelPermissions=@($revoked.openvpn_tunnels).Count;Timing=$timing}
