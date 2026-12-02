[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$stage=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-staged.json') -Raw | ConvertFrom-Json
if($stage.computer -cne 'KVP-P0-CLIENT' -or $stage.operation -notmatch '^[a-f0-9]{32}$' -or $stage.guestDir -cne "C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-$($stage.operation)"){throw 'Reçu de staging invalide.'}
$out=Join-Path $EvidenceDirectory 'password-reconnect-transport-restored.json'
if(Test-Path -LiteralPath $out){throw 'Preuve de transport existante.'}
$request=@{directory=$stage.guestDir}
$result=& (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Client -EvidenceDirectory '.tmp/ssl-lead/receipts' -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference='Stop';$id=[guid]'517ae14c-abd5-4c58-9623-0ce297de9ea6';$path=Join-Path $request.directory 'transport-cut.jsonl'
    $matches=@(Get-NetAdapter -IncludeHidden | Where-Object {[guid]$_.InterfaceGuid -eq $id})
    if($matches.Count -ne 1 -or $matches[0].InterfaceDescription -notlike '*Hyper-V Network Adapter*'){throw 'Interface virtuelle P0 non confirmée.'}
    $adapter=$matches[0];$acted=$false
    if($adapter.Status -ne 'Up'){
        if($adapter.Status -ne 'Disabled' -or -not(Test-Path -LiteralPath $path -PathType Leaf)){throw 'État transport incertain ; aucune action.'}
        $entries=@(Get-Content -LiteralPath $path | ForEach-Object {$_ | ConvertFrom-Json})
        $disabled=@($entries | Where-Object step -CEQ 'disabled');$intent=@($entries | Where-Object step -CEQ 'cut_intent')
        if($intent.Count -ne 1 -or $disabled.Count -ne 1 -or $intent[0].detail.interface -cne $id.ToString('D')){throw 'Propriété de la coupure non confirmée.'}
        Enable-NetAdapter -InterfaceIndex $adapter.ifIndex -Confirm:$false -ErrorAction Stop;$acted=$true
        $deadline=[DateTime]::UtcNow.AddSeconds(20)
        do{$adapter=Get-NetAdapter -InterfaceIndex $adapter.ifIndex -IncludeHidden;if([guid]$adapter.InterfaceGuid -ne $id){throw 'Identité transport modifiée.'};if($adapter.Status -eq 'Up'){break};Start-Sleep -Seconds 1}while([DateTime]::UtcNow -lt $deadline)
    }
    if($adapter.Status -ne 'Up'){throw 'Retour du transport non confirmé.'}
    [pscustomobject]@{computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');interface=$id.ToString('D');status=$adapter.Status.ToString();reEnabled=$acted;journalPresent=(Test-Path -LiteralPath $path)}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding utf8
$result|ConvertTo-Json -Depth 6
