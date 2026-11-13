param(
    [Parameter(Mandatory)][string]$CredentialFile,
    [ValidateSet('C2','WPF')][string]$Target = 'C2',
    [Parameter(Mandatory)][ValidateSet('Connect','Disconnect','Status','ListProfiles')][string]$Operation,
    [ValidatePattern('^[A-Za-z0-9_-]{1,64}$')][string]$ProfileId,
    [Parameter(Mandatory)][string]$OutputFile
)
$ErrorActionPreference = 'Stop'
if (($Operation -eq 'Connect') -ne (-not [string]::IsNullOrEmpty($ProfileId))) { throw 'Profil requis uniquement pour Connect.' }
$credential = Import-Clixml -LiteralPath $CredentialFile
$vmId = if ($Target -eq 'C2') { '69cc8775-23ae-4651-90e7-1804cf8ad68b' } else { 'f3449f28-bf6d-44e1-9041-d376dcfae087' }
$expectedComputer = if ($Target -eq 'C2') { 'KVP-P10D-C2' } else { 'KVP-P10-WPF-05' }
$record = Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $credential,$Operation,$ProfileId,$vmId,$expectedComputer -ScriptBlock {
    param($guestCredential,$operationName,$selectedProfile,$targetId,$expectedName)
    Invoke-Command -VMId $targetId -Credential $guestCredential -ArgumentList $operationName,$selectedProfile,$expectedName -ScriptBlock {
        param($operationName,$selectedProfile,$expectedName)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne $expectedName) { throw 'Cible de laboratoire différente.' }
        $taskName = 'KVPN-V212-ControlProbe-20261108'
        $probe = 'C:\LAB_ONLY\KVP-V212-ACTIVE-20261108\secure\Kermaria.L3Active.ControlProbe.exe'
        $task = Get-ScheduledTask -TaskName $taskName
        if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $probe -or $task.Principal.LogonType -ne 'ServiceAccount') { throw 'Sonde locale préexistante différente.' }
        $arguments = if ($operationName -eq 'Connect') { "$operationName $selectedProfile" } else { $operationName }
        $action = New-ScheduledTaskAction -Execute $probe -Argument $arguments
        Set-ScheduledTask -TaskName $taskName -Action $action | Out-Null
        $started = [DateTimeOffset]::UtcNow
        Start-ScheduledTask -TaskName $taskName
        $resultFile = 'C:\ProgramData\KermariaVpnL3Active\control-probe-result.json'
        $reply = $null
        for ($attempt = 0; $attempt -lt 12; $attempt++) {
            Start-Sleep -Milliseconds 500
            if (Test-Path -LiteralPath $resultFile) {
                $candidate = Get-Content -LiteralPath $resultFile -Raw | ConvertFrom-Json
                if ([DateTimeOffset]::Parse($candidate.utc) -ge $started -and $candidate.operation -ceq $operationName) { $reply=$candidate; break }
            }
        }
        if ($null -eq $reply) { throw 'Aucune réponse native fraîche de la sonde locale.' }
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');computer=$env:COMPUTERNAME;control=$reply;taskResult=(Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult}
    }
}
$record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputFile -Encoding utf8
$record | ConvertTo-Json -Depth 8
