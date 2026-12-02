[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Server','Client','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference = 'Stop'
$receipt = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "vm-created-$Role.json") -Raw | ConvertFrom-Json
$name = 'KVP-SSL-P0-' + $Role.ToUpperInvariant()
$checkpoint = 'SSL-P0-WINDOWS-CLEAN'
$observation = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role $Role -EvidenceDirectory $EvidenceDirectory -ScriptBlock {
    $ErrorActionPreference = 'Stop'
    $system = Get-CimInstance Win32_OperatingSystem
    $identity = Get-CimInstance Win32_ComputerSystem
    $oobe = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
    $state = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State').ImageState
    if ($oobe.SystemSetupInProgress -ne 0 -or $oobe.OOBEInProgress -ne 0 -or $state -ne 'IMAGE_STATE_COMPLETE') {
        throw 'Installation Windows encore en cours.'
    }
    if ($identity.PartOfDomain -or [int]$system.BuildNumber -lt 26100 -or
        ($env:COMPUTERNAME -eq 'KVP-P0-CLIENT' -and $system.ProductType -ne 1) -or
        ($env:COMPUTERNAME -ne 'KVP-P0-CLIENT' -and $system.ProductType -ne 3)) {
        throw 'Édition ou configuration du Windows invité inattendue.'
    }
    if (-not (Confirm-SecureBootUEFI) -or -not (Get-Tpm).TpmPresent) {
        throw 'Démarrage sécurisé ou TPM indisponible.'
    }
    $productServices = @(Get-Service -Name 'KermariaVpn*' -ErrorAction SilentlyContinue)
    if ($productServices.Count -or (Test-Path -LiteralPath 'C:\ProgramData\KermariaVPN') -or
        (Test-Path -LiteralPath 'C:\Program Files\Kermaria VPN')) {
        throw 'Le produit est déjà présent sur cet invité.'
    }
    $builtIn = Get-LocalUser | Where-Object { $_.SID.Value.EndsWith('-500') }
    if (@($builtIn).Count -ne 1) { throw 'Compte Administrateur intégré non identifié.' }
    if ($builtIn.Enabled) { Disable-LocalUser -SID $builtIn.SID }
    $answerPaths = @(
        'C:\Windows\Panther\unattend.xml',
        'C:\Windows\Panther\Unattend\unattend.xml',
        'C:\Windows\Panther\UnattendGC\unattend.xml'
    )
    $cleared = 0
    foreach ($path in $answerPaths) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $file = Get-Item -LiteralPath $path
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Réponse de déploiement redirigée.' }
        $content = [IO.File]::ReadAllText($path)
        if (-not $content.Contains('KvpP0Admin') -and -not $content.Contains($env:COMPUTERNAME)) {
            throw 'Réponse de déploiement différente de celle du banc.'
        }
        Remove-Item -LiteralPath $path -Force
        $cleared++
    }
    $guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    [pscustomobject]@{
        computer = $env:COMPUTERNAME; build = $system.BuildNumber; version = $system.Version
        windows = $system.Caption; imageState = $state; domainJoined = $identity.PartOfDomain
        secureBoot = $true; tpm = $true; hvciRunning = $guard.SecurityServicesRunning -contains 2
        productPresent = $false; builtInAdministratorEnabled = (Get-LocalUser -SID $builtIn.SID).Enabled
        clearedAnswerFiles = $cleared
    }
}
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList ([guid]$receipt.id),$name,$checkpoint -ScriptBlock {
    param($id,$name,$checkpoint)
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Hôte Hyper-V différent.' }
    $vm = Get-VM -Id $id
    if ($vm.Name -cne $name -or $vm.State -ne 'Running') { throw 'Machine de recette non confirmée.' }
    if (@(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'Checkpoint antérieur présent. Vérifier son origine.' }
    Stop-VM -VM $vm
    if ((Get-VM -Id $id).State -ne 'Off') { throw 'Arrêt de la VM non confirmé.' }
    Checkpoint-VM -VM $vm -SnapshotName $checkpoint
    $snapshot = Get-VMSnapshot -VM $vm -Name $checkpoint
    if (@($snapshot).Count -ne 1) { throw 'Checkpoint non confirmé.' }
    Start-VM -VM $vm
    [pscustomobject]@{ vm = $name; vmId = $id; checkpoint = $snapshot.Name; checkpointId = $snapshot.Id
        createdAt = $snapshot.CreationTime.ToString('o'); state = (Get-VM -Id $id).State.ToString() }
}
$evidence = [ordered]@{ os = $observation; checkpoint = $result }
$evidence | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "baseline-$Role.json") -Encoding utf8
$evidence | ConvertTo-Json -Depth 6
