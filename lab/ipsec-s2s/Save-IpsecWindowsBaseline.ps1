[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running' -or @(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'VM_OR_CHECKPOINT_MISMATCH' }
$cred = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$guest = Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
    $ErrorActionPreference = 'Stop'
    $setup = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
    $state = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State').ImageState
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or $state -cne 'IMAGE_STATE_COMPLETE' -or $setup.SystemSetupInProgress -ne 0 -or $setup.OOBEInProgress -ne 0) { throw 'WINDOWS_SETUP_INCOMPLETE' }
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or -not (Get-Tpm).TpmPresent) { throw 'GUEST_SCOPE_MISMATCH' }
    if (@(Get-Service -Name 'KermariaVpn*' -ErrorAction SilentlyContinue).Count -or (Test-Path 'C:\ProgramData\KermariaVPN') -or (Test-Path 'C:\Program Files\Kermaria VPN')) { throw 'PRODUCT_ALREADY_PRESENT' }
    $removed = 0
    foreach ($path in @('C:\Windows\Panther\unattend.xml','C:\Windows\Panther\Unattend\unattend.xml','C:\Windows\Panther\UnattendGC\unattend.xml')) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $file = Get-Item -LiteralPath $path
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ANSWER_FILE_REDIRECTED' }
        $content = [IO.File]::ReadAllText($path)
        if (-not $content.Contains('KvpIpsecAdmin') -and -not $content.Contains('KVP-S2S-WIN')) { throw 'ANSWER_FILE_NOT_OWNED' }
        Remove-Item -LiteralPath $path -Force
        $removed++
    }
    $guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    [pscustomobject]@{computer=$env:COMPUTERNAME;imageState=$state;domainJoined=$false;secureBoot=$true;tpm=$true;hvciRunning=($guard.SecurityServicesRunning -contains 2);answerFilesRemoved=$removed}
}
Stop-VM -VM $vm
$until = [datetime]::UtcNow.AddMinutes(5)
while ((Get-VM -Id $vm.Id).State -ne 'Off') { if ([datetime]::UtcNow -gt $until) { throw 'GRACEFUL_SHUTDOWN_TIMEOUT' }; Start-Sleep -Seconds 5 }
Checkpoint-VM -VM $vm -SnapshotName 'IPSEC-S2S-WINDOWS-CLEAN'
$checkpoint = @(Get-VMSnapshot -VM $vm -Name 'IPSEC-S2S-WINDOWS-CLEAN')
if ($checkpoint.Count -ne 1) { throw 'CHECKPOINT_NOT_CONFIRMED' }
Start-VM -VM $vm
[pscustomobject]@{utc=[datetime]::UtcNow.ToString('o');guest=$guest;vm=$vm.Name;vmId=$vm.Id;checkpoint=$checkpoint[0].Name;checkpointId=$checkpoint[0].Id;state=(Get-VM -Id $vm.Id).State.ToString()} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $root 'windows-baseline.json') -Encoding UTF8
