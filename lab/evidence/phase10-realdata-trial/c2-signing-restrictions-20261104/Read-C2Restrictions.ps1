$ErrorActionPreference = 'Stop'
$cred = Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPC2Disposable.cred.xml'
$vmId = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'

$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$vmId,$checkpointId -ScriptBlock {
    param($cred,$vmId,$checkpointId)
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Id $vmId
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running') { throw 'C2 identity/state mismatch' }
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    if ($nic.Count -ne 1 -or $nic[0].SwitchName -ne 'vSwitch-KVP-P10-B' -or $nic[0].MacAddress -ne '00155D00D44E') { throw 'C2 NIC mismatch' }
    $switch = Get-VMSwitch -Name $nic[0].SwitchName
    if ($switch.SwitchType -ne 'Private' -or $switch.Id -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96') { throw 'C2 switch mismatch' }
    if (-not (Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId)) { throw 'C2 checkpoint missing' }
    $guest = Invoke-Command -VMId $vmId -Credential $cred -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $os = Get-CimInstance Win32_OperatingSystem
        $bcdOutput = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $bcdCode = $LASTEXITCODE
        try { $deviceGuard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning,CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus } catch { $deviceGuard = [pscustomobject]@{ Error=$_.Exception.GetType().Name } }
        try { $hvci = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction Stop | Select-Object Enabled,WasEnabledBy,EnabledBootId } catch { $hvci = $null }
        $ciPath = 'C:\Windows\System32\CodeIntegrity\CiPolicies\Active'
        $ciPolicies = if (Test-Path -LiteralPath $ciPath) { @(Get-ChildItem -LiteralPath $ciPath -File | Select-Object Name,Length) } else { @() }
        $bitlocker = Get-BitLockerVolume -MountPoint 'C:' | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage
        $package = 'C:\LAB_ONLY\DATA_TRIAL-25H2-stage-20261104'
        $files = foreach($name in @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys','kermariavpnlabdatatrial.cat')) {
            $path = Join-Path $package $name
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "C2 package missing: $name" }
            [pscustomobject]@{Name=$name;Length=(Get-Item -LiteralPath $path).Length;SHA256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash;Authenticode=(Get-AuthenticodeSignature -LiteralPath $path).Status.ToString()}
        }
        [pscustomobject]@{
            Utc=[DateTime]::UtcNow.ToString('o'); Computer=$env:COMPUTERNAME; OSVersion=$os.Version; Caption=$os.Caption;
            SecureBoot=(Confirm-SecureBootUEFI); BitLocker=$bitlocker; DeviceGuard=$deviceGuard; HVCIRegistry=$hvci;
            ActiveCiPolicies=$ciPolicies; PowerShellLanguageMode=$ExecutionContext.SessionState.LanguageMode.ToString();
            ExecutionPolicies=@(Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy);
            BcdCurrentExitCode=$bcdCode; BcdCurrent=$bcdOutput;
            TestSigningEntryPresent=($bcdOutput -match '(?im)^\s*testsigning\s+');
            NoIntegrityChecksEntryPresent=($bcdOutput -match '(?im)^\s*nointegritychecks\s+');
            KermariaPnp=@(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' } | Select-Object Status,Class,FriendlyName,InstanceId);
            Package=$files
        }
    }
    [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Host=$env:COMPUTERNAME;VMId=$vmId;CheckpointId=$checkpointId;VMState=$vm.State.ToString();SecureBootHost=(Get-VMFirmware -VM $vm).SecureBoot.ToString();TpmHost=(Get-VMSecurity -VM $vm).TpmEnabled;SwitchId=$switch.Id;NICMac=$nic[0].MacAddress;Guest=$guest}
}
$out = Join-Path $PSScriptRoot 'c2-restrictions.json'
$result | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $out -Encoding utf8
$result | Select-Object VMId,CheckpointId,SecureBootHost,TpmHost,@{N='GuestSecureBoot';E={$_.Guest.SecureBoot}},@{N='TestSigning';E={$_.Guest.TestSigningEntryPresent}},@{N='BcdCode';E={$_.Guest.BcdCurrentExitCode}},@{N='PnPCount';E={@($_.Guest.KermariaPnp).Count}} | ConvertTo-Json -Compress
