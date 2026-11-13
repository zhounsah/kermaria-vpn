# Opération autorisée uniquement sur les deux VM DEV, après preuves GPG et rollback.
param([Parameter(Mandatory=$true)][pscredential]$GuestCredential,
      [Parameter(Mandatory=$true)][ValidateSet('KVP-P10-WPF-NATIVE-20261105','KVP-P10-SERVER')][string]$VmName)
$ErrorActionPreference='Stop'
$short=if($VmName -eq 'KVP-P10-SERVER'){'server'}else{'wpf'}
$proof=Get-Content (Join-Path $PSScriptRoot "rollback-verified-$short.json") | ConvertFrom-Json
$checkpoint=Get-Content (Join-Path $PSScriptRoot "rollback-created-$short.json") | ConvertFrom-Json
$provenance=Get-Content (Join-Path $PSScriptRoot 'provenance.json') | ConvertFrom-Json
if(-not $proof.WitnessAbsent -or -not $proof.RestoredCredentialAccepted -or -not $proof.CommunityAbsent -or
    $provenance.GpgExitCode -ne 0 -or $provenance.GpgPrimaryFingerprint -ne 'F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7' -or
    $provenance.AuthenticodeStatus -ne 'Valid'){throw 'Installation prerequisite missing'}
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $VmName,$checkpoint.VmId,$checkpoint.CheckpointId,$GuestCredential -ScriptBlock {
    param($name,$id,$checkpointId,$credential)
    $ErrorActionPreference='Stop'
    $vm=Get-VM -Id $id
    if($vm.Name -ne $name -or $vm.State -ne 'Running'){throw 'VM identity/state mismatch'}
    if(@(Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId).Count -ne 1){throw 'Rollback checkpoint missing'}
    foreach($nic in Get-VMNetworkAdapter -VM $vm){if((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private'){throw 'Non-private switch'}}
    $stage=Join-Path $env:LOCALAPPDATA 'KermariaVPN\OpenVPNDevQual20261106'
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $msi=Join-Path $stage 'OpenVPN-2.7.8-I002-amd64.msi'
    if(-not(Test-Path -LiteralPath $msi)){Invoke-WebRequest -UseBasicParsing -Uri 'https://build.openvpn.net/downloads/releases/OpenVPN-2.7.8-I002-amd64.msi' -OutFile $msi}
    $expected='33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F'
    $signature=Get-AuthenticodeSignature -LiteralPath $msi
    if((Get-FileHash $msi -Algorithm SHA256).Hash -ne $expected -or $signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'OpenVPN Inc.'){throw 'Host MSI provenance mismatch'}
    $session=New-PSSession -VMId $vm.Id -Credential $credential
    try {
        Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference='Stop'
            $principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
            if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Existing administrative token required'}
            if(-not (Confirm-SecureBootUEFI) -or (Get-Volume -DriveLetter C).SizeRemaining -lt 5GB){throw 'Guest safety preflight failed'}
            if(@(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count -ne 0){throw 'Default route present'}
            if(Test-Path 'C:\Program Files\OpenVPN'){throw 'Existing OpenVPN directory; no overwrite'}
            if(@(Get-Service | Where-Object Name -like 'OpenVPN*').Count -ne 0){throw 'Existing OpenVPN service'}
            New-Item -ItemType Directory -Path C:\LAB_ONLY\KVP-OpenVPN-20261106 -Force | Out-Null
        }
        Copy-Item -LiteralPath $msi -Destination 'C:\LAB_ONLY\KVP-OpenVPN-20261106\OpenVPN-2.7.8-I002-amd64.msi' -ToSession $session
        Invoke-Command -Session $session -ArgumentList $expected -ScriptBlock {
            param($expected)
            $ErrorActionPreference='Stop'
            $msi='C:\LAB_ONLY\KVP-OpenVPN-20261106\OpenVPN-2.7.8-I002-amd64.msi'
            $sig=Get-AuthenticodeSignature -LiteralPath $msi
            # Invités privés : validation Windows locale, aucune racine importée.
            if((Get-FileHash $msi -Algorithm SHA256).Hash -ne $expected -or $sig.Status -ne 'Valid' -or
                $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'OpenVPN Inc.'){throw 'Guest MSI provenance unavailable'}
            $args='/i "'+$msi+'" /qn /norestart REBOOT=ReallySuppress ADDLOCAL=OpenVPN,OpenVPN.Service,Drivers,Drivers.TAPWindows6 /L*v "C:\LAB_ONLY\KVP-OpenVPN-20261106\install.log"'
            $process=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $args -WindowStyle Hidden -PassThru -Wait
            $code=$process.ExitCode
            [pscustomobject]@{ObservedAtUtc=[datetime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;MsiSha256=$expected;MsiSignature=[string]$sig.Status;MsiPublisher=$sig.SignerCertificate.GetNameInfo('SimpleName',$false);Features='OpenVPN,OpenVPN.Service,Drivers,Drivers.TAPWindows6';ExitCode=$code;CommunityPresent=Test-Path 'C:\Program Files\OpenVPN\bin\openvpn.exe';RebootRequired=($code -eq 3010)}
            if($code -notin @(0,3010)){throw 'MSI installation failed; preserve logs and checkpoint'}
        }
    } finally { Remove-PSSession -Session $session }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
