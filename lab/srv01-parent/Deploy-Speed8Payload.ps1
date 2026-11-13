param([Parameter(Mandatory)][ValidatePattern('^native-speed8-[0-9]{2}\.iso$')][string]$ImageName)
$ErrorActionPreference='Stop'
$runtime=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\client-protocols-20261110\lab-runtime'
$out=Join-Path $runtime 'hyperv-speed8'
$linux='/mnt/'+$out.Substring(0,1).ToLowerInvariant()+$out.Substring(2).Replace('\','/')
& wsl.exe -d Ubuntu-26.04 -- /var/tmp/kvp-native-protocols-20261110/tools/genisoimage -quiet -J -R -V KVPN_NATIVE_TEST -o "$linux/$ImageName" "$linux/payload"
if($LASTEXITCODE -ne 0){throw 'Creation ISO echouee'}
$credential=[pscredential]::new('.\Administrateur',(ConvertTo-SecureString ([IO.File]::ReadAllText((Join-Path $runtime 'windows-admin.secret')).Trim()) -AsPlainText -Force))
$session=New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try{
    $hostRoot='F:\KermariaVPN\LAB-Speed8-20261110\client'
    Copy-Item -LiteralPath (Join-Path $out $ImageName) -Destination "$hostRoot\$ImageName" -ToSession $session
    Copy-Item -LiteralPath (Join-Path $out 'bootstrap.ps1') -Destination "$hostRoot\bootstrap-speed8.ps1" -ToSession $session -Force
    Invoke-Command -Session $session -ArgumentList $credential,$ImageName -ScriptBlock {
        param($cred,$image)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'Hote different'}
        $v=Get-VM -Id d65dce9c-1f70-4285-b57d-f2cbeb847b72
        if($v.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $v.State -ne 'Running' -or $v.ProcessorCount -ne 8 -or $v.MemoryStartup -ne 4GB -or $v.DynamicMemoryEnabled){throw 'VM hors perimetre'}
        $nic=@(Get-VMNetworkAdapter -VM $v)
        if($nic.Count -ne 1 -or (Get-VMSwitch -Id $nic[0].SwitchId).SwitchType -ne 'Private'){throw 'Isolation differente'}
        $guest=New-PSSession -VMId $v.Id -Credential $cred
        try{
            Invoke-Command -Session $guest -ScriptBlock {
                $ErrorActionPreference='Stop'
                if($env:COMPUTERNAME -cne 'KVP-SPEED8-CLI' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c'){throw 'Identite invite differente'}
                if(Get-Process -Name Kermaria.NativeLab -ErrorAction SilentlyContinue){throw 'Campagne deja active'}
                $task=Get-ScheduledTask -TaskName KVPN-LAB-BOOT -ErrorAction SilentlyContinue
                if($task -and $task.State -eq 'Running'){throw 'Bootstrap deja actif'}
                $root=Get-Item -LiteralPath 'C:\LAB_ONLY'
                if($root.FullName -cne 'C:\LAB_ONLY' -or ($root.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Racine redirigee'}
                $p='C:\LAB_ONLY\payload'
                if(Test-Path -LiteralPath $p){
                    $item=Get-Item -LiteralPath $p
                    if($item.FullName -cne $p -or ($item.Attributes-band[IO.FileAttributes]::ReparsePoint) -or @(Get-ChildItem -LiteralPath $p -Recurse -Force|Where-Object {($_.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne0}).Count){throw 'Payload redirige'}
                    Remove-Item -LiteralPath $p -Recurse -Force
                }
                if(Test-Path -LiteralPath 'C:\LAB_ONLY\native-exit.json'){Remove-Item -LiteralPath 'C:\LAB_ONLY\native-exit.json' -Force}
            }
            $dvd=@(Get-VMDvdDrive -VM $v)
            if($dvd.Count -eq 0){Add-VMDvdDrive -VM $v -Path "F:\KermariaVPN\LAB-Speed8-20261110\client\$image"}
            elseif($dvd.Count -eq 1){Set-VMDvdDrive -VMDvdDrive $dvd[0] -Path "F:\KermariaVPN\LAB-Speed8-20261110\client\$image"}
            else{throw 'Lecteurs ambigus'}
            Copy-Item -LiteralPath 'F:\KermariaVPN\LAB-Speed8-20261110\client\bootstrap-speed8.ps1' -Destination 'C:\LAB_ONLY\bootstrap.ps1' -ToSession $guest -Force
            Invoke-Command -Session $guest -ScriptBlock {& powershell.exe -NoProfile -NonInteractive -File C:\LAB_ONLY\bootstrap.ps1 -Install;if($LASTEXITCODE -ne 0){throw 'Installation bootstrap echouee'};[pscustomobject]@{startedUtc=[DateTime]::UtcNow.ToString('O');name=$env:COMPUTERNAME;task=(Get-ScheduledTask -TaskName KVPN-LAB-BOOT).State.ToString()}}
        }finally{Remove-PSSession $guest}
    }
}finally{Remove-PSSession $session}
