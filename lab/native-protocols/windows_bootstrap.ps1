param([switch]$Install)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne '__MACHINE_NAME__'){throw 'Machine hors laboratoire'}
$machine=(Get-CimInstance Win32_ComputerSystemProduct).UUID
if($machine -ne '__MACHINE_ID__'){throw 'Identité de VM différente'}
if($Install){
    $action=New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -File C:\LAB_ONLY\bootstrap.ps1'
    Register-ScheduledTask -TaskName KVPN-LAB-BOOT -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName KVPN-LAB-BOOT
    exit 0
}
New-Item C:\LAB_ONLY -ItemType Directory -Force | Out-Null
$acl=New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
foreach($sid in @('S-1-5-18','S-1-5-32-544')){
    $rule=New-Object System.Security.AccessControl.FileSystemAccessRule([System.Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl C:\LAB_ONLY $acl
[ordered]@{mode='LAB_ONLY';machine=$machine;computer=$env:COMPUTERNAME;os=(Get-CimInstance Win32_OperatingSystem).Caption} | ConvertTo-Json | Set-Content C:\LAB_ONLY\ready.json -Encoding UTF8
if($env:COMPUTERNAME -ceq 'KVP-NATIVE-LAB'){cmd.exe /c 'echo KVPN_LAB_WINDOWS_READY > COM1'}
$end=(Get-Date).AddHours(2)
while((Get-Date) -lt $end){
    $media=Get-Volume | Where-Object {$_.DriveLetter -and (Test-Path ($_.DriveLetter+':\KVPN-NATIVE-TEST.txt'))} | Select-Object -First 1
    if(!$media){Start-Sleep -Seconds 5;continue}
    $source=$media.DriveLetter+':\'
    try {
        $body=[IO.File]::ReadAllBytes($source+'payload-manifest.json')
        if($body.Length -gt 262144){throw 'Manifeste trop grand'}
        $signature=[Convert]::FromBase64String([IO.File]::ReadAllText($source+'payload-manifest.sig'))
        $rsa=New-Object Security.Cryptography.RSACryptoServiceProvider
        try {$rsa.FromXmlString('__PUBLIC_XML__');if(!$rsa.VerifyData($body,'SHA256',$signature)){throw 'Signature du banc refusée'}}finally{$rsa.Dispose()}
        $manifest=[Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json
        if($manifest.mode -ne 'LAB_ONLY' -or $manifest.machineId -ne $machine -or $manifest.files.Count -gt 1000){throw 'Périmètre du banc invalide'}
        $destination='C:\LAB_ONLY\payload'
        if(Test-Path $destination){throw 'Un banc a déjà été déposé'}
        New-Item $destination -ItemType Directory | Out-Null
        foreach($file in $manifest.files){
            if($file.name -cnotmatch '^[A-Za-z0-9_.-]{1,180}$' -or $file.name -in @('.','..') -or $file.sha256 -cnotmatch '^[0-9A-F]{64}$'){throw 'Nom ou hash invalide'}
            $bytes=[IO.File]::ReadAllBytes($source+$file.name)
            if($bytes.Length -gt 67108864){throw 'Fichier du banc trop grand'}
            $sha=[Security.Cryptography.SHA256]::Create()
            try {$hash=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
            if($hash -cne $file.sha256){throw 'Intégrité du banc refusée'}
            [IO.File]::WriteAllBytes((Join-Path $destination $file.name),$bytes)
        }
        if(!(Test-Path (Join-Path $destination 'Kermaria.NativeLab.exe'))){throw 'Exécutable du banc absent'}
        $process=Start-Process (Join-Path $destination 'Kermaria.NativeLab.exe') -ArgumentList '--lab-only' -Wait -PassThru -RedirectStandardOutput C:\LAB_ONLY\native-output.txt -RedirectStandardError C:\LAB_ONLY\native-error.txt
        [ordered]@{exitCode=$process.ExitCode;machineId=$machine;computer=$env:COMPUTERNAME;completedUtc=[DateTime]::UtcNow.ToString('O')} | ConvertTo-Json | Set-Content -LiteralPath C:\LAB_ONLY\native-exit.json -Encoding UTF8
        if($env:COMPUTERNAME -ceq 'KVP-NATIVE-LAB'){cmd.exe /c ('echo KVPN_NATIVE_EXIT_'+$process.ExitCode+' > COM1')}
        exit $process.ExitCode
    } catch {
        $_.Exception.GetType().Name | Set-Content C:\LAB_ONLY\bootstrap-error.txt
        if($env:COMPUTERNAME -ceq 'KVP-NATIVE-LAB'){cmd.exe /c 'echo KVPN_LAB_PAYLOAD_REJECTED > COM1'}
        break
    }
}
