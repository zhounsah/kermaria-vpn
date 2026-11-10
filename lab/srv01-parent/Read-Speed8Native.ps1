param([switch]$CollectEvidence)
$ErrorActionPreference='Stop'
$runtime=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\client-protocols-20261110\lab-runtime'
$credential=[pscredential]::new('.\Administrateur',(ConvertTo-SecureString ([IO.File]::ReadAllText((Join-Path $runtime 'windows-admin.secret')).Trim()) -AsPlainText -Force))
$session=New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try{
    $data=Invoke-Command -Session $session -ArgumentList $credential,$CollectEvidence.IsPresent -ScriptBlock {
        param($cred,$collect)
        $ErrorActionPreference='Stop'
        $v=Get-VM -Id d65dce9c-1f70-4285-b57d-f2cbeb847b72
        if($v.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $v.State -ne 'Running'){throw 'VM differente ou arretee'}
        Invoke-Command -VMId $v.Id -Credential $cred -ArgumentList $collect -ScriptBlock {
            param($includeFiles)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -cne 'KVP-SPEED8-CLI' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c'){throw 'Identite invite differente'}
            $events=if(Test-Path -LiteralPath C:\LAB_ONLY\native-results.json){Get-Content -LiteralPath C:\LAB_ONLY\native-results.json -Raw|ConvertFrom-Json}else{@()}
            $exit=if(Test-Path -LiteralPath C:\LAB_ONLY\native-exit.json){Get-Content -LiteralPath C:\LAB_ONLY\native-exit.json -Raw|ConvertFrom-Json}else{$null}
            $files=@{}
            if($includeFiles){foreach($name in @('native-results.json','native-exit.json','native-output.txt','native-error.txt','prepare-guest-error.txt','ready.json')){$p=Join-Path 'C:\LAB_ONLY' $name;if(Test-Path -LiteralPath $p){$files[$name]=[Convert]::ToBase64String([IO.File]::ReadAllBytes($p))}}}
            [pscustomobject]@{task=(Get-ScheduledTask -TaskName KVPN-LAB-BOOT).State.ToString();exit=$exit;eventCount=@($events).Count;lastEvents=@($events|Select-Object -Last 5);errorText=if($exit -and $exit.exitCode -ne 0){Get-Content -LiteralPath C:\LAB_ONLY\native-error.txt -Raw}else{$null};files=$files}
        }
    }
    if($CollectEvidence){$out=Join-Path $PSScriptRoot '..\evidence\srv01-speed8-20261110';New-Item -ItemType Directory -Path $out -Force|Out-Null;foreach($entry in $data.files.GetEnumerator()){if($entry.Key -cnotmatch '^[a-z-]+\.(json|txt)$'){throw 'Nom de preuve invalide'};[IO.File]::WriteAllBytes((Join-Path $out $entry.Key),[Convert]::FromBase64String($entry.Value))}}
    $data|Select-Object task,exit,eventCount,lastEvents,errorText|ConvertTo-Json -Depth 9
}finally{Remove-PSSession $session}
