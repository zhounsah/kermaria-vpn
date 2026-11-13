param(
    [Parameter(Mandatory)][ValidateSet('Stage','Keygen','Exchange','Listen','Client','Collect','Close','Cleanup')][string]$Operation,
    [Parameter(Mandatory)][string]$CredentialPath,
    [string]$PackagePath,
    [string]$EvidenceDirectory
)
$ErrorActionPreference='Stop'
$cred=Import-Clixml -LiteralPath $CredentialPath
if($cred -isnot [pscredential]){throw 'Identifiant DPAPI requis.'}
$session=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $session -ScriptBlock {
        if((Get-CimInstance Win32_ComputerSystemProduct).UUID -ne '4C4C4544-004C-4E10-8053-B7C04F563333'){throw 'Hôte inattendu.'}
        if((Get-VMSwitch -Id '610823e6-33aa-49dd-9772-bb9251439b64').SwitchType -ne 'Private'){throw 'Switch non privé.'}
    }
    $remotePackage='F:\KermariaVPN\LAB-Multiprotocol-20261113\app.zip'
    if($Operation -eq 'Stage') {
        $expectedHash=(Get-FileHash -LiteralPath $PackagePath -Algorithm SHA256).Hash
        Invoke-Command -Session $session -ScriptBlock {
            $dir='F:\KermariaVPN\LAB-Multiprotocol-20261113'
            if(Test-Path -LiteralPath $dir){throw 'Stage préexistant : refus.'}
            New-Item -ItemType Directory -Path $dir | Out-Null
        }
        Copy-Item -LiteralPath $PackagePath -Destination $remotePackage -ToSession $session
    }else{$expectedHash=$null}
    $result=Invoke-Command -Session $session -ArgumentList $cred,$Operation,$remotePackage,$expectedHash -ScriptBlock {
        param($credential,$operation,$package,$packageHash)
        $ErrorActionPreference='Stop'
        $client=Get-VM -Id 'd65dce9c-1f70-4285-b57d-f2cbeb847b72'
        $gateway=Get-VM -Id '453abdbd-cfe2-4d26-8db5-ba168b248606'
        if($client.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $gateway.Name -cne 'KVP-NATIVE-WIN-GW-20261110'){throw 'VM inattendue.'}
        foreach($vm in @($client,$gateway)) {
            if($vm.State -ne 'Running' -or @(Get-VMNetworkAdapter -VM $vm | Where-Object {$_.SwitchId -ne [guid]'610823e6-33aa-49dd-9772-bb9251439b64'}).Count){throw 'VM hors banc privé.'}
        }
        $guestSessions=@()
        try {
            $guestSessions=@($client,$gateway | ForEach-Object {New-PSSession -VMId $_.Id -Credential $credential})
            foreach($guestSession in $guestSessions) {
                Invoke-Command -Session $guestSession -ScriptBlock {
                    if((Get-CimInstance Win32_ComputerSystemProduct).UUID -notin @('AD8B4D49-9FC3-420A-885F-636D2980675C','2D11909A-9584-46B7-9903-40EC3DC5BB72')){throw 'Identité invitée inattendue.'}
                }
            }
            if($operation -eq 'Stage') {
                if((Get-FileHash -LiteralPath $package).Hash -ne $packageHash){throw 'Empreinte du paquet divergente.'}
                foreach($guestSession in $guestSessions) {
                    Invoke-Command -Session $guestSession -ScriptBlock {
                        $root='C:\Program Files\KermariaMultiprotocolLab-20261113'
                        if(Test-Path -LiteralPath $root){throw 'Installation de banc préexistante.'}
                        New-Item -ItemType Directory -Path $root | Out-Null
                        $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
                        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
                        foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
                        Set-Acl -LiteralPath $root -AclObject $acl
                        [IO.File]::WriteAllText((Join-Path $root 'owned'),'LAB_ONLY_MULTIPROTOCOL_20261113')
                    }
                    Copy-Item -LiteralPath $package -Destination 'C:\Program Files\KermariaMultiprotocolLab-20261113\app.zip' -ToSession $guestSession
                    Invoke-Command -Session $guestSession -ArgumentList $packageHash -ScriptBlock {
                        param($hash)
                        $root='C:\Program Files\KermariaMultiprotocolLab-20261113'
                        if((Get-FileHash -LiteralPath "$root\app.zip").Hash -ne $hash){throw 'Paquet invité divergent.'}
                        Expand-Archive -LiteralPath "$root\app.zip" -DestinationPath "$root\app"
                        $dll='C:\LAB_ONLY\payload\wireguard.dll'
                        if((Get-FileHash -LiteralPath $dll).Hash -ne 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3' -or (Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid'){throw 'SDK WireGuard non vérifié.'}
                        Copy-Item -LiteralPath $dll -Destination "$root\app\wireguard.dll"
                        foreach($kind in @('Icmp','Udp')) {
                            $name="KVP-Multiprotocol-20261113-$kind"
                            if(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue){throw 'Règle préexistante.'}
                            $server=$env:COMPUTERNAME -eq 'KVP-WIN-GW'
                            if($kind -eq 'Icmp') {
                                $local=if($server){'10.254.86.1'}else{'10.254.86.2'};$remote=if($server){'10.254.86.2'}else{'10.254.86.1'}
                                New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -LocalAddress $local -RemoteAddress $remote | Out-Null
                            }elseif($server){New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51820 -LocalAddress '198.18.90.1' -RemoteAddress '198.18.90.2' | Out-Null}
                        }
                        [ordered]@{machine=$env:COMPUTERNAME;packageSha256=$hash;wireguardSha256=(Get-FileHash "$root\app\wireguard.dll").Hash;stage='prepared'}
                    }
                }
            }elseif($operation -eq 'Exchange') {
                $public=@($guestSessions | ForEach-Object {Invoke-Command -Session $_ -ScriptBlock {[IO.File]::ReadAllText('C:\Program Files\KermariaMultiprotocolLab-20261113\state\public.json')}})
                for($i=0;$i -lt 2;$i++){Invoke-Command -Session $guestSessions[$i] -ArgumentList $public[1-$i] -ScriptBlock {param($peer)[IO.File]::WriteAllText('C:\Program Files\KermariaMultiprotocolLab-20261113\state\peer.json',$peer,[Text.UTF8Encoding]::new($false))}}
                'Clés publiques échangées ; aucun secret transféré.'
            }elseif($operation -in @('Keygen','Listen','Client')) {
                $targets=if($operation -eq 'Keygen'){$guestSessions}elseif($operation -eq 'Listen'){@($guestSessions[1])}else{@($guestSessions[0])}
                foreach($target in $targets){Invoke-Command -Session $target -ArgumentList $operation.ToLowerInvariant() -ScriptBlock {
                    param($mode)
                    $root='C:\Program Files\KermariaMultiprotocolLab-20261113';$name="KVP-MULTIPROTOCOL-20261113-$mode"
                    if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Tâche préexistante.'}
                    $runner="& '$root\app\Kermaria.NativeLab.exe' --multiprotocol-lab $mode 1> '$root\$mode-output.txt' 2> '$root\$mode-error.txt'`r`n[IO.File]::WriteAllText('$root\$mode-exit.txt',[string]`$LASTEXITCODE)"
                    [IO.File]::WriteAllText("$root\$mode.ps1",$runner,[Text.UTF8Encoding]::new($false))
                    $action=New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument "-NoProfile -NonInteractive -File `"$root\$mode.ps1`""
                    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
                    Start-ScheduledTask -TaskName $name
                    [ordered]@{machine=$env:COMPUTERNAME;task=$name;stage='started'}
                }}
            }elseif($operation -eq 'Close') {
                Invoke-Command -Session $guestSessions[1] -ScriptBlock {[IO.File]::WriteAllText('C:\Program Files\KermariaMultiprotocolLab-20261113\stop','owned_stop')}
            }elseif($operation -eq 'Collect') {
                foreach($target in $guestSessions){Invoke-Command -Session $target -ScriptBlock {
                    $root='C:\Program Files\KermariaMultiprotocolLab-20261113'
                    $outputs=@{};foreach($mode in @('keygen','listen','client')){foreach($suffix in @('output','error','exit')){$file="$mode-$suffix.txt";if(Test-Path "$root\$file"){$stream=[IO.FileStream]::new("$root\$file",[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite);$reader=[IO.StreamReader]::new($stream);try{$outputs[$file]=$reader.ReadToEnd()}finally{$reader.Dispose()}}}}
                    [ordered]@{machine=$env:COMPUTERNAME;outputs=$outputs;tasks=@(Get-ScheduledTask -TaskName 'KVP-MULTIPROTOCOL-20261113-*' -ErrorAction SilentlyContinue | ForEach-Object {@{name=$_.TaskName;state=$_.State.ToString()}});addresses=@(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceIndex,IPAddress,PrefixLength);routes=@(Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -like '10.254.86.*' | Select-Object InterfaceIndex,DestinationPrefix,NextHop)}
                }}
            }elseif($operation -eq 'Cleanup') {
                foreach($target in $guestSessions){Invoke-Command -Session $target -ScriptBlock {
                    $root='C:\Program Files\KermariaMultiprotocolLab-20261113'
                    if([IO.File]::ReadAllText("$root\owned") -cne 'LAB_ONLY_MULTIPROTOCOL_20261113' -or [IO.Path]::GetFullPath($root) -cne $root){throw 'Propriété du banc non prouvée.'}
                    $tasks=@(Get-ScheduledTask -TaskName 'KVP-MULTIPROTOCOL-20261113-*' -ErrorAction SilentlyContinue)
                    if(@($tasks|Where-Object State -eq 'Running').Count -or @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -in @('10.254.86.1','10.254.86.2')).Count){throw 'Banc encore actif : retrait refusé.'}
                    if(@(Get-ChildItem -LiteralPath $root -Recurse -Force | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Lien inattendu : retrait refusé.'}
                    foreach($task in $tasks){Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false}
                    foreach($kind in @('Icmp','Udp')){Get-NetFirewallRule -Name "KVP-Multiprotocol-20261113-$kind" -ErrorAction SilentlyContinue | Remove-NetFirewallRule}
                    $bytes=(Get-ChildItem -LiteralPath $root -Recurse -File | Measure-Object Length -Sum).Sum
                    Remove-Item -LiteralPath $root -Recurse
                    [ordered]@{machine=$env:COMPUTERNAME;removed=!(Test-Path -LiteralPath $root);removedBytes=$bytes}
                }}
            }
        }finally{foreach($guestSession in $guestSessions){Remove-PSSession $guestSession}}
    }
    if($Operation -eq 'Cleanup') {
        Invoke-Command -Session $session -ScriptBlock {
            $dir='F:\KermariaVPN\LAB-Multiprotocol-20261113'
            if([IO.Path]::GetFullPath($dir) -cne $dir -or (Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Stage hôte inattendu.'}
            $files=@(Get-ChildItem -LiteralPath $dir -Force)
            if($files.Count -ne 1 -or $files[0].Name -cne 'app.zip' -or $files[0].PSIsContainer){throw 'Contenu de stage hôte inattendu.'}
            Remove-Item -LiteralPath (Join-Path $dir 'app.zip')
            Remove-Item -LiteralPath $dir
        }
    }
    if($EvidenceDirectory){$output=Join-Path ([IO.Path]::GetFullPath($EvidenceDirectory)) ($Operation.ToLowerInvariant()+'.json');[IO.File]::WriteAllText($output,($result|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))}
    if($Operation -ne 'Collect'){$result}
}finally{Remove-PSSession $session}
