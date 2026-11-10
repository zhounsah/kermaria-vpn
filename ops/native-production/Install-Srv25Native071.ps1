param([Parameter(Mandatory)][string]$ArchivePath,[Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256,[switch]$ResumePreparedFiles,[switch]$ContinueAfterFiles)
$ErrorActionPreference='Stop'
if((Get-FileHash -LiteralPath $ArchivePath).Hash -ine $ExpectedSha256){throw 'Archive serveur differente'}
$session=New-PSSession -ComputerName KERMARIA-SRV-25.home.bzh
try{
    Invoke-Command -Session $session -ArgumentList $ResumePreparedFiles.IsPresent -ScriptBlock {
        param($resume)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -cne 'KERMARIA-SRV-25' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'B3DFA8ED-61F4-4C32-8580-FD1A54E94CE7'){throw 'Serveur different'}
        $p='C:\KermariaQualification\Native071-20261110'
        if(Test-Path -LiteralPath $p){if($resume){return};throw 'Installation deja engagee ; reprise explicite requise'}
        New-Item -ItemType Directory -Path $p|Out-Null
        $a=[Security.AccessControl.DirectorySecurity]::new();$a.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));$a.SetAccessRuleProtection($true,$false)
        foreach($sid in @('S-1-5-18','S-1-5-32-544')){$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
        Set-Acl -LiteralPath $p -AclObject $a
    }
    if(!$ContinueAfterFiles){Copy-Item -LiteralPath $ArchivePath -Destination 'C:\KermariaQualification\Native071-20261110\server.zip' -ToSession $session -Force}
    Invoke-Command -Session $session -ArgumentList $ExpectedSha256,$ResumePreparedFiles.IsPresent,$ContinueAfterFiles.IsPresent -ScriptBlock {
        param($expected,$resume,$continueAfterFiles)
        $ErrorActionPreference='Stop'
        $stage='C:\KermariaQualification\Native071-20261110';$release='C:\Program Files\KermariaVPN\Native-071-r3-20261110'
        $data='C:\ProgramData\KermariaVPN\Candidate\NativeGateway';$apiRoot='C:\ProgramData\KermariaVPN\Candidate\NativeGatewayApi'
        $archive=Join-Path $stage 'server.zip'
        if((Get-FileHash -LiteralPath $archive).Hash -ine $expected){throw 'Transfert serveur different'}
        if(Get-Service KermariaVpnNativeGateway -ErrorAction SilentlyContinue){throw 'Service natif deja present'}
        if((Get-WindowsFeature DirectAccess-VPN).Installed -or (Get-Service RemoteAccess).Status -eq 'Running'){throw 'Role RRAS preexistant hors cette pose'}
        $oldService=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'"
        $oldPath=$oldService.PathName;$oldCfgPath='C:\ProgramData\KermariaVPN\Candidate\ControlApi\service.json'
        $cfg=Get-Content -LiteralPath $oldCfgPath -Raw|ConvertFrom-Json
        $bindings=Get-Content -LiteralPath (Join-Path $cfg.networkAccessRoot 'bindings.json') -Raw|ConvertFrom-Json
        $peer=@($bindings.peers|Where-Object clientId -eq 'rdc-07')
        if($cfg.mode -cne 'PREPRODUCTION_CANDIDATE' -or $peer.Count -ne 1 -or $peer[0].hub -cne 'srv25-hub'){throw 'Rattachement du hub different'}
        $nat=@(Get-NetNat);if($nat.Count -ne 1 -or $nat[0].Name -cne 'KermariaGatewayBetaWave01' -or $nat[0].InternalIPInterfaceAddressPrefix -cne '10.244.25.0/24'){throw 'NAT historique different'}
        if($resume -and (Test-Path -LiteralPath (Join-Path $data 'runtime.json'))){throw 'Reprise fichiers uniquement avant toute configuration'}
        if(!$continueAfterFiles){
        foreach($p in @($release,$data,$apiRoot)){if(Test-Path -LiteralPath $p){if(!$resume){throw 'Destination deja presente'};if((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Destination redirigee'}}else{New-Item -ItemType Directory -Path $p|Out-Null}
            $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));$acl.SetAccessRuleProtection($true,$false)
            foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))};Set-Acl -LiteralPath $p -AclObject $acl}
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip=[IO.Compression.ZipFile]::OpenRead($archive)
        try{foreach($entry in $zip.Entries){$target=[IO.Path]::GetFullPath((Join-Path $release $entry.FullName));if(!$target.StartsWith($release+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Entree ZIP hors release'};if($entry.FullName.EndsWith('/')){[IO.Directory]::CreateDirectory($target)|Out-Null}else{[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))|Out-Null;[IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$target,$true)}}}finally{$zip.Dispose()}
        $manifest=Get-Content -LiteralPath (Join-Path $release 'manifest.json') -Raw|ConvertFrom-Json
        foreach($file in $manifest.files){$p=[IO.Path]::GetFullPath((Join-Path $release $file.path));if(!$p.StartsWith($release+'\',[StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash -LiteralPath $p).Hash -ine $file.sha256){throw 'Manifeste serveur invalide'}}
        }
        foreach($relative in @('api\Kermaria.ControlApi.exe','api\Kermaria.ControlApi.dll','host\Kermaria.NativeGateway.Host.exe','host\Kermaria.NativeGateway.Host.dll')){
            $sig=Get-AuthenticodeSignature -LiteralPath (Join-Path $release $relative);if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'Signature serveur refusee'}}
        if($oldPath -notmatch '^"([^"]+\.exe)"'){throw 'Chemin API historique invalide'};$oldApi=Split-Path -Parent $Matches[1]
        foreach($name in @('wwwroot','wwwroot-prod-standby')){$p=Join-Path $oldApi $name;if((Test-Path -LiteralPath $p) -and !(Test-Path -LiteralPath (Join-Path $release ('api\'+$name)))){Copy-Item -LiteralPath $p -Destination (Join-Path $release 'api') -Recurse}}
        function Write-Json($value,[string]$path){[IO.File]::WriteAllText($path,($value|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))}
        Write-Json ([ordered]@{apiPath=$oldPath;apiConfiguration=$oldCfgPath;nativeServiceExisted=$false;remoteAccessInstalled=$false;remoteAccessStart='Disabled';natName=$nat[0].Name;natPrefix=$nat[0].InternalIPInterfaceAddressPrefix}) (Join-Path $stage 'before.json')
        $physical='192.168.100.225';$name='KERMARIA-SRV-25.home.bzh';$serverId='B3DFA8ED-61F4-4C32-8580-FD1A54E94CE7'
        $serverCert=@(Get-ChildItem Cert:\LocalMachine\My|Where-Object {$_.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ieq $cfg.adminHttps.certificateSha256})
        $rootCert=@(Get-ChildItem Cert:\LocalMachine\Root|Where-Object {$_.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ieq $cfg.machine.rootCertificateSha256})
        if($serverCert.Count -ne 1 -or !$serverCert[0].HasPrivateKey -or $rootCert.Count -lt 1){throw 'Certificats serveur natif absents'}
        $runtime=[ordered]@{schema='kermaria-native-gateway-runtime-v1';mode=$cfg.mode;serverMachineId=$serverId;organization=$cfg.organization;hub=$peer[0].hub;serverName=$name;physicalAddress=$physical;pipeName='KermariaVpnNativeGateway-v1';stateRoot=$data;controlPort=5093;serverCertificateThumbprint=$serverCert[0].Thumbprint;rasPoolPrefix='10.244.25.64/26';rasGatewayIp='10.244.25.65';rasFirstClientIp='10.244.25.66';rasLastClientIp='10.244.25.126';wireGuardPoolPrefix='10.244.25.128/26';wireGuardGatewayIp='10.244.25.129';wireGuardFirstClientIp='10.244.25.130';wireGuardLastClientIp='10.244.25.190';wireGuardListenPort=51820;wireGuardLibraryPath=(Join-Path $release 'host\wireguard.dll');wireGuardLibrarySha256='B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3';wireGuardToolPath='';wireGuardToolSha256='';borrowedNatName=$nat[0].Name;borrowedNatPrefix=$nat[0].InternalIPInterfaceAddressPrefix;existingReservations=@('10.244.25.0/30')}
        Write-Json $runtime (Join-Path $data 'runtime.json')
        Write-Json ([ordered]@{schema='kermaria-managed-native-api-v1';mode=$cfg.mode;organization=$cfg.organization;hub=$peer[0].hub;physicalAddress=$physical;clients=@([ordered]@{clientId='rdc-07';baseProfileId='rdc-07';machineId='34410903-C889-9440-AC10-CD1F0112FE1E'})}) (Join-Path $apiRoot 'api-config.json')
        $account=([Security.Principal.SecurityIdentifier]::new($peer[0].computerSid)).Translate([Security.Principal.NTAccount]).Value
        $parts=$account.Split('\');if($parts.Count -ne 2 -or !$parts[1].EndsWith('$')){throw 'Principal machine AD non resolu'}
        $principals=@(foreach($sid in @($peer[0].allowedWindowsUserSids)){[ordered]@{organization=$cfg.organization;hub=$peer[0].hub;clientId='rdc-07';machineId='34410903-C889-9440-AC10-CD1F0112FE1E';subjectSid=$sid;clientCertificateSha256=$peer[0].clientCertificateSha256;domain=$parts[0];machineSamAccount=$parts[1];sourceRecordId=$peer[0].computerSid;expiresAt=[DateTimeOffset]::UtcNow.AddYears(1).ToString('O')}})
        Write-Json ([ordered]@{schema='kermaria-native-host-ike-principals-v1';serverMachineId=$serverId;entries=$principals}) (Join-Path $data 'ike-machine-principals.json')
        $installed=Install-WindowsFeature -Name DirectAccess-VPN,NPAS -IncludeManagementTools
        if(!$installed.Success -or $installed.RestartNeeded.ToString() -eq 'Yes'){throw 'Role incomplet ou redemarrage requis ; pas de redemarrage implicite'}
        $nativeExe=Join-Path $release 'host\Kermaria.NativeGateway.Host.exe';$runtimePath=Join-Path $data 'runtime.json'
        $taskName='KermariaNative071-Prepare'
        if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'Tache de preparation preexistante'}
        $action=New-ScheduledTaskAction -Execute $nativeExe -Argument ('--prepare-baseline --config "'+$runtimePath+'"')
        Register-ScheduledTask -TaskName $taskName -Action $action -User SYSTEM -RunLevel Highest|Out-Null
        Start-ScheduledTask -TaskName $taskName
        $until=(Get-Date).AddSeconds(40);do{Start-Sleep -Milliseconds 500;$task=Get-ScheduledTask -TaskName $taskName}while($task.State -eq 'Running' -and (Get-Date)-lt $until)
        if($task.State -eq 'Running' -or (Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult -ne 0){throw 'Preparation du refus WFP non confirmee'}
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        # Only now can the new RRAS listener be enabled: persistent default-deny exists.
        Import-Module RemoteAccess
        Install-RemoteAccess -VpnType Vpn -IPAddressRange @('10.244.25.65','10.244.25.126')|Out-Null
        Set-VpnAuthProtocol -UserAuthProtocolAccepted Certificate,MsChapv2 -RootCertificateNameToAccept $rootCert[0] -CertificateAdvertised $serverCert[0] -Confirm:$false|Out-Null
        foreach($device in @('PPTP','SSTP')){& netsh.exe ras set wanports "device=WAN Miniport ($device)" rasinonly=disabled ddinout=disabled ddoutonly=disabled maxports=0|Out-Null;if($LASTEXITCODE -ne 0){throw 'Restriction des protocoles hors perimetre echouee'}}
        foreach($device in @('IKEv2','L2TP')){& netsh.exe ras set wanports "device=WAN Miniport ($device)" rasinonly=enabled ddinout=disabled ddoutonly=disabled maxports=1|Out-Null;if($LASTEXITCODE -ne 0){throw 'Configuration des ports natifs echouee'}}
        Restart-Service RemoteAccess -ErrorAction Stop
        foreach($tunnel in @('IKEv2','L2TP')){Set-VpnServerConfiguration -TunnelType $tunnel -CustomPolicy -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -CipherTransformConstants AES256 -AuthenticationTransformConstants SHA256128 -PfsGroup None -Confirm:$false|Out-Null}
        $group='KermariaNativeTransport';if(Get-LocalGroup -Name $group -ErrorAction SilentlyContinue){throw 'Groupe technique preexistant'};New-LocalGroup -Name $group -Description 'Comptes techniques ephemeres ; autorite Kerberos Kermaria'|Out-Null
        $groupSid=(Get-LocalGroup -Name $group).SID.Value
        & netsh.exe nps add np name='KermariaNative-071' state=enable processingorder=1 policysource=2 conditionid=0x1fb5 "conditiondata=$groupSid" profileid=0x100f profiledata=TRUE profileid=0x1009 profiledata=0x4 profileid=0x7 profiledata=0x1 profileid=0x6 profiledata=0x2|Out-Null
        if($LASTEXITCODE -ne 0){throw 'Strategie NPS technique non configuree'}
        foreach($rule in @(@('Control','TCP',5093),@('WireGuard','UDP',51820),@('IKE','UDP',500),@('NAT-T','UDP',4500))){$ruleName='KermariaNative071-'+$rule[0];if(Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue){throw 'Regle native preexistante'};$sources=@($cfg.adminHttps.allowedClientSubnet);if($rule[0] -eq 'Control'){$sources+=@('10.244.25.64/26','10.244.25.128/26')};New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Direction Inbound -Action Allow -Protocol $rule[1] -LocalPort $rule[2] -RemoteAddress $sources -Profile Any|Out-Null}
        # Port markers are read from the real RRAS provider, never guessed from a connection name.
        $discovery=Join-Path $release 'host\probe\Transport.NativeProbe.exe'
        if(!(Test-Path -LiteralPath $discovery)){throw 'Collecteur des marqueurs RRAS absent ; service natif non active'}
        $taskName='KermariaNative071-Discover';$discoveryOutput=Join-Path $data 'l2tp-discovered.json'
        if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'Tache de decouverte preexistante'}
        $action=New-ScheduledTaskAction -Execute $discovery -Argument ('--discover-l2tp "'+$runtimePath+'" "'+$discoveryOutput+'"')
        Register-ScheduledTask -TaskName $taskName -Action $action -User SYSTEM -RunLevel Highest|Out-Null
        Start-ScheduledTask -TaskName $taskName;$until=(Get-Date).AddSeconds(30)
        do{Start-Sleep -Milliseconds 500;$task=Get-ScheduledTask -TaskName $taskName}while($task.State -eq 'Running' -and (Get-Date)-lt $until)
        if($task.State -eq 'Running' -or (Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult -ne 0 -or !(Test-Path -LiteralPath $discoveryOutput)){throw 'Marqueurs natifs L2TP non observes'}
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        $port=Get-Content -LiteralPath $discoveryOutput -Raw|ConvertFrom-Json
        Write-Json ([ordered]@{schema='kermaria-native-host-l2tp-port-v1';serverMachineId=$serverId;deviceType=$port.deviceType;mediaName=$port.mediaName;deviceName=$port.deviceName}) (Join-Path $data 'l2tp-native-port-policy.json')
        $nativeBinary='"'+$nativeExe+'" --config "'+$runtimePath+'"'
        New-Service -Name KermariaVpnNativeGateway -BinaryPathName $nativeBinary -DisplayName 'Kermaria VPN — protocoles natifs' -StartupType Automatic -DependsOn RemoteAccess|Out-Null
        Start-Service KermariaVpnNativeGateway
        $cfg|Add-Member -NotePropertyName nativeGateway -NotePropertyValue ([ordered]@{rootPath=$apiRoot;serverName=$name;port=5093;serverCertificateSha256=$cfg.adminHttps.certificateSha256;clientRootSha256=$cfg.machine.rootCertificateSha256;pipeName=$runtime.pipeName}) -Force
        $newCfg=Join-Path $apiRoot 'control-api-service.json';Write-Json $cfg $newCfg
        $newPath='"'+(Join-Path $release 'api\Kermaria.ControlApi.exe')+'" --service-candidate --config "'+$newCfg+'"'
        try{
            Stop-Service KermariaVpnControlApiCandidate
            if((Invoke-CimMethod -InputObject $oldService -MethodName Change -Arguments @{PathName=$newPath}).ReturnValue -ne 0){throw 'Bascule API refusee'}
            Start-Service KermariaVpnControlApiCandidate
            Start-Sleep -Seconds 3
            $headers=@{Authorization='Bearer '+$cfg.adminToken}
            $status=Invoke-RestMethod -Uri ('http://127.0.0.1:'+$cfg.port+'/api/v1/native/status') -Headers $headers -UseBasicParsing
            if(!$status.success -or $status.state -cne 'ready'){throw 'Fournisseurs natifs non prets'}
            $result=[ordered]@{version='0.7.1';server=$env:COMPUTERNAME;nativeStatus=$status;nativeService=(Get-Service KermariaVpnNativeGateway).Status.ToString();apiService=(Get-Service KermariaVpnControlApiCandidate).Status.ToString();authentication='Kerberos et certificat machine';rights='NetworkAccessStore et filtres WFP serveur';natReused=$nat[0].Name;clientInstalled=$false;utc=[DateTime]::UtcNow.ToString('O')}
            Write-Json $result (Join-Path $stage 'result.json');$result|ConvertTo-Json -Depth 6
        }catch{
            Stop-Service KermariaVpnNativeGateway -ErrorAction SilentlyContinue
            Stop-Service KermariaVpnControlApiCandidate -ErrorAction SilentlyContinue
            $null=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiCandidate'") -MethodName Change -Arguments @{PathName=$oldPath}
            Start-Service KermariaVpnControlApiCandidate
            Stop-Service RemoteAccess -ErrorAction SilentlyContinue
            throw
        }
    }
}finally{Remove-PSSession $session}
