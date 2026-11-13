param([ValidateSet('Historical','25H2')][string]$Candidate = 'Historical')
$ErrorActionPreference = 'Stop'

$root = 'C:\Users\zhounsah\AppData\Local\KermariaVPN'
$buildCredential = Import-Clixml -LiteralPath (Join-Path $root 'KVPBuild.cred.xml')
$c2Credential = Import-Clixml -LiteralPath (Join-Path $root 'KVPC2Disposable.cred.xml')
$wdkId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$c2Id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'
$expected = @{
    'KermariaVpnLabDataTrial.inf' = '1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
    'KermariaVpnLabDataTrial.sys' = '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
    'kermariavpnlabdatatrial.cat' = 'BF64E94E198770FDC9FC4377F516669EDD53B56BCE38084680C3455751BF9FD4'
}
if ($Candidate -eq '25H2') {
    $expected['kermariavpnlabdatatrial.cat'] = '3A4183F203621952D90570D750C7A60082360ADB76933923A535835B701199A5'
    $sourceDir = 'C:\LAB_ONLY\C2-25H2-package-20261104'
    $targetDir = 'C:\LAB_ONLY\DATA_TRIAL-25H2-stage-20261104'
    $resultName = 'stage-25h2-result.json'
} else {
    $sourceDir = 'C:\LAB_ONLY\reprise-package-20261104'
    $targetDir = 'C:\LAB_ONLY\DATA_TRIAL-stage-20261104'
    $resultName = 'stage-result.json'
}

$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $wdkId,$c2Id,$checkpointId,$expected,$sourceDir,$targetDir,$buildCredential,$c2Credential -ScriptBlock {
    param($wdkId,$c2Id,$checkpointId,$expected,$sourceDir,$targetDir,$buildCredential,$c2Credential)
    $ErrorActionPreference = 'Stop'
    $wdk = Get-VM -Id $wdkId
    $c2 = Get-VM -Id $c2Id
    if ($wdk.Name -ne 'KVP-WDK-BUILD-LAB' -or $wdk.State -ne 'Running') { throw 'WDK identity/state mismatch' }
    if ($c2.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $c2.State -ne 'Running') { throw 'C2 identity/state mismatch' }
    if (-not (Get-VMSnapshot -VM $c2 | Where-Object Id -eq $checkpointId)) { throw 'C2 checkpoint missing' }
    $nic = @(Get-VMNetworkAdapter -VM $c2)
    if ($nic.Count -ne 1 -or $nic[0].SwitchName -ne 'vSwitch-KVP-P10-B' -or $nic[0].MacAddress -ne '00155D00D44E') { throw 'C2 NIC mismatch' }
    $switch = Get-VMSwitch -Name $nic[0].SwitchName
    if ($switch.SwitchType -ne 'Private' -or $switch.Id -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96') { throw 'C2 switch mismatch' }

    $files = Invoke-Command -VMId $wdkId -Credential $buildCredential -ArgumentList $expected,$sourceDir -ScriptBlock {
        param($expected,$base)
        $ErrorActionPreference = 'Stop'
        foreach ($name in ($expected.Keys | Sort-Object)) {
            $path = Join-Path $base $name
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "WDK package file missing: $name" }
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            if ($hash -ne $expected[$name]) { throw "WDK package hash mismatch: $name" }
            [pscustomobject]@{ Name=$name; SHA256=$hash; Length=(Get-Item -LiteralPath $path).Length; Base64=[Convert]::ToBase64String([System.IO.File]::ReadAllBytes($path)) }
        }
    }
    if (@($files).Count -ne 3) { throw 'WDK package count mismatch' }

    $filesJson = ConvertTo-Json -InputObject @($files) -Depth 4 -Compress
    $staged = Invoke-Command -VMId $c2Id -Credential $c2Credential -ArgumentList $filesJson,$expected,$targetDir -ScriptBlock {
        param($filesJson,$expected,$target)
        $ErrorActionPreference = 'Stop'
        if (Test-Path -LiteralPath $target) {
            if (@(Get-ChildItem -LiteralPath $target -Force).Count -ne 0) { throw 'Stage target contains files' }
        } else {
            New-Item -ItemType Directory -Path $target -Force | Out-Null
        }
        $files = @($filesJson | ConvertFrom-Json)
        if ($files.Count -eq 1 -and $files[0] -is [array]) { $files = @($files[0]) }
        if ($files.Count -ne 3) { throw "Serialized package count mismatch: $($files.Count)" }
        foreach ($item in $files) {
            if ($item.Name -notin $expected.Keys) { throw 'Unexpected package member' }
            $path = Join-Path $target $item.Name
            [System.IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($item.Base64))
        }
        $verified = foreach ($name in ($expected.Keys | Sort-Object)) {
            $path = Join-Path $target $name
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            if ($hash -ne $expected[$name]) { throw "C2 package hash mismatch: $name" }
            [pscustomobject]@{ Name=$name; Length=(Get-Item -LiteralPath $path).Length; SHA256=$hash; Authenticode=(Get-AuthenticodeSignature -LiteralPath $path).Status.ToString() }
        }
        $pnp = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' } | Select-Object Status,Class,FriendlyName,InstanceId)
        [pscustomobject]@{ Utc=[DateTime]::UtcNow.ToString('o'); ComputerName=$env:COMPUTERNAME; Target=$target; Files=$verified; KermariaPnp=$pnp; InstallGate='NO_GO_UNSIGNED'; DriverInstallAttempted=$false }
    }
    [pscustomobject]@{ Utc=[DateTime]::UtcNow.ToString('o'); Host=$env:COMPUTERNAME; WDKVMId=$wdkId; C2VMId=$c2Id; C2CheckpointId=$checkpointId; SwitchId=$switch.Id; Stage=$staged }
}

$out = Join-Path $PSScriptRoot $resultName
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $out -Encoding utf8
$result | Select-Object Utc,WDKVMId,C2VMId,C2CheckpointId,SwitchId,@{N='InstallGate';E={$_.Stage.InstallGate}} | ConvertTo-Json -Compress
