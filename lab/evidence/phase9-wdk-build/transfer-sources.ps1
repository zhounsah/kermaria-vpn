$ErrorActionPreference = 'Stop'
$archiveName = 'sources-driver-79cbd98b6920.zip'
$manifestName = 'source-manifest.txt'
$expectedHash = '949662EF23CCE1767E19A822EA4D68FDD21342638A734050C4BA1C760EBF877C'
$stageName = 'LAB_ONLY-source-79cbd98b6920-4aa4ee70e7b34ca4a46a65078898e70c'
$hostDirectory = "D:\VMs\KVP-WDK-BUILD-LAB\$stageName"
$guestDirectory = "C:\LAB_ONLY\$stageName"
$session = $null
Start-Transcript -LiteralPath (Join-Path $PSScriptRoot 'transfer-sources.log') -NoClobber | Out-Null
try {
    $localArchive = Join-Path $PSScriptRoot $archiveName
    $localManifest = Join-Path $PSScriptRoot $manifestName
    if ((Get-FileHash -LiteralPath $localArchive -Algorithm SHA256).Hash -ne $expectedHash) { throw 'Empreinte locale inattendue.' }
    $session = New-PSSession -ComputerName 'KERMARIA-SRV-01'
    Invoke-Command -Session $session -ArgumentList $hostDirectory -ScriptBlock {
        param($stage)
        $vm = Get-VM -Name 'KVP-WDK-BUILD-LAB' -ErrorAction Stop
        if ($vm.Id -ne [guid]'e44d8b9f-0649-47e4-be63-065f9a761631' -or $vm.State -ne 'Running') { throw 'Identité ou état VM inattendu.' }
        $disk = @(Get-VMHardDiskDrive -VMName $vm.Name)
        if ($disk.Count -ne 1 -or $disk[0].Path -ne 'D:\VMs\KVP-WDK-BUILD-LAB\KVP-WDK-BUILD-LAB.vhdx') { throw 'Disque VM inattendu.' }
        $svc = @(Get-VMIntegrationService -VMName $vm.Name | Where-Object { $_.Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480' })
        if ($svc.Count -ne 1 -or -not $svc[0].Enabled -or $svc[0].PrimaryStatusDescription -ne 'OK') { throw 'Service invité indisponible.' }
        if (Test-Path -LiteralPath $stage) { throw 'Staging déjà présent : arrêt sans écrasement.' }
        New-Item -Path $stage -ItemType Directory -ErrorAction Stop | Out-Null
        Write-Output "VM $($vm.Name), UUID $($vm.Id), état $($vm.State) ; service invité actif ; staging $stage"
    }
    Copy-Item -LiteralPath $localArchive -Destination (Join-Path $hostDirectory $archiveName) -ToSession $session -ErrorAction Stop
    Copy-Item -LiteralPath $localManifest -Destination (Join-Path $hostDirectory $manifestName) -ToSession $session -ErrorAction Stop
    Invoke-Command -Session $session -ArgumentList $hostDirectory,$archiveName,$expectedHash,$manifestName,$guestDirectory -ScriptBlock {
        param($stage,$archive,$hash,$manifest,$destination)
        $source = Join-Path $stage $archive
        $actual = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
        if ($actual -ne $hash) { throw 'Empreinte du staging inattendue.' }
        Write-Output "Archive staging SHA-256 : $actual"
        foreach ($name in @($archive,$manifest)) {
            $sourcePath = Join-Path $stage $name
            $destinationPath = Join-Path $destination $name
            Write-Output "Copy-VMFile -Name KVP-WDK-BUILD-LAB -SourcePath $sourcePath -DestinationPath $destinationPath -FileSource Host -CreateFullPath"
            Copy-VMFile -Name 'KVP-WDK-BUILD-LAB' -SourcePath $sourcePath -DestinationPath $destinationPath -FileSource Host -CreateFullPath -ErrorAction Stop
            Write-Output "Copy-VMFile terminé : $name"
        }
    }
} finally {
    if ($null -ne $session) { Remove-PSSession $session }
    Stop-Transcript | Out-Null
}
