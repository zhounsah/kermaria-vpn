[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$archive=Join-Path $root 'ubuntu-cloud.vhdx.gz'
$expectedArchive='22D1863C8EDE14B040F12EDDCF34F6567DDAF0C3512D19CFF38DD360CC2A98D2'
$expectedDisk='EDAE6AA8FD14E1FC2B10A87BAAB9A7748ED0A2F22FBAEF640372F364FEE91351'
$cases=@(
    @{Name='KVP-IPSEC-S2S-CLIENT-A';Switch='KVP-IPSEC-S2S-LAN-A';Router='KVP-IPSEC-S2S-WINDOWS';Address='10.245.31.2/24';Destination='10.245.32.0/24';Gateway='10.245.31.1';Host='kvp-ipsec-client-a'},
    @{Name='KVP-IPSEC-S2S-CLIENT-B';Switch='KVP-IPSEC-S2S-LAN-B';Router='KVP-IPSEC-S2S-LINUX';Address='10.245.32.2/24';Destination='10.245.31.0/24';Gateway='10.245.32.1';Host='kvp-ipsec-client-b'}
)
for($p=Get-Item -LiteralPath $root;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'REPARSE_ANCESTOR'}}
if((Get-Volume -DriveLetter F).SizeRemaining -lt 100GB -or (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory*1KB -lt 12GB){throw 'INSUFFICIENT_CAPACITY'}
if((Get-FileHash -LiteralPath $archive).Hash -cne $expectedArchive){throw 'ARCHIVE_HASH_MISMATCH'}
$sshKeygen=(Get-Command ssh-keygen.exe -ErrorAction Stop).Source
$isoTool='C:\Program Files (x86)\Windows Kits\10\Assessment and Deployment Kit\Deployment Tools\amd64\Oscdimg\oscdimg.exe'
if(-not (Test-Path -LiteralPath $isoTool -PathType Leaf)){throw 'ISO_TOOL_MISSING'}
$authorized=(Get-Content -LiteralPath (Join-Path $root 'keys\client_ed25519.pub') -Raw).Trim().Split(' ')[0..1] -join ' '
if($authorized -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+$'){throw 'AUTHORIZED_KEY_INVALID'}
foreach($c in $cases){
    if((Get-VM -Name $c.Name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath (Join-Path $root $c.Name))){throw 'VM_OR_FOLDER_EXISTS'}
    $sw=Get-VMSwitch -Name $c.Switch
    if($sw.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -All|Where-Object {$_.SwitchId -eq $sw.Id -and $_.VMName -cne $c.Router}).Count){throw 'SWITCH_SCOPE_MISMATCH'}
}
$records=@()
foreach($c in $cases){
    if((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory*1KB -lt 10GB){throw 'CAPACITY_CHANGED'}
    $folder=Join-Path $root $c.Name;New-Item -ItemType Directory -Path $folder|Out-Null
    $disk=Join-Path $folder 'system.vhdx';$inputStream=[IO.File]::OpenRead($archive)
    try {$gz=[IO.Compression.GzipStream]::new($inputStream,[IO.Compression.CompressionMode]::Decompress);try {$output=[IO.File]::Open($disk,[IO.FileMode]::CreateNew);try {$gz.CopyTo($output)} finally {$output.Dispose()}} finally {$gz.Dispose()}} finally {$inputStream.Dispose()}
    if((Get-FileHash -LiteralPath $disk).Hash -cne $expectedDisk){throw 'DISK_HASH_MISMATCH'}
    Resize-VHD -Path $disk -SizeBytes 20GB
    $vm=New-VM -Name $c.Name -Generation 2 -MemoryStartupBytes 2GB -Path $folder -VHDPath $disk -SwitchName $c.Switch
    Set-VM -VM $vm -ProcessorCount 2 -AutomaticCheckpointsEnabled $false -CheckpointType Standard -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Set-VMMemory -VM $vm -DynamicMemoryEnabled $true -StartupBytes 2GB -MinimumBytes 2GB -MaximumBytes 4GB -Priority 0 -ErrorAction Stop
    $nic=Get-VMNetworkAdapter -VM $vm
    $assigned=@((Get-VMNetworkAdapter -All).MacAddress)+@((Get-NetAdapter).MacAddress|ForEach-Object {$_ -replace '[-:]',''})
    do {$bytes=[Security.Cryptography.RandomNumberGenerator]::GetBytes(6);$bytes[0]=2;$mac=[Convert]::ToHexString($bytes)} while($mac -in $assigned)
    Set-VMNetworkAdapter -VMNetworkAdapter $nic -StaticMacAddress $mac
    $macText=($mac.ToLowerInvariant() -split '(..)'|Where-Object {$_}) -join ':'
    $key=Join-Path $folder 'host_ed25519'
    & $sshKeygen -q -t ed25519 -N '' -f $key 2>$null
    if($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $key) -or -not (Test-Path -LiteralPath "$key.pub")){throw 'HOST_KEY_GENERATION_FAILED'}
    $pub=(Get-Content -Raw -LiteralPath "$key.pub").Trim().Split(' ')[0..1] -join ' '
    $private=((Get-Content -Raw -LiteralPath $key).Trim() -split '\r?\n'|ForEach-Object {'    '+$_}) -join "`n"
    $seed=Join-Path $folder 'seed';New-Item -ItemType Directory -Path $seed|Out-Null
    $userData=@"
#cloud-config
hostname: $($c.Host)
manage_etc_hosts: true
users:
  - name: kvptest
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $authorized
ssh_pwauth: false
disable_root: true
ssh_keys:
  ed25519_private: |
$private
  ed25519_public: $pub
"@
    $network=@"
version: 2
ethernets:
  lan:
    match: {macaddress: '$macText'}
    set-name: lan0
    addresses: [$($c.Address)]
    routes:
      - to: $($c.Destination)
        via: $($c.Gateway)
"@
    [IO.File]::WriteAllText((Join-Path $seed 'user-data'),$userData,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $seed 'network-config'),$network,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $seed 'meta-data'),"instance-id: $($c.Name.ToLowerInvariant())`nlocal-hostname: $($c.Host)`n",[Text.UTF8Encoding]::new($false))
    $userData=$null;$private=$null
    $iso=Join-Path $folder 'seed.iso'
    & $isoTool -m -o -j1 -lCIDATA $seed $iso|Out-Null
    if($LASTEXITCODE -ne 0){throw 'SEED_CREATION_FAILED'}
    Add-VMDvdDrive -VM $vm -Path $iso|Out-Null
    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority -FirstBootDevice (Get-VMHardDiskDrive -VM $vm)
    if((Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'SECURE_BOOT_OFF'}
    Start-VM -VM $vm
    $records+=@([pscustomobject]@{name=$c.Name;id=$vm.Id;switch=$c.Switch;address=$c.Address;route=$c.Destination;gateway=$c.Gateway;hostKeySha256=(Get-FileHash -LiteralPath "$key.pub").Hash;memoryBytes=1GB;cpu=1})
}
$receipt=Join-Path $root 'lan-clients-created.json'
if(Test-Path -LiteralPath $receipt){throw 'RECEIPT_EXISTS'}
[pscustomobject]@{clients=$records;utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $receipt -Encoding UTF8
