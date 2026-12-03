[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$name = 'KVP-IPSEC-S2S-LINUX'
$folder = Join-Path $root $name
$archive = Join-Path $root 'ubuntu-cloud.vhdx.gz'
$disk = Join-Path $folder 'system.vhdx'
if ((Get-VM -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $folder)) { throw 'VM_OR_FOLDER_EXISTS' }
for ($p = Get-Item -LiteralPath $root; $null -ne $p; $p = $p.Parent) {
    if ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'REPARSE_ANCESTOR' }
}
if ((Get-Volume -DriveLetter F).SizeRemaining -lt 100GB -or (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB -lt 12GB) { throw 'INSUFFICIENT_CAPACITY' }
$expected = @{'KVP-IPSEC-S2S-WAN'=@('KVP-IPSEC-S2S-WINDOWS'); 'KVP-IPSEC-S2S-LAN-B'=@()}
foreach ($key in $expected.Keys) {
    $sw = Get-VMSwitch -Name $key
    if ($sw.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -All | Where-Object { $_.SwitchId -eq $sw.Id -and $_.VMName -notin $expected[$key] }).Count) { throw 'SWITCH_SCOPE_MISMATCH' }
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -cne '22D1863C8EDE14B040F12EDDCF34F6567DDAF0C3512D19CFF38DD360CC2A98D2') { throw 'ARCHIVE_HASH_MISMATCH' }
New-Item -ItemType Directory -Path $folder | Out-Null
$sourceStream = [IO.File]::OpenRead($archive)
try {
    $gz = [IO.Compression.GzipStream]::new($sourceStream,[IO.Compression.CompressionMode]::Decompress)
    try { $output = [IO.File]::Open($disk,[IO.FileMode]::CreateNew); try { $gz.CopyTo($output) } finally { $output.Dispose() } } finally { $gz.Dispose() }
} finally { $sourceStream.Dispose() }
if ((Get-FileHash -LiteralPath $disk -Algorithm SHA256).Hash -cne 'EDAE6AA8FD14E1FC2B10A87BAAB9A7748ED0A2F22FBAEF640372F364FEE91351') { throw 'DISK_HASH_MISMATCH' }
Resize-VHD -Path $disk -SizeBytes 20GB
$vm = New-VM -Name $name -Generation 2 -MemoryStartupBytes 2GB -Path $folder -VHDPath $disk -SwitchName 'KVP-IPSEC-S2S-WAN'
Set-VM -VM $vm -ProcessorCount 2 -AutomaticCheckpointsEnabled $false -CheckpointType Standard -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
Set-VMMemory -VM $vm -DynamicMemoryEnabled $true -StartupBytes 2GB -MinimumBytes 2GB -MaximumBytes 4GB -Priority 0 -ErrorAction Stop
Get-VMNetworkAdapter -VM $vm | Rename-VMNetworkAdapter -NewName 'Transport'
Add-VMNetworkAdapter -VM $vm -Name 'LAN' -SwitchName 'KVP-IPSEC-S2S-LAN-B'
$nics = @(Get-VMNetworkAdapter -VM $vm)
if ($nics.Count -ne 2 -or @($nics | Where-Object { (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private' }).Count) { throw 'NIC_SCOPE_MISMATCH' }
foreach ($nic in $nics) {
    $assigned = @((Get-VMNetworkAdapter -All).MacAddress) + @((Get-NetAdapter).MacAddress | ForEach-Object { $_ -replace '[-:]','' })
    do {
        $bytes = [Security.Cryptography.RandomNumberGenerator]::GetBytes(6)
        $bytes[0] = 2
        $candidate = [Convert]::ToHexString($bytes)
    } while ($candidate -in $assigned)
    Set-VMNetworkAdapter -VMNetworkAdapter $nic -StaticMacAddress $candidate
}
$nics = @(Get-VMNetworkAdapter -VM $vm)
if (@($nics | Where-Object { $_.MacAddress -notmatch '^[0-9A-Fa-f]{12}$' -or $_.MacAddress -eq '000000000000' }).Count) { throw 'NIC_MAC_UNAVAILABLE' }
function Mac([string]$raw) { ($raw.ToLowerInvariant() -split '(..)' | Where-Object { $_ }) -join ':' }
$wan = Mac (($nics | Where-Object Name -eq 'Transport').MacAddress)
$lan = Mac (($nics | Where-Object Name -eq 'LAN').MacAddress)
$seed = Join-Path $folder 'seed'
New-Item -ItemType Directory -Path $seed | Out-Null
$keydir = Join-Path $root 'keys'
$client = (Get-Content -LiteralPath (Join-Path $keydir 'client_ed25519.pub') -Raw).Trim().Split(' ')[0..1] -join ' '
$public = (Get-Content -LiteralPath (Join-Path $keydir 'host_ed25519.pub') -Raw).Trim().Split(' ')[0..1] -join ' '
$private = ((Get-Content -LiteralPath (Join-Path $keydir 'host_ed25519') -Raw).Trim() -split '\r?\n' | ForEach-Object { '    ' + $_ }) -join "`n"
$userdata = @"
#cloud-config
hostname: kvp-ipsec-peer
manage_etc_hosts: true
users:
  - name: kvptest
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $client
ssh_pwauth: false
disable_root: true
ssh_keys:
  ed25519_private: |
$private
  ed25519_public: $public
"@
$network = @"
version: 2
ethernets:
  wan:
    match: {macaddress: '$wan'}
    set-name: wan0
    addresses: [198.18.30.2/24]
  lan:
    match: {macaddress: '$lan'}
    set-name: lan0
    addresses: [198.18.32.1/24]
"@
[IO.File]::WriteAllText((Join-Path $seed 'user-data'),$userdata,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $seed 'network-config'),$network,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $seed 'meta-data'),"instance-id: kvp-ipsec-s2s-20261202`nlocal-hostname: kvp-ipsec-peer`n",[Text.UTF8Encoding]::new($false))
$iso = Join-Path $folder 'seed.iso'
& 'C:\Program Files (x86)\Windows Kits\10\Assessment and Deployment Kit\Deployment Tools\amd64\Oscdimg\oscdimg.exe' -m -o -j1 -lCIDATA $seed $iso | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'SEED_CREATION_FAILED' }
Add-VMDvdDrive -VM $vm -Path $iso | Out-Null
Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority -FirstBootDevice (Get-VMHardDiskDrive -VM $vm)
if ((Get-VMFirmware -VM $vm).SecureBoot -ne 'On') { throw 'SECURE_BOOT_OFF' }
Start-VM -VM $vm
[pscustomobject]@{utc=[datetime]::UtcNow.ToString('o');name=$name;id=$vm.Id;state=(Get-VM -Id $vm.Id).State.ToString();secureBoot='On';nics=@($nics | Select-Object Name,SwitchName,MacAddress)} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'linux-created.json') -Encoding UTF8
