$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$qualPath = Join-Path $PSScriptRoot 'qual-pnp-readonly.json'
$c2Path = Join-Path $root 'c2-reinstall-after-rollback-20261104\c2-installed-readonly.json'
$qual = Get-Content -LiteralPath $qualPath -Raw | ConvertFrom-Json
$c2 = Get-Content -LiteralPath $c2Path -Raw | ConvertFrom-Json
if ($qual.VMId -ne '40900de7-8bf6-434e-8575-e626c52ecd14' -or $c2.Computer -ne 'KVP-P10D-C2') { throw 'Client evidence identity mismatch' }
if (@($qual.Guest.PnP).Count -ne 1 -or @($qual.Guest.SystemDriver).Count -ne 1 -or @($c2.SystemDriver).Count -ne 1 -or @($c2.Adapter).Count -ne 1) { throw 'Client evidence cardinality mismatch' }
$qualDevice = $qual.Guest.PnP
$qualAdapter = @($qual.Guest.Adapters | Where-Object InterfaceDescription -eq 'Kermaria VPN Ethernet LAB_ONLY')
$qualIds = @(($qual.Guest.PnPProperties | Where-Object InstanceId -eq $qualDevice.InstanceId).Properties | Where-Object Key -eq 'DEVPKEY_Device_HardwareIds' | Select-Object -ExpandProperty Data)
$c2Ids = @(($c2.Properties | Where-Object Key -eq 'DEVPKEY_Device_HardwareIds').Data)
if ($qualAdapter.Count -ne 1 -or $qualDevice.Status -ne 'OK' -or $c2.Device.Status -ne 'OK' -or $qual.Guest.SystemDriver.State -ne 'Running' -or $c2.SystemDriver.State -ne 'Running' -or 'ROOT\KERMARIAVPNLAB' -notin $qualIds -or 'ROOT\KERMARIAVPNLAB' -notin $c2Ids -or $qual.Guest.InstalledSysSHA256 -ne '178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E' -or $c2.InstalledSysSHA256 -ne '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267') { throw 'Client PnP evidence mismatch' }
$clients = @(
    [ordered]@{
        vm_id = $qual.VMId; pnp_instance_id = $qualDevice.InstanceId; hardware_id = 'ROOT\KERMARIAVPNLAB'
        pnp_status = $qualDevice.Status; driver_status = $qual.Guest.SystemDriver.State
        interface_guid = $qualAdapter[0].InterfaceGuid; net_luid = [string]$qualAdapter[0].NetLuid; mac = $qualAdapter[0].MacAddress
        installed_sys_sha256 = $qual.Guest.InstalledSysSHA256; proof_path = (Resolve-Path -LiteralPath $qualPath).Path; proof_sha256 = (Get-FileHash -LiteralPath $qualPath -Algorithm SHA256).Hash
    },
    [ordered]@{
        vm_id = '69cc8775-23ae-4651-90e7-1804cf8ad68b'; pnp_instance_id = $c2.Device.InstanceId; hardware_id = 'ROOT\KERMARIAVPNLAB'
        pnp_status = $c2.Device.Status; driver_status = $c2.SystemDriver.State
        interface_guid = $c2.Adapter[0].InterfaceGuid; net_luid = [string]$c2.Adapter[0].NetLuid; mac = $c2.Adapter[0].MacAddress
        installed_sys_sha256 = $c2.InstalledSysSHA256; proof_path = (Resolve-Path -LiteralPath $c2Path).Path; proof_sha256 = (Get-FileHash -LiteralPath $c2Path -Algorithm SHA256).Hash
    }
)
if ($clients[0].mac -eq $clients[1].mac) { throw 'Miniport MACs must differ' }
$output = [ordered]@{ mode = 'LAB_ONLY'; observed_utc = [DateTime]::UtcNow.ToString('o'); clients = $clients }
$path = Join-Path $PSScriptRoot 'two-miniports-evidence.json'
$output | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding utf8
$output | ConvertTo-Json -Depth 8
