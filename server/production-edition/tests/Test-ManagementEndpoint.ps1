$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../install/ManagementEndpoint.ps1')
$count=0
foreach($url in @('http://127.0.0.1:18888','http://[::1]:18889','https://console.example.invalid:24443')) {
    if ((Get-KermariaManagementEndpoint $url) -cne $url) { throw 'Explicit owner endpoint changed.' }; $count++
}
foreach($url in @('http://127.0.0.1:0','http://console.example.invalid:18888','ftp://127.0.0.1:15555','https://u:p@console.example.invalid:24443','https://console.example.invalid:24443/path','https://console.example.invalid:24443/?x=1','https://console.example.invalid:24443/#a')) {
    $rejected=$false; try { Get-KermariaManagementEndpoint $url | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw "Invalid endpoint accepted: $url" }; $count++
}
$command=Get-KermariaManagementCommand -Executable 'C:\Program Files\Kermaria VPN\api\Kermaria.ControlApi.exe' -DataDirectory 'C:\ProgramData\KermariaVPN\Server' -ManagementUrl 'http://127.0.0.1:18888'
if ($command -notlike '*--management-url "http://127.0.0.1:18888"' -or $command -match ':0"') { throw 'Stable endpoint missing from service command.' }; $count++
Write-Output "PASS: $count pure endpoint/command assertions; no listener, SCM or installation."
