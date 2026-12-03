[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$BuildDirectory)
$ErrorActionPreference='Stop'
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$out=[IO.Path]::GetFullPath($BuildDirectory)
if($out.Equals($repo,[StringComparison]::OrdinalIgnoreCase) -or $out.StartsWith($repo.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'BUILD_MUST_BE_OUTSIDE_REPOSITORY'}
if(Test-Path -LiteralPath $out){throw 'BUILD_DIRECTORY_EXISTS'}
$tree='C:\Users\zhounsah\Documents\Dev\KermariaVPN-IPsecBuild-20261202'
$src=Join-Path $tree 'source\src\libstrongswan'
$cfg=Join-Path $tree 'neutral-strongswan-20261202-02\config.h'
$lib=Join-Path $tree 'neutral-strongswan-20261202-02\src\libstrongswan\.libs\libstrongswan.a'
$crypto=Join-Path $repo '.codex\builds\ipsec-lab-20261202-04\payload\site-to-site\libcrypto-4-x64.dll'
$probe=Join-Path $PSScriptRoot 'cng-expiry-lab-probe.c'
$bridge=Join-Path $repo 'ops\ipsec-windows\cng_strongswan_key.c'
$adapter=Join-Path $repo 'ops\ipsec-windows\cng_ecdsa_sign.c'
function Test-ExpirySourcePin([string]$Path,[string]$Kind) {
    $pins=switch -CaseSensitive ($Kind) {
        'probe' { @('BED0F9FA61A4B1F09FE38E8C3014E73DC08BB3C6D3B735B939F7178FB7C4E9B3','15A7F073B4090B8B7D56F3A3C15DF004D209C327425E38B7FA7A484D2C5C6792') }
        'bridge' { @('CF83C7580D349F9A343ED061311DFB197C148CA096E2A7AEF56FA98E1F99253A','6EC2B568A7F0C5248F4DFAC12C9D63D05B9D3DA52C3430BFF9C77F9CB0C0AACA') }
        'adapter' { @('11D99AE699FA06069EF845A6F65774E0E93775AC9FC6736C567D67DC0412B7B8','BEBA76F687037BEAC2587FA9ABB39B7B852166404F00525EEC4A004C77615338') }
        default { return $false }
    }
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return $false}
    $actual=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    return $actual -ceq $pins[0] -or $actual -ceq $pins[1]
}
if(-not (Test-ExpirySourcePin $probe 'probe') -or -not (Test-ExpirySourcePin $bridge 'bridge') -or -not (Test-ExpirySourcePin $adapter 'adapter')){throw 'BUILD_INPUT_PIN_MISMATCH'}
foreach($input in @(
    @{path=$cfg;hash='C8207C889BE57EAB4D4952052F6D4CFED5EC8F790826D74D037683F55A7B7094'},
    @{path=$lib;hash='7D54B29CDD5F23D3023AAA18532D0A48D535C6BE87D1AF43F43D47CCA6119991'},
    @{path=$crypto;hash='A767E2E0935363D5372DF5A4C1518E7F4EE8C90F8442861DFF6E3FD5DBB5EF57'}
)){
    if(-not (Test-Path -LiteralPath $input.path -PathType Leaf) -or (Get-FileHash -LiteralPath $input.path -Algorithm SHA256).Hash -cne $input.hash){throw 'BUILD_INPUT_PIN_MISMATCH'}
}
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
& gendef - $crypto | Set-Content -LiteralPath (Join-Path $out 'cng-expiry-crypto.def') -Encoding ascii
if($LASTEXITCODE -ne 0){throw 'GENDEF_FAILED'}
& dlltool -d (Join-Path $out 'cng-expiry-crypto.def') -D libcrypto-4-x64.dll -l (Join-Path $out 'cng-expiry-crypto.dll.a')
if($LASTEXITCODE -ne 0){throw 'DLLTOOL_FAILED'}
& gcc -std=gnu11 -O2 -Wall -Wextra -Wno-unused-parameter -include $cfg "-I$src" -c $bridge -o (Join-Path $out 'cng-bridge.o')
if($LASTEXITCODE -ne 0){throw 'BRIDGE_BUILD_FAILED'}
& gcc -std=gnu11 -O2 -Wall -Wextra -Werror -c $adapter -o (Join-Path $out 'cng-adapter.o')
if($LASTEXITCODE -ne 0){throw 'ADAPTER_BUILD_FAILED'}
& gcc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -include $cfg "-I$src" -c $probe -o (Join-Path $out 'cng-expiry-probe.o')
if($LASTEXITCODE -ne 0){throw 'PROBE_BUILD_FAILED'}
& gcc -o (Join-Path $out 'cng-expiry-lab-probe.exe') (Join-Path $out 'cng-expiry-probe.o') (Join-Path $out 'cng-bridge.o') (Join-Path $out 'cng-adapter.o') $lib (Join-Path $out 'cng-expiry-crypto.dll.a') -lncrypt -lbcrypt -lws2_32 -ladvapi32 -lcrypt32 -liphlpapi -lshlwapi -lwinhttp -lntdll -luserenv -lwinpthread
if($LASTEXITCODE -ne 0){throw 'LINK_FAILED'}
Get-FileHash -LiteralPath (Join-Path $out 'cng-expiry-lab-probe.exe') -Algorithm SHA256
Write-Output 'BUILT ONLY: no certificate, key, credential set, VM, signing or execution'
