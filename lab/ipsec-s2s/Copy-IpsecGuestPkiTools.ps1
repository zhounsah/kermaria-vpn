[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$files=@{
    'Kermaria.Pki.exe'='E8A916ED8D6B78A514D47E5DFCDFF0DA67C1825F7A62CE04C030CBFE237B5F43'
    'CrlService.exe'='C88D283B8BB268E8515EE8FF59F82F605CDC189C4C4B58D3BFC077D7C28B2499'
    'Initialize-IpsecGuestPki.ps1'='BFA4A50D623070764FDD6D9F4B6020C6C9DDFE5048D64BED7DB344B617E111F9'
}
foreach($name in $files.Keys){if((Get-FileHash -LiteralPath (Join-Path $root $name)).Hash -cne $files[$name]){throw 'HOST_TOOL_HASH_MISMATCH'}}
$credential=Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$session=New-PSSession -VMId $vm.Id -Credential $credential
try {
    $target='C:\KVP-IPSEC-S2S-LAB'
    foreach($name in $files.Keys) {
        $destination=Join-Path $target $name
        if(Invoke-Command -Session $session -ArgumentList $destination -ScriptBlock {param($p) Test-Path -LiteralPath $p}){throw 'GUEST_TOOL_EXISTS'}
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $destination -ToSession $session
        $actual=Invoke-Command -Session $session -ArgumentList $destination -ScriptBlock {param($p) (Get-FileHash -LiteralPath $p).Hash}
        if($actual -cne $files[$name]){throw 'GUEST_TOOL_HASH_MISMATCH'}
    }
    [pscustomobject]@{computer='KVP-S2S-WIN';files=@($files.Keys);verified=$true;utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root 'windows-pki-tools.json') -Encoding UTF8
} finally {Remove-PSSession $session}
