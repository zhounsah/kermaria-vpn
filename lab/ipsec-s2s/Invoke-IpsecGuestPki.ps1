[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'windows-pki-tools.json'))) { throw 'PKI_TOOLS_UNCONFIRMED' }
$credential=Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $script='C:\KVP-IPSEC-S2S-LAB\Initialize-IpsecGuestPki.ps1'
    $out=@()
    foreach($step in @('Initialize','Issue','Publish','Verify')) { $out+=@(& $script -Step $step | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'step' }) }
    if($out.Count -ne 4 -or $out[-1].http -ne 200 -or $out[-1].serverKeyExportPolicy -cne 'None'){throw 'PKI_PROOF_INCOMPLETE'}
    [pscustomobject]@{steps=$out;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $root 'windows-pki-observation.json') -Encoding UTF8
