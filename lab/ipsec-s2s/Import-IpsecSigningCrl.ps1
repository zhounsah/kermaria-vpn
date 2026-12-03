[CmdletBinding()]
param([ValidateSet('Base','Delta')][string]$Kind='Base')
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$name=if($Kind -eq 'Delta'){'lab-signing-delta.crl'}else{'lab-signing.crl'}
$crl=Join-Path $root $name
$hash=if($Kind -eq 'Delta'){'1A3AB943562187D77C1F038951C23CB4014CFA80E36F0525EF964FF53D0F0D14'}else{'17B414ED5A5562DADEB72848191C31D1006FE199C85578DD95124C3B03EE7BED'}
if ((Get-FileHash -LiteralPath $crl).Hash -cne $hash) { throw 'CRL_HASH_MISMATCH' }
$credential=Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$session=New-PSSession -VMId $vm.Id -Credential $credential
try {
    $target=Join-Path 'C:\KVP-IPSEC-S2S-LAB' $name
    if (Invoke-Command -Session $session -ArgumentList $target -ScriptBlock {param($p) Test-Path -LiteralPath $p}) { throw 'GUEST_CRL_EXISTS' }
    Copy-Item -LiteralPath $crl -Destination $target -ToSession $session
    $result=Invoke-Command -Session $session -ArgumentList $target,$hash -ScriptBlock {
        param($path,$expected)
        $ErrorActionPreference='Stop'
        if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI)) { throw 'GUEST_SCOPE_MISMATCH' }
        if ((Get-FileHash -LiteralPath $path).Hash -cne $expected) { throw 'GUEST_CRL_HASH_MISMATCH' }
        $lines=& "$env:SystemRoot\system32\certutil.exe" -addstore CA $path 2>&1
        if ($LASTEXITCODE -ne 0) { throw "CRL_IMPORT_FAILED_$LASTEXITCODE" }
        [pscustomobject]@{computer=$env:COMPUTERNAME;crlSha256=$expected;certutilExit=$LASTEXITCODE;utc=[datetime]::UtcNow.ToString('o')}
    }
    $result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root ("windows-signing-crl-$Kind-import.json")) -Encoding UTF8
} finally { Remove-PSSession $session }
