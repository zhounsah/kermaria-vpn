[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$receipt = Get-Content -LiteralPath (Join-Path $root 'windows-msi-baseline.json') -Raw | ConvertFrom-Json -AsHashtable
if ($receipt.version -cne '1.0.54' -or $receipt.signature -cne 'Valid' -or $receipt.exitCode -ne 0) { throw 'MSI_BASELINE_UNCONFIRMED' }
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$result = Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI)) { throw 'GUEST_SCOPE_MISMATCH' }
    if (@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'DEFAULT_ROUTE_PRESENT' }
    $svc = Get-Service -Name 'KermariaVpnServerManagement' -ErrorAction Stop
    if ($svc.Status -ne 'Stopped') { throw 'UNEXPECTED_INITIAL_SERVICE_STATE' }
    Start-Service -Name $svc.Name
    $svc.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(60))
    $svc.Refresh()
    $entry = Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerManagement'"
    $tcp = @(Get-NetTCPConnection -OwningProcess $entry.ProcessId -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort)
    $ipsec = @(Get-CimInstance Win32_Process | Where-Object Name -eq 'Kermaria.SiteIpsec.exe' | Select-Object ProcessId,Name)
    [pscustomobject]@{computer=$env:COMPUTERNAME;service=$svc.Name;state=$svc.Status.ToString();pid=$entry.ProcessId;listeners=$tcp;siteProcesses=$ipsec;utc=[datetime]::UtcNow.ToString('o')}
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'windows-management-baseline.json') -Encoding UTF8
