# Prévol NRPT en lecture seule sur C2 jetable, jamais sur le poste ou un réseau de production.
$ErrorActionPreference = 'Stop'
$credentialPath = Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') 'KVPC2Disposable.cred.xml'
$credential = Import-Clixml -LiteralPath $credentialPath
if ($credential -isnot [System.Management.Automation.PSCredential]) { throw 'Type de credential inattendu' }
$guest = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($vmCredential)
    if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Hôte inattendu' }
    $vm = Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b') -ErrorAction Stop
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96') -ErrorAction Stop
    if ($vm.Name -cne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or
        $switch.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -VM $vm | Where-Object SwitchId -eq $switch.Id).Count -ne 1) {
        throw 'Isolation C2 inattendue'
    }
    Invoke-Command -VMId $vm.Id -Credential $vmCredential -ErrorAction Stop -ScriptBlock {
        if (@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -ne 0 -or
            @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue).Count -ne 0 -or
            @(Get-NetIPInterface | Where-Object Forwarding -eq 'Enabled').Count -ne 0) { throw 'Isolation invitée inattendue' }
        $class = Get-CimClass -Namespace 'root/Microsoft/Windows/DNS' -ClassName 'PS_DnsClientNrptRule' -ErrorAction Stop
        $localRules = @(Get-DnsClientNrptRule -ErrorAction Stop)
        $effective = @(Get-DnsClientNrptPolicy -ErrorAction Stop)
        [pscustomobject]@{
            Mode = 'LAB_ONLY'; Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME
            Os = (Get-CimInstance Win32_OperatingSystem).Caption
            NrptClass = $class.CimClassName
            NrptMethods = @($class.CimClassMethods | ForEach-Object Name | Sort-Object)
            LocalRuleCount = $localRules.Count; EffectivePolicyCount = $effective.Count
            MiniportCount = @(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*').Count
        }
    }
}
$guest | ConvertTo-Json -Depth 5
