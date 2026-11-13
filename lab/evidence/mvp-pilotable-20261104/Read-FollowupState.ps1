$ErrorActionPreference = 'Stop'
$root = Join-Path $env:LOCALAPPDATA 'KermariaVPN'
$c2Credential = Import-Clixml -LiteralPath (Join-Path $root 'KVPC2Disposable.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $c2Credential -ScriptBlock {
    param($c2Credential)
    $c2Id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $qualId = [guid]'40900de7-8bf6-434e-8575-e626c52ecd14'
    $c2 = Get-VM -Id $c2Id
    $qual = Get-VM -Id $qualId
    if ($c2.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $c2.State -ne 'Running' -or
        $qual.Name -ne 'KVP-P10-NDIS-QUAL-01' -or $qual.State -ne 'Running') { throw 'VM identity/state mismatch' }
    $c2Switch = [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96'
    $qualSwitch = [guid]'b1d46dbf-e293-474a-a455-07abfa885d3d'
    if (@(Get-VMNetworkAdapter -VM $c2 | Where-Object SwitchId -eq $c2Switch).Count -ne 1 -or
        @(Get-VMNetworkAdapter -VM $qual | Where-Object SwitchId -eq $qualSwitch).Count -ne 1) { throw 'Private switch mismatch' }
    $c2State = Invoke-Command -VMId $c2Id -Credential $c2Credential -ScriptBlock {
        $profilePath = 'C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json'
        $profile = Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
        $service = Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent')
        $accounts = @(Get-LocalUser | Where-Object { $_.SID.Value -in @($profile.Profiles[0].AuthorizedSids) } |
            ForEach-Object { [pscustomobject]@{ Name=$_.Name; Sid=$_.SID.Value; Enabled=$_.Enabled } })
        [pscustomobject]@{
            Guest=$env:COMPUTERNAME
            Utc=[DateTime]::UtcNow.ToString('o')
            Service=$service | Select-Object Name,State,StartName,StartMode,PathName
            ImagePath=$key.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            Environment=@($key.GetValue('Environment'))
            ProfileId=$profile.Profiles[0].Id
            AuthorizedSids=@($profile.Profiles[0].AuthorizedSids)
            Accounts=$accounts
            ProfileHash=(Get-FileHash -LiteralPath $profilePath -Algorithm SHA256).Hash
            ProfileOwner=(Get-Acl -LiteralPath $profilePath).Owner
            Miniport=@(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*' |
                Select-Object Name,Status,MacAddress)
            DefaultRoutes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                Select-Object DestinationPrefix,NextHop)
        }
    }
    [pscustomobject]@{
        Utc=[DateTime]::UtcNow.ToString('o')
        C2Host=$c2 | Select-Object Name,Id,State,Status
        QualHost=$qual | Select-Object Name,Id,State,Status
        QualIntegration=@(Get-VMIntegrationService -VM $qual | Select-Object Name,Enabled,PrimaryStatusDescription)
        C2=$c2State
        QualPowerShellDirect='NotRetriedAfterAuthenticationFailure'
    }
}
$path = Join-Path $PSScriptRoot 'followup-state.json'
$result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $path -Encoding utf8
$result | Select-Object Utc,C2Host,QualHost,C2,QualPowerShellDirect | ConvertTo-Json -Depth 5
