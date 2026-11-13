$ErrorActionPreference='Stop'
$roles=@(
    [pscustomobject]@{Role='QUAL';Id=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';Cred='KVPNDISQual.cred.xml'},
    [pscustomobject]@{Role='C2';Id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';Cred='KVPC2Disposable.cred.xml'}
)
$results=@(foreach($role in $roles){
    $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$role.Cred))
    $guest=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role -ScriptBlock {
        param($cred,$role)
        $vm=Get-VM -Id $role.Id
        if($vm.State -ne 'Running'){throw 'VM not running'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
            $sessions=@(query user 2>&1)
            $logons=@(Get-CimInstance Win32_LogonSession -Filter 'LogonType=2 OR LogonType=10'|Select-Object LogonId,LogonType,StartTime)
            [pscustomobject]@{Computer=$env:COMPUTERNAME;Sessions=$sessions;InteractiveLogons=$logons;CurrentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value}
        }
    }
    [pscustomobject]@{Role=$role.Role;Guest=$guest}
})
$results|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'interactive-sessions-readonly.json') -Encoding utf8
$results|ConvertTo-Json -Depth 5
