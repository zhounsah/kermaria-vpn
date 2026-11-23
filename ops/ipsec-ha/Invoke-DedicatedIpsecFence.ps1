#requires -Version 7.2
param([Parameter(Mandatory)][string]$ConfigurationPath)

$ErrorActionPreference = 'Stop'
try {
    if (![IO.Path]::IsPathFullyQualified($ConfigurationPath) -or $ConfigurationPath.StartsWith('\\')) { throw 'Local configuration path required' }
    $configFile = Get-Item -LiteralPath $ConfigurationPath
    if ($configFile.Length -gt 16384 -or ($configFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid fence configuration' }
    $trusted = @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544')
    $writeRights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    for ($entry = $configFile; $null -ne $entry; $entry = $(if ($entry -is [IO.FileInfo]) { $entry.Directory } else { $entry.Parent })) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected fence configuration' }
        $acl = Get-Acl -LiteralPath $entry.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'Untrusted fence configuration owner' }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted -and
                ($ace.FileSystemRights -band $writeRights) -and !($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) {
                throw 'Untrusted writer to fencing configuration'
            }
        }
    }
    $config = Get-Content -LiteralPath $configFile.FullName -Raw | ConvertFrom-Json -Depth 8
    $line = [Console]::ReadLine()
    if (!$line -or $line.Length -gt 4096) { throw 'Invalid fence request' }
    $request = $line | ConvertFrom-Json -Depth 4
    if ($request.action -cnotin @('status','off')) { throw 'Unsupported fence action' }
    $id = [Guid]::Empty
    if (![Guid]::TryParseExact($request.vmId, 'D', [ref]$id) -or $id -eq [Guid]::Empty) { throw 'Invalid VM identity' }
    $matching = @($config.virtualMachines | Where-Object { $_.id -ceq $id.ToString('D') })
    if ($matching.Count -ne 1 -or !$matching[0].name) { throw 'VM outside the fencing allowlist' }

    function Read-DedicatedVM {
        $vm = Hyper-V\Get-VM -Id $id
        $marked = $vm.Notes -cmatch '\AKermariaVpn:DedicatedIpsecAppliance(?:\z|[\s#])'
        if ($vm.VMId -ne $id -or $vm.Name -cne $matching[0].name -or !$marked) {
            throw 'VM does not match the dedicated appliance registration'
        }
        return $vm
    }

    $vm = Read-DedicatedVM
    if ($request.action -ceq 'off' -and $vm.State.ToString() -ne 'Off') {
        Hyper-V\Stop-VM -VM $vm -TurnOff -Confirm:$false
        $deadline = [DateTimeOffset]::UtcNow.AddSeconds(20)
        do {
            $vm = Read-DedicatedVM
            if ($vm.State.ToString() -eq 'Off') { break }
            Start-Sleep -Milliseconds 250
        } while ([DateTimeOffset]::UtcNow -lt $deadline)
    }
    $state = switch ($vm.State.ToString()) {
        'Off' { 'off' }
        'Running' { 'on' }
        default { throw 'VM power state indeterminate' }
    }
    if ($request.action -ceq 'off' -and $state -ne 'off') { throw 'Fencing effect unconfirmed' }
    @{vmId = $id.ToString('D'); state = $state} | ConvertTo-Json -Compress
} catch {
    [Console]::Error.WriteLine('Dedicated IPsec appliance fence request refused or unconfirmed.')
    exit 1
}
