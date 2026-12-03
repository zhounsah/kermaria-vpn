[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
$peer = Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'windows-network.json') -PathType Leaf)) { throw 'NETWORK_NOT_INITIALIZED' }
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$session = New-PSSession -VMId $vm.Id -Credential $credential
try {
    $guestRoot = 'C:\KVP-IPSEC-S2S-LAB'
    Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
        param($path)
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
        if (-not (Test-Path -LiteralPath $path)) {
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true,$false)
            foreach ($sid in @($identity,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
            }
            New-Item -ItemType Directory -Path $path | Out-Null
            Set-Acl -LiteralPath $path -AclObject $acl
        }
        $item = Get-Item -LiteralPath $path
        $actual = Get-Acl -LiteralPath $path
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $actual.AreAccessRulesProtected -or @($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($identity.Value,'S-1-5-18') }).Count) { throw 'GUEST_DIRECTORY_UNPROTECTED' }
    }
    $hostKey = Join-Path $root 'keys\client_ed25519'
    $guestKey = Join-Path $guestRoot 'client_ed25519'
    $expectedHash = (Get-FileHash -LiteralPath $hostKey).Hash
    $existingHash = Invoke-Command -Session $session -ArgumentList $guestKey -ScriptBlock { param($path) if (Test-Path -LiteralPath $path -PathType Leaf) { (Get-FileHash -LiteralPath $path).Hash } }
    if ($existingHash -and $existingHash -cne $expectedHash) { throw 'GUEST_KEY_MISMATCH' }
    if (-not $existingHash) { Copy-Item -LiteralPath $hostKey -Destination $guestKey -ToSession $session }
    $hostPublic = ((Get-Content -LiteralPath (Join-Path $root 'keys\host_ed25519.pub') -Raw).Trim().Split(' ')[0..1] -join ' ')
    $result = Invoke-Command -Session $session -ArgumentList $guestRoot,$hostPublic -ScriptBlock {
        param($path,$hostPublic)
        $ErrorActionPreference = 'Stop'
        $knownHosts = Join-Path $path 'known_hosts'
        [IO.File]::WriteAllText($knownHosts,"198.18.30.2 $hostPublic`n",[Text.UTF8Encoding]::new($false))
        $ssh = Get-Command ssh.exe -ErrorAction Stop
        $key = Join-Path $path 'client_ed25519'
        $output = & $ssh.Source -F NUL -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$knownHosts" -o ConnectTimeout=8 -i $key 'kvptest@198.18.30.2' 'hostname; cloud-init status; ip -br -4 addr; ip -4 route; test ! -f /run/reboot-required'
        if ($LASTEXITCODE -ne 0) { throw "PINNED_SSH_FAILED_$LASTEXITCODE" }
        [pscustomobject]@{peerOutput=@($output);utc=[datetime]::UtcNow.ToString('o')}
    }
    $result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'linux-peer-observation.json') -Encoding UTF8
} finally { Remove-PSSession $session }
