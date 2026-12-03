[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Server','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][pscredential]$AuthorizedBootstrapCredential
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common/KvpLabCredential.ps1')
$guest = 'KVP-P0-' + $Role.ToUpperInvariant()
$common = Get-KvpLabGuestCredential -ComputerName $guest
$invoke = Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'

try {
    $enrollmentParameters = @{
        Role = $Role
        EvidenceDirectory = $EvidenceDirectory
        AuthorizedBootstrapCredential = $AuthorizedBootstrapCredential
        ArgumentList = @($common.Password)
        ScriptBlock = {
            param([Security.SecureString]$newPassword)
            $ErrorActionPreference = 'Stop'
            $account = Get-LocalUser -ErrorAction Stop | Where-Object Name -eq 'KvpLabAdmin'
            if ($account) { return [pscustomobject]@{ Created = $false } }
            $account = New-LocalUser -Name 'KvpLabAdmin' -Password $newPassword -ErrorAction Stop
            $administrators = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
            Add-LocalGroupMember -SID $administrators -Member $account -ErrorAction Stop
            [pscustomobject]@{ Created = $true }
        }
    }
    $enrollment = & $invoke @enrollmentParameters
    $guestVerification = & $invoke -Role $Role -EvidenceDirectory $EvidenceDirectory -UseLabAdmin -ScriptBlock {
        [pscustomobject]@{ Computer = $env:COMPUTERNAME; Account = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    }
    [pscustomobject]@{
        Computer = $guestVerification.Computer
        Account = $guestVerification.Account
        Created = $enrollment.Created
        PowerShellDirect = 'Verified'
        HistoricalAccount = 'Retained'
    }
} finally {
    $common.Password.Dispose()
}
