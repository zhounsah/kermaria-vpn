[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Server','Client','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory, ParameterSetName='Command')][scriptblock]$ScriptBlock,
    [Parameter(ParameterSetName='Command')][object[]]$ArgumentList = @(),
    [Parameter(Mandatory, ParameterSetName='Copy')][string[]]$HostFile,
    [switch]$UseLabAdmin,
    [pscredential]$AuthorizedBootstrapCredential
)
$ErrorActionPreference = 'Stop'
$hostname = 'KERMARIA-SRV-01.home.bzh'
$computer = 'KVP-P0-' + $Role.ToUpperInvariant()
$name = 'KVP-SSL-P0-' + $Role.ToUpperInvariant()
$receipt = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "vm-created-$Role.json") -Raw | ConvertFrom-Json
[guid]$id = [guid]::Empty
if ($receipt.name -cne $name -or $receipt.computer -cne $computer -or
    -not [guid]::TryParse($receipt.id, [ref]$id) -or $id -eq [guid]::Empty) {
    throw 'Reçu de création de VM invalide.'
}
. (Join-Path $PSScriptRoot 'CloneConnectMembership.ps1')
Assert-CloneConnectRole $Role $id $receipt.name $receipt.computer
if ($UseLabAdmin -and $AuthorizedBootstrapCredential) { throw 'Choisir un seul mode de connexion invité.' }
if ($Role -eq 'Client' -and ($UseLabAdmin -or $AuthorizedBootstrapCredential)) {
    throw 'La VM cliente incidente reste exclue de cette migration.'
}
if ($UseLabAdmin) {
    . (Join-Path $PSScriptRoot '../common/KvpLabCredential.ps1')
    $credential = Get-KvpLabGuestCredential -ComputerName $computer
} elseif ($AuthorizedBootstrapCredential) {
    if ($AuthorizedBootstrapCredential.UserName -notmatch ('^(?:' + [regex]::Escape($computer) + '|[.])\\[A-Za-z0-9_.-]+$')) {
        throw 'Credential de reprise local explicitement qualifié attendu.'
    }
    $credential = [pscredential]::new(
        "$computer\$($AuthorizedBootstrapCredential.UserName.Split('\')[-1])",
        $AuthorizedBootstrapCredential.Password)
} else {
    $privateRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
    $credentialPath = Join-Path $privateRoot "$Role.cred.xml"
    foreach ($path in @($privateRoot, $credentialPath)) {
        $item = Get-Item -LiteralPath $path
        $acl = Get-Acl -LiteralPath $path
        $operator = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            ($path -eq $privateRoot -and -not $acl.AreAccessRulesProtected) -or
            ($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($operator, 'S-1-5-18')
            })) { throw 'Stockage DPAPI du banc non reconnu.' }
    }
    $credential = Import-Clixml -LiteralPath $credentialPath
    if ($credential -isnot [pscredential] -or $credential.UserName -cne "$computer\KvpP0Admin") {
        throw 'Identité locale différente du rôle demandé.'
    }
}
$invocation = @{
    id = $id; name = $name; computer = $computer; role = $Role
    source = if ($ScriptBlock) { $ScriptBlock.ToString() } else { $null }
    arguments = $ArgumentList
    files = $HostFile
    expectedLocalAccount = if ($UseLabAdmin -or $AuthorizedBootstrapCredential) { $credential.UserName } else { $null }
    membershipGuard = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneConnectMembership.ps1'))
}
Invoke-Command -ComputerName $hostname -ArgumentList $invocation,$credential -ScriptBlock {
    param($request, $credential)
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Hôte Hyper-V différent.' }
    . ([scriptblock]::Create($request.membershipGuard))
    $vm = Get-VM -Id $request.id
    if ($vm.Name -cne $request.name -or $vm.State -ne 'Running') { throw 'VM de recette non confirmée ou arrêtée.' }
    $expected = switch ($request.role) {
        'Client' { @('KVP-SSL-P0-TRANSPORT') }
        'Peer' { @('KVP-SSL-P0-LAN') }
        default { @('KVP-SSL-P0-LAN','KVP-SSL-P0-TRANSPORT') }
    }
    $adapters = @(Get-VMNetworkAdapter -VM $vm)
    if ($adapters.Count -ne $expected.Count -or (Compare-Object @($expected | Sort-Object) @($adapters.SwitchName | Sort-Object))) {
        throw 'Interfaces Hyper-V différentes du banc prévu.'
    }
    foreach ($adapter in $adapters) {
        $switch = Get-VMSwitch -Id $adapter.SwitchId
        $members=@(Get-CloneConnectVerifiedMembers $switch.Id {Get-VMNetworkAdapter -All} {param($id) Get-VM -Id $id -ErrorAction Stop})
        Assert-CloneConnectSwitch $switch $members ([guid]$request.id)
    }
    $session = New-PSSession -VMId $vm.Id -Credential $credential
    try {
        Invoke-Command -Session $session -ArgumentList $request.computer,$request.expectedLocalAccount -ScriptBlock {
            param($expectedComputer,$expectedLocalAccount)
            $ErrorActionPreference = 'Stop'
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            if ($env:COMPUTERNAME -cne $expectedComputer -or
                -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                throw 'Ordinateur ou jeton administrateur invité non confirmé.'
            }
            if ($expectedLocalAccount -and ($identity.Name -ine $expectedLocalAccount -or
                (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain)) {
                throw 'Identité administrative locale ou isolation du domaine non confirmée.'
            }
        }
        if ($request.source) {
            Invoke-Command -Session $session -ArgumentList $request -ScriptBlock {
                param($request)
                $ErrorActionPreference = 'Stop'
                $values = @($request.arguments)
                & ([scriptblock]::Create($request.source)) @values
            }
        } else {
            $root = 'F:\KermariaVPN\VM\SSL-P0\Staging'
            $destination = 'C:\Kermaria-P0-Staging'
            Invoke-Command -Session $session -ArgumentList $destination -ScriptBlock {
                param($path)
                $ErrorActionPreference = 'Stop'
                New-Item -ItemType Directory -Path $path -Force | Out-Null
                if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw 'Destination invitée redirigée.'
                }
                & icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'Répertoire de transfert non protégé.' }
            }
            foreach ($path in $request.files) {
                $file = Get-Item -LiteralPath $path
                if ($file.PSIsContainer -or $file.DirectoryName -cne $root -or
                    ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    $file.Name -match '(?i)\.pfx$|\.p12$|\.cred\.xml$|password\.txt$|(-key|private)\.(der|pem)$') {
                    throw 'Fichier hors du répertoire de transfert du banc.'
                }
                $sha256 = (Get-FileHash -LiteralPath $file.FullName).Hash
                $guestPath = Join-Path $destination $file.Name
                $present = Invoke-Command -Session $session -ArgumentList $guestPath,$sha256 -ScriptBlock {
                    param($path,$expectedHash)
                    if (-not (Test-Path -LiteralPath $path)) { return $false }
                    $file = Get-Item -LiteralPath $path
                    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                        (Get-FileHash -LiteralPath $path -ErrorAction Stop).Hash -cne $expectedHash) {
                        throw 'Un autre fichier occupe la destination du banc.'
                    }
                    return $true
                }
                if (-not $present) { Copy-Item -LiteralPath $file.FullName -Destination $destination -ToSession $session }
                Invoke-Command -Session $session -ArgumentList $guestPath,$sha256 -ScriptBlock {
                    param($path,$expectedHash)
                    $actual = (Get-FileHash -LiteralPath $path -ErrorAction Stop).Hash
                    if ($actual -cne $expectedHash) { throw 'Empreinte invitée différente de la source.' }
                    [pscustomobject]@{computer=$env:COMPUTERNAME; file=[IO.Path]::GetFileName($path); sha256=$actual}
                }
            }
        }
    } finally {
        Remove-PSSession -Session $session
    }
}
