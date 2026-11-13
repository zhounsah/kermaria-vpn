param(
    [Parameter(Mandatory)][ValidateSet('Init','Revoke','MachineCaInit','MachineCsrIssue')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]{1,48}$')][string]$RunId,
    [ValidatePattern('^[A-Za-z0-9_-]{1,48}$')][string]$AuthorityRunId,
    [string]$CsrA,
    [string]$CsrB,
    [ValidateSet('A','B')][string]$Client = 'A',
    [ValidatePattern('^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$')][string]$MacA,
    [ValidatePattern('^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$')][string]$MacB,
    [ValidateRange(1,65535)][int]$CrlPort = 18080
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'LAB_ONLY : Windows requis.' }
$hasMacA = $PSBoundParameters.ContainsKey('MacA')
$hasMacB = $PSBoundParameters.ContainsKey('MacB')
if ($hasMacA -ne $hasMacB) { throw 'Les deux MAC doivent être fournies ensemble.' }
if ($Action -eq 'Revoke' -and $hasMacA) { throw 'Les MAC sont figées à Init.' }
if ($Action -eq 'Revoke' -and $PSBoundParameters.ContainsKey('CrlPort')) { throw 'Le port CRL est figé à Init.' }
if ($Action -eq 'MachineCsrIssue' -and (-not $AuthorityRunId -or -not $CsrA -or -not $CsrB -or -not $hasMacA)) {
    throw 'MachineCsrIssue exige AuthorityRunId, CsrA, CsrB, MacA et MacB.'
}
if ($Action -ne 'MachineCsrIssue' -and ($AuthorityRunId -or $CsrA -or $CsrB)) { throw 'Paramètres CSR réservés à MachineCsrIssue.' }
if ($Action -eq 'MachineCaInit' -and $hasMacA) { throw 'Les MAC sont fixées lors de MachineCsrIssue.' }
$root = Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning'
$base = Join-Path $root $RunId
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$user = $identity.User
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
function Assert-NoReparse([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Point de réanalyse interdit.' }
        $item = $item.Parent
    }
}
function Assert-RestrictedAcl([string]$Path, [bool]$Directory) {
    Assert-NoReparse $Path
    $acl = Get-Acl -LiteralPath $Path
    if ($Directory -and -not $acl.AreAccessRulesProtected) { throw 'DACL du dossier non protégée.' }
    $owner = ([System.Security.Principal.NTAccount]::new($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier])
    if ($owner -ne $user -and $owner -ne $system) { throw 'Propriétaire non autorisé.' }
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) { throw 'DACL vide.' }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne 'Allow' -or ($rule.IdentityReference -ne $user -and $rule.IdentityReference -ne $system)) {
            throw 'DACL contient une entrée non autorisée.'
        }
    }
    foreach ($sid in @($user,$system)) {
        if (-not ($rules | Where-Object { $_.IdentityReference -eq $sid -and ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -eq [System.Security.AccessControl.FileSystemRights]::FullControl })) {
            throw 'DACL incomplète pour utilisateur ou SYSTEM.'
        }
    }
}
if ($Action -in @('Init','MachineCaInit','MachineCsrIssue')) {
    if (Test-Path -LiteralPath $base) { throw 'Dossier de campagne déjà présent.' }
    [IO.Directory]::CreateDirectory($root) | Out-Null
    Assert-NoReparse $root
    [IO.Directory]::CreateDirectory($base) | Out-Null
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($user)
    $acl.SetAccessRuleProtection($true,$false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($user,$system)) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))
    }
    Set-Acl -LiteralPath $base -AclObject $acl
}
Assert-RestrictedAcl $base $true
# The fixed path is outside the worktree; additionally reject a repository at or above it.
& git -C $base rev-parse --is-inside-work-tree 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { throw 'Dossier de campagne dans un dépôt Git.' }
if ($Action -eq 'Init') {
    $fixtureArgs = @($base, '--retain-signer', '--crl-port', $CrlPort.ToString())
    if ($hasMacA) { $fixtureArgs += @('--mac-a', $MacA, '--mac-b', $MacB) }
    & python (Join-Path $PSScriptRoot 'phase10_guest_fixture.py') @fixtureArgs
} elseif ($Action -eq 'MachineCaInit') {
    & python (Join-Path $PSScriptRoot 'phase10_guest_fixture.py') $base --prepare-machine-ca
} elseif ($Action -eq 'MachineCsrIssue') {
    $authority = Join-Path $root $AuthorityRunId
    Assert-RestrictedAcl $authority $true
    $authorityFiles = @(Get-ChildItem -LiteralPath $authority -Force)
    if ($authorityFiles.Count -ne 2 -or @($authorityFiles.Name | Sort-Object) -join ',' -ne 'ca-key.der,ca.der') {
        throw 'Autorité machine incomplète ou ambiguë.'
    }
    foreach ($item in $authorityFiles) { Assert-RestrictedAcl $item.FullName $false }
    & python (Join-Path $PSScriptRoot 'phase10_guest_fixture.py') $base --retain-signer --crl-port $CrlPort.ToString() `
        --mac-a $MacA --mac-b $MacB --csr-a $CsrA --csr-b $CsrB --machine-ca-source $authority
} else {
    foreach ($item in Get-ChildItem -LiteralPath $base -Force) {
        if ($item.PSIsContainer) { throw 'Sous-dossier interdit.' }
        Assert-RestrictedAcl $item.FullName $false
    }
    & python (Join-Path $PSScriptRoot 'phase10_policy_revision.py') $base $Client
}
if ($LASTEXITCODE -ne 0) { throw "Échec du générateur LAB_ONLY : $LASTEXITCODE" }
foreach ($item in Get-ChildItem -LiteralPath $base -Force) { Assert-RestrictedAcl $item.FullName $false }
Write-Output "LAB_ONLY dossier protégé : $base"
