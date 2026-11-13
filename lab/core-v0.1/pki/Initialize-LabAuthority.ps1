[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9-]{8,48}$')][string]$RunId,
    [ValidateSet('Default','UpdateMtls')][string]$Purpose = 'Default'
)
$ErrorActionPreference = 'Stop'
$parent = Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning'
if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Dossier LAB_ONLY parent absent' }
$parentItem = Get-Item -LiteralPath $parent -ErrorAction Stop
if (($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Dossier parent redirigé' }
$destination = Join-Path $parent $RunId
if (Test-Path -LiteralPath $destination) { throw 'Campagne déjà présente : aucun écrasement' }
$python = (Get-Command python -CommandType Application -ErrorAction Stop).Source
$script = Join-Path $PSScriptRoot 'init_authority.py'
if (-not (Test-Path -LiteralPath $script -PathType Leaf)) { throw 'Émetteur LAB absent' }

$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
$created = New-Item -ItemType Directory -Path $destination -ErrorAction Stop
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($currentSid)
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @($currentSid, $systemSid)) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', $inherit, 'None', 'Allow'))
}
Set-Acl -LiteralPath $created.FullName -AclObject $acl -ErrorAction Stop
$actual = Get-Acl -LiteralPath $created.FullName
$rules = @($actual.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))
if (-not $actual.AreAccessRulesProtected -or
    $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $currentSid.Value -or
    $rules.Count -ne 2 -or @($rules | Where-Object { $_.IdentityReference.Value -notin @($currentSid.Value, $systemSid.Value) }).Count) {
    throw 'ACL LAB_ONLY non vérifiée ; dossier conservé pour inspection'
}

$bytes = [Security.Cryptography.RandomNumberGenerator]::GetBytes(48)
$secret = [Convert]::ToBase64String($bytes)
$secure = ConvertTo-SecureString -String $secret -AsPlainText -Force
$sealed = ConvertFrom-SecureString -SecureString $secure
[IO.File]::WriteAllText((Join-Path $destination 'passphrase.dpapi'), $sealed, [Text.Encoding]::ASCII)
$psi = [Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $python
$psi.ArgumentList.Add($script)
$psi.ArgumentList.Add('--scope')
$psi.ArgumentList.Add($Scope)
$psi.ArgumentList.Add('--run-id')
$psi.ArgumentList.Add($RunId)
$psi.ArgumentList.Add('--output-dir')
$psi.ArgumentList.Add($destination)
$psi.ArgumentList.Add('--purpose')
$psi.ArgumentList.Add($Purpose)
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$process = [Diagnostics.Process]::new()
$process.StartInfo = $psi
try {
    if (-not $process.Start()) { throw 'Émetteur LAB non démarré' }
    $process.StandardInput.WriteLine($secret)
    $process.StandardInput.Close()
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw "Émetteur LAB refusé : $stderr" }
    $result = $stdout | ConvertFrom-Json
    $ca = Join-Path $destination 'ca.der'
    $public = Join-Path $destination 'policy-public.bin'
    if ((Get-FileHash -LiteralPath $ca -Algorithm SHA256).Hash -ne $result.ca_sha256 -or
        ($Purpose -eq 'Default' -and (Get-FileHash -LiteralPath $public -Algorithm SHA256).Hash -ne $result.policy_signer_sha256) -or
        ($Purpose -eq 'UpdateMtls' -and (Get-FileHash -LiteralPath (Join-Path $destination 'crl.der') -Algorithm SHA256).Hash -ne $result.crl_sha256)) {
        throw 'Empreintes publiques incohérentes ; dossier conservé pour inspection'
    }
    [pscustomobject]@{Scope=$Scope;RunId=$RunId;Directory=$destination;
        CaSha256=$result.ca_sha256;PolicySignerSha256=$result.policy_signer_sha256;CrlSha256=$result.crl_sha256;Purpose=$Purpose;
        SecretStorage='DPAPI current user, outside Git';Status='LAB_ONLY_ISSUER_CREATED_NO_VM_CHANGE'}
} finally {
    $process.Dispose()
    [Array]::Clear($bytes, 0, $bytes.Length)
    $secret = $null
    $secure.Dispose()
}
