[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9-]{8,48}$')][string]$RunId,
    [Parameter(Mandatory)][ValidateSet('crl','issue','issue-server','issue-updater','sign-policy')][string]$Operation,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPublicPin,
    [Parameter(Mandatory)][string[]]$EnrollmentArguments
)
$ErrorActionPreference = 'Stop'
$parent = Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning'
$issuer = Join-Path $parent $RunId
foreach ($path in @($parent, $issuer)) {
    $item = Get-Item -LiteralPath $path -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Dossier émetteur absent ou redirigé'
    }
}
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$systemSid = 'S-1-5-18'
$acl = Get-Acl -LiteralPath $issuer
$rules = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))
if (-not $acl.AreAccessRulesProtected -or
    $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid -or
    $rules.Count -ne 2 -or
    @($rules | Where-Object {
        $_.IdentityReference.Value -notin @($sid, $systemSid) -or
        $_.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
        ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -ne [Security.AccessControl.FileSystemRights]::FullControl
    }).Count) {
    throw 'ACL émetteur LAB_ONLY non vérifiée'
}

$manifestPath = Join-Path $issuer 'authority-public.json'
$secretPath = Join-Path $issuer 'passphrase.dpapi'
$caPath = Join-Path $issuer 'ca.der'
$caKeyPath = Join-Path $issuer 'ca-key-encrypted.pem'
$signerPath = Join-Path $issuer 'policy-public.bin'
$signerKeyPath = Join-Path $issuer 'policy-key-encrypted.pem'
foreach ($path in @($manifestPath, $secretPath, $caPath, $caKeyPath)) {
    $item = Get-Item -LiteralPath $path -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Fichier émetteur absent ou redirigé'
    }
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
$caPin = (Get-FileHash -LiteralPath $caPath -Algorithm SHA256).Hash
$signerPin = $null
if ($manifest.purpose -eq 'UpdateMtls') {
    if ($Operation -notin @('crl','issue-updater')) { throw 'Opération interdite pour UpdateMtls' }
} else {
    foreach ($path in @($signerPath, $signerKeyPath)) {
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Fichier signataire absent ou redirigé' }
    }
    $signerPin = (Get-FileHash -LiteralPath $signerPath -Algorithm SHA256).Hash
}
if ($manifest.scope -ne 'LAB_ONLY' -or $manifest.run_id -ne $RunId -or
    $manifest.ca_sha256 -ne $caPin -or ($manifest.purpose -ne 'UpdateMtls' -and $manifest.policy_signer_sha256 -ne $signerPin)) {
    throw 'Manifeste et empreintes publiques incohérents'
}
$pin = if ($Operation -eq 'sign-policy') { $signerPin } else { $caPin }
if ($ExpectedPublicPin.ToUpperInvariant() -ne $pin.ToUpperInvariant()) {
    throw 'Empreinte publique non approuvée'
}

$allowed = switch ($Operation) {
    'crl' { @('--initial','--previous-crl','--revoke-cert','--output') }
    'issue' { @('--csr','--csr-sha256','--organization','--profile','--crl','--crl-url','--hours','--output') }
    'issue-server' { @('--csr','--csr-sha256','--server-name','--server-ip','--crl','--crl-url','--hours','--output') }
    'issue-updater' { @('--csr','--csr-sha256','--role','--organization','--client-id','--server-cn','--crl','--crl-url','--hours','--output') }
    'sign-policy' { @('--document','--document-sha256','--previous-dir','--initial','--output-signature','--output-public') }
}
$repeatable = @('--revoke-cert','--crl-url','--server-ip')
$seen = @{}
for ($index = 0; $index -lt $EnrollmentArguments.Count; $index++) {
    $option = $EnrollmentArguments[$index]
    if ($option -cnotin $allowed -or ($seen.ContainsKey($option) -and $option -cnotin $repeatable)) {
        throw 'Option émetteur absente, répétée ou interdite'
    }
    $seen[$option] = $true
    if ($option -cnotin @('--initial')) {
        $index++
        if ($index -ge $EnrollmentArguments.Count -or
            [string]::IsNullOrEmpty($EnrollmentArguments[$index]) -or
            $EnrollmentArguments[$index].StartsWith('-')) {
            throw 'Valeur émetteur manquante ou ambiguë'
        }
    }
}
$python = (Get-Command python -CommandType Application -ErrorAction Stop).Source
$script = Join-Path $PSScriptRoot 'enrollment.py'
$psi = [Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $python
foreach ($part in @($script, '--scope', 'LAB_ONLY', '--password-stdin', $Operation)) { $psi.ArgumentList.Add($part) }
if ($Operation -eq 'sign-policy') {
    foreach ($part in @('--key', $signerKeyPath, '--signer-sha256', $signerPin)) { $psi.ArgumentList.Add($part) }
} else {
    foreach ($part in @('--ca-cert', $caPath, '--ca-key', $caKeyPath, '--ca-sha256', $caPin)) { $psi.ArgumentList.Add($part) }
}
foreach ($part in $EnrollmentArguments) { $psi.ArgumentList.Add($part) }
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$process = [Diagnostics.Process]::new()
$process.StartInfo = $psi
$password = $null
try {
    $sealed = [IO.File]::ReadAllText($secretPath, [Text.Encoding]::ASCII).Trim()
    $secure = ConvertTo-SecureString -String $sealed -ErrorAction Stop
    $password = [Security.PSCredential]::new('lab', $secure).GetNetworkCredential().Password
    if ($password.Length -lt 40 -or $password.Length -gt 256) { throw 'Enveloppe DPAPI invalide' }
    if (-not $process.Start()) { throw 'Émetteur LAB non démarré' }
    $process.StandardInput.WriteLine($password)
    $process.StandardInput.Close()
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw "Émetteur LAB refusé : $stderr" }
    $stdout
} finally {
    $password = $null
    $process.Dispose()
}
