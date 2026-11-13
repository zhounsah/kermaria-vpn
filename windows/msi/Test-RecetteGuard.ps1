param([Parameter(Mandatory)][string]$MsiPath, [Parameter(Mandatory)][string]$MsiSha256)
$ErrorActionPreference = 'Stop'
foreach ($name in @('Test-AbsentMiniport.ps1','Get-QualificationGate.ps1')) {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $name), [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors.Count) { throw "Erreur de syntaxe : $name" }
}
if ($env:COMPUTERNAME -ieq 'KVP-RC2-MSI-01') { throw 'Exécuter ce test de refus hors de la VM de recette.' }
$evidence = Join-Path ([IO.Path]::GetTempPath()) ('kvp-msi-guard-' + [guid]::NewGuid().ToString('N'))
$script = Join-Path $PSScriptRoot 'Test-AbsentMiniport.ps1'
foreach ($expected in @('KVP-GUARD-OTHER','KVP-RC2-MSI-01')) {
    $ErrorActionPreference = 'Continue'
    & powershell.exe -NoProfile -NonInteractive -File $script -ExpectedGuestName $expected -ExpectedGuestSmbiosUuid '11111111-1111-1111-1111-111111111111' -MsiPath $MsiPath -ExpectedMsiSha256 $MsiSha256 -EvidenceDirectory $evidence 2>&1 | Out-Null
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath $evidence)) { throw 'Le test de garde aurait dû refuser sans créer de preuve.' }
}
'PASS_GUARD_REFUSAL'
