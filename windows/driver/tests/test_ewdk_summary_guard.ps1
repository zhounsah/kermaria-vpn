# LAB_ONLY : exécute le garde de résumé du relais sans VM ni WDK.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '..\invoke-ewdk-memory-lab.ps1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $path).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw "Syntaxe invalide : $($errors[0])" }
$definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-EwdkSummary' }, $true)
if ($null -eq $definition) { throw 'Garde de résumé introuvable.' }
Invoke-Expression $definition.Extent.Text
$manifestDefinition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-EwdkEvidenceManifest' }, $true)
if ($null -eq $manifestDefinition) { throw 'Garde du manifeste introuvable.' }
Invoke-Expression $manifestDefinition.Extent.Text
$copyDefinition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-CopiedEwdkEvidence' }, $true)
if ($null -eq $copyDefinition) { throw 'Garde du transfert introuvable.' }
Invoke-Expression $copyDefinition.Extent.Text
$commit = 'a' * 40; $archive = 'b' * 64; $inf = 'c' * 64
function New-Summary {
    $artifacts = @(
        'C:\LAB_ONLY\run\source\windows\driver\x64\Debug\KermariaVpnLabScaffold.sys',
        'C:\LAB_ONLY\run\source\windows\driver\x64\Release\KermariaVpnLabScaffold.sys',
        'C:\LAB_ONLY\run\source\windows\driver\LAB_ONLY_CANDIDATE\bin\x64\Debug\KermariaVpnLabDataCandidate.sys',
        'C:\LAB_ONLY\run\source\windows\driver\LAB_ONLY_CANDIDATE\bin\x64\Release\KermariaVpnLabDataCandidate.sys',
        'C:\LAB_ONLY\run\source\windows\driver\x64\Debug\KermariaVpnLabScaffold.pdb',
        'C:\LAB_ONLY\run\source\windows\driver\x64\Release\KermariaVpnLabScaffold.pdb',
        'C:\LAB_ONLY\run\source\windows\driver\LAB_ONLY_CANDIDATE\bin\x64\Debug\KermariaVpnLabDataCandidate.pdb',
        'C:\LAB_ONLY\run\source\windows\driver\LAB_ONLY_CANDIDATE\bin\x64\Release\KermariaVpnLabDataCandidate.pdb'
    ) | ForEach-Object { [pscustomobject]@{ Path=$_; SHA256=('d' * 64); Length=1024 } }
    [pscustomobject]@{
        SourceCommit=$commit; SourceArchiveSHA256=$archive; SignMode='Off'; DriverInstallAttempted=$false
        BatchExitCode=0; SetupBuildEnvExitCode=0; SetupVsExitCode=0; DebugExitCode=0; ReleaseExitCode=0
        CandidateDebugExitCode=0; CandidateReleaseExitCode=0; InfVerifWExitCode=0
        InfUnchanged=$true; InfSHA256Before=$inf; InfSHA256After=$inf; Artifacts=@($artifacts)
    }
}
function Assert-Rejected($summary, [string]$case) {
    $rejected = $false
    try { Assert-EwdkSummary -Summary $summary -ExpectedCommit $commit -ExpectedArchiveHash $archive }
    catch { $rejected = $true }
    if (-not $rejected) { throw "Résumé non refusé : $case" }
}
$good = New-Summary
Assert-EwdkSummary -Summary $good -ExpectedCommit $commit -ExpectedArchiveHash $archive
$bad = New-Summary; $bad.CandidateReleaseExitCode=1; Assert-Rejected $bad 'build candidat échoué'
$bad = New-Summary; $bad.DebugExitCode=$null; Assert-Rejected $bad 'code manquant'
$bad = New-Summary; $bad.SourceCommit='e' * 40; Assert-Rejected $bad 'commit différent'
$bad = New-Summary; $bad.InfUnchanged=$false; Assert-Rejected $bad 'INF instable'
$bad = New-Summary; $bad.Artifacts=@($bad.Artifacts | Where-Object { $_.Path -notmatch 'DataCandidate\.sys$' }); Assert-Rejected $bad 'SYS candidat absent'
$bad = New-Summary; $bad.Artifacts[3].SHA256='invalid'; Assert-Rejected $bad 'empreinte invalide'
$names = @('summary.json','Debug.log','Release.log','candidate-Debug.log','candidate-Release.log',
           'Debug.binlog','Release.binlog','candidate-Debug.binlog','candidate-Release.binlog',
           'Debug.exitcode','Release.exitcode','candidate-Debug.exitcode','candidate-Release.exitcode',
           'InfVerif-w.log','InfVerif-w.exitcode','KermariaVpnLab-candidate.inf')
$manifest = @($names | ForEach-Object { [pscustomobject]@{Name=$_; Length=100; SHA256=('e' * 64)} })
Assert-EwdkEvidenceManifest -Files $manifest
function Assert-ManifestRejected($files, [string]$case) {
    $rejected = $false
    try { Assert-EwdkEvidenceManifest -Files $files } catch { $rejected = $true }
    if (-not $rejected) { throw "Manifeste non refusé : $case" }
}
Assert-ManifestRejected @($manifest | Where-Object { $_.Name -ne 'candidate-Release.log' }) 'log candidat absent'
$duplicate = @($manifest) + @($manifest[0]); Assert-ManifestRejected $duplicate 'résumé dupliqué'
$oversized = @($manifest) + @([pscustomobject]@{Name='extra.log'; Length=20971521; SHA256=('e' * 64)})
Assert-ManifestRejected $oversized 'preuve trop volumineuse'
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('kvp-evidence-' + [guid]::NewGuid().ToString('N') + '.log')
try {
    [IO.File]::WriteAllText($temporary, 'LAB_ONLY preuve')
    $copy = [pscustomobject]@{Name='test.log'; Length=(Get-Item -LiteralPath $temporary).Length; SHA256=(Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash}
    Assert-CopiedEwdkEvidence -Path $temporary -File $copy
    [IO.File]::WriteAllText($temporary, 'LAB_ONLY autre!')
    $rejected = $false
    try { Assert-CopiedEwdkEvidence -Path $temporary -File $copy } catch { $rejected = $true }
    if (-not $rejected) { throw 'Preuve altérée de même longueur acceptée.' }
    [IO.File]::WriteAllText($temporary, 'x')
    $rejected = $false
    try { Assert-CopiedEwdkEvidence -Path $temporary -File $copy } catch { $rejected = $true }
    if (-not $rejected) { throw 'Preuve tronquée acceptée.' }
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
}
'LAB_ONLY : résumé, manifeste et transfert vérifiés ; incohérences refusées.'
