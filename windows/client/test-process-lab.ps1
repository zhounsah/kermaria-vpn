$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$agent = Join-Path $PSScriptRoot 'Kermaria.Agent\bin\Debug\net10.0-windows\Kermaria.Agent.dll'
$client = Join-Path $PSScriptRoot 'Kermaria.Client.Tests\bin\Debug\net10.0-windows\Kermaria.Client.Tests.dll'
foreach ($path in @($agent,$client)) { if (-not (Test-Path -LiteralPath $path)) { throw "Binaire manquant : $path" } }
for ($i = 0; $i -lt 2; $i++) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = 'dotnet'; $info.Arguments = ('"' + $agent + '" --process-lab')
    $info.UseShellExecute = $false; $info.RedirectStandardInput = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($info)
    try {
        if ($p.StandardOutput.ReadLine() -ne 'LAB_ONLY process ready') { throw 'Démarrage échoué.' }
        & dotnet $client --probe
        if ($LASTEXITCODE -ne 0) { throw 'Lecture interprocessus échouée.' }
        $p.StandardInput.Close()
        if (-not $p.WaitForExit(5000) -or $p.ExitCode -ne 0) { throw 'Arrêt propre échoué.' }
    } finally { if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }; $p.Dispose() }
}
'OK : deux démarrages, lectures interprocessus et arrêts propres LAB_ONLY'
