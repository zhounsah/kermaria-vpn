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
        if ($p.StandardOutput.ReadLine() -ne 'LAB_ONLY process ready') { throw 'DÃ©marrage Ã©chouÃ©.' }
        & dotnet $client --probe
        if ($LASTEXITCODE -ne 0) { throw 'Lecture interprocessus Ã©chouÃ©e.' }
        $p.StandardInput.Close()
        if (-not $p.WaitForExit(5000) -or $p.ExitCode -ne 0) { throw 'ArrÃªt propre Ã©chouÃ©.' }
    } finally { if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }; $p.Dispose() }
}
'OK : deux dÃ©marrages, lectures interprocessus et arrÃªts propres LAB_ONLY'
