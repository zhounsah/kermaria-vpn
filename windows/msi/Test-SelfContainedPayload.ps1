param([Parameter(Mandatory)][string]$PayloadDirectory)
$ErrorActionPreference = 'Stop'
foreach ($item in @(
    @{ dir='agent'; name='Kermaria.Agent'; desktop=$false },
    @{ dir='cli'; name='Kermaria.PilotCli.Lab'; desktop=$false },
    @{ dir='wpf'; name='Kermaria.Client'; desktop=$true },
    @{ dir='updater'; name='Kermaria.Update.Service'; desktop=$false },
    @{ dir='updater/ApplyLabHelper'; name='Kermaria.Update.ApplyLab'; desktop=$false }
)) {
    $dir = Join-Path $PayloadDirectory $item.dir
    foreach ($name in @("$($item.name).exe", "$($item.name).dll", "$($item.name).runtimeconfig.json", 'hostfxr.dll', 'hostpolicy.dll', 'coreclr.dll')) {
        if (-not (Test-Path -LiteralPath (Join-Path $dir $name) -PathType Leaf)) { throw "Fichier autonome absent : $($item.dir)/$name" }
    }
    $runtime = (Get-Content -LiteralPath (Join-Path $dir ($item.name + '.runtimeconfig.json')) -Raw | ConvertFrom-Json).runtimeOptions
    if ($null -ne $runtime.framework -or $null -ne $runtime.frameworks) { throw "Runtime système demandé par $($item.name)." }
    $frameworks = @($runtime.includedFrameworks | ForEach-Object { $_.name })
    if ('Microsoft.NETCore.App' -notin $frameworks) { throw "Runtime Core non inclus : $($item.name)." }
    if ($item.desktop -and ('Microsoft.WindowsDesktop.App' -notin $frameworks -or -not (Test-Path -LiteralPath (Join-Path $dir 'PresentationFramework.dll') -PathType Leaf))) { throw 'Runtime Desktop absent de WPF.' }
}
'PASS_SELF_CONTAINED_PAYLOAD'
