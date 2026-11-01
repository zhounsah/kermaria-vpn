# LAB_ONLY : test d'évaluation MSBuild avec props C++ synthétiques, sans WDK.
# Le vrai WDK et les chemins de compilation restent à vérifier séparément.
$ErrorActionPreference = 'Stop'
$driver = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $driver 'KermariaVpnLab.vcxproj'
$testDirectory = Join-Path ([IO.Path]::GetTempPath()) ('kvp-msbuild-props-' + [guid]::NewGuid().ToString('N'))
$defaultProps = Join-Path $testDirectory 'Microsoft.Cpp.Default.props'
$cppProps = Join-Path $testDirectory 'Microsoft.Cpp.props'
$cppTargets = Join-Path $testDirectory 'Microsoft.Cpp.targets'
New-Item -ItemType Directory -Path $testDirectory | Out-Null
try {
    @'
<Project><PropertyGroup><ProjectDir>$(MSBuildProjectDirectory)\</ProjectDir></PropertyGroup></Project>
'@ | Set-Content -LiteralPath $defaultProps -Encoding UTF8
    @'
<Project><PropertyGroup><OutDir>$(ProjectDir)x64\$(Configuration)\</OutDir><IntDir>$(ProjectDir)x64\$(Configuration)\</IntDir></PropertyGroup></Project>
'@ | Set-Content -LiteralPath $cppProps -Encoding UTF8
    @'
<Project><Target Name="PrepareForBuild"/><Target Name="Build" DependsOnTargets="PrepareForBuild"/></Project>
'@ | Set-Content -LiteralPath $cppTargets -Encoding UTF8
    foreach ($configuration in @('Debug','Release')) {
        foreach ($variant in @('false','true')) {
            $arguments = @('msbuild', $project, '-nologo', '-getProperty:OutDir,IntDir,TargetName',
                "/p:VCTargetsPath=$testDirectory", "/p:Configuration=$configuration", '/p:Platform=x64',
                "/p:KvpLabDataCandidate=$variant")
            $text = (& dotnet @arguments | Out-String)
            if ($LASTEXITCODE -ne 0) { throw "Évaluation synthétique échouée : $configuration/$variant`n$text" }
            $properties = ($text | ConvertFrom-Json).Properties
            if ($variant -eq 'true') {
                $expectedOut = Join-Path $driver "LAB_ONLY_CANDIDATE\bin\x64\$configuration"
                $expectedInt = Join-Path $driver "LAB_ONLY_CANDIDATE\obj\x64\$configuration"
                $expectedName = 'KermariaVpnLabDataCandidate'
            } else {
                $expectedOut = Join-Path $driver "x64\$configuration"
                $expectedInt = $expectedOut
                $expectedName = 'KermariaVpnLabScaffold'
            }
            if ($properties.TargetName -cne $expectedName -or
                $properties.OutDir.TrimEnd('\') -ine $expectedOut.TrimEnd('\') -or
                $properties.IntDir.TrimEnd('\') -ine $expectedInt.TrimEnd('\')) {
                throw "Chemins synthétiques inattendus : $configuration/$variant`n$text"
            }
        }
    }
    foreach ($override in @(
        @{ Argument = "/p:OutDir=$testDirectory\unsafe\"; Expected = 'sortie candidate non isolee' },
        @{ Argument = "/p:IntDir=$testDirectory\unsafe\"; Expected = 'intermediaires candidats non isoles' },
        @{ Argument = '/p:TargetName=KermariaVpnLabScaffold'; Expected = 'nom du candidat inattendu' }
    )) {
        $negativeArguments = @('msbuild', $project, '-nologo', '-t:Build',
            "/p:VCTargetsPath=$testDirectory", '/p:Configuration=Debug', '/p:Platform=x64',
            '/p:KvpLabDataCandidate=true', $override.Argument)
        $negativeOutput = (& dotnet @negativeArguments 2>&1 | Out-String)
        if ($LASTEXITCODE -eq 0 -or $negativeOutput -notmatch $override.Expected) {
            throw "Override candidat non refusé par le modèle :`n$negativeOutput"
        }
    }
    'LAB_ONLY : évaluation MSBuild synthétique et refus de sortie non isolée réussis ; aucun WDK exécuté.'
} finally {
    foreach ($file in @($defaultProps, $cppProps, $cppTargets)) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    if (Test-Path -LiteralPath $testDirectory) { Remove-Item -LiteralPath $testDirectory }
}
