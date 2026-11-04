$ErrorActionPreference = 'Stop'
$client = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$repository = [IO.Path]::GetFullPath((Join-Path $client '../..'))
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('kvp-route-only-tests-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$escaped = [Security.SecurityElement]::Escape($client)
$project = @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0-windows</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><DefineConstants>PILOT_SERVICE_TESTS</DefineConstants></PropertyGroup>
  <ItemGroup>
    <Compile Include="$escaped\Kermaria.Agent\*.cs" Exclude="$escaped\Kermaria.Agent\Program.cs;$escaped\Kermaria.Agent\WindowsCimNrptApi.cs" />
    <Compile Include="$escaped\Kermaria.Client\Agent.cs" />
    <Compile Include="$escaped\Kermaria.Client.Tests\PilotServiceTests.cs" />
  </ItemGroup>
</Project>
"@
[IO.File]::WriteAllText((Join-Path $scratch 'test.csproj'), $project)
[IO.File]::WriteAllText((Join-Path $scratch 'Program.cs'), 'await PilotServiceTests.Run(); Console.WriteLine("PilotServiceTests PASS");')
Push-Location $repository
try {
    & dotnet run --project (Join-Path $scratch 'test.csproj') -c Release
    $result = $LASTEXITCODE
} finally { Pop-Location }
exit $result
