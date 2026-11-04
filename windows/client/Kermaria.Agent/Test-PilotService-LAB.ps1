$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('kvp-pilot-tests-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$escaped = [Security.SecurityElement]::Escape($root)
$project = @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0-windows</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><DefineConstants>PILOT_SERVICE_TESTS</DefineConstants></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="System.Management" Version="10.0.14" />
    <Compile Include="$escaped\Kermaria.Agent\*.cs" Exclude="$escaped\Kermaria.Agent\Program.cs" />
    <Compile Include="$escaped\Kermaria.Client\Agent.cs" />
    <Compile Include="$escaped\Kermaria.Client.Tests\PilotServiceTests.cs" />
  </ItemGroup>
</Project>
"@
[IO.File]::WriteAllText((Join-Path $scratch 'test.csproj'), $project)
[IO.File]::WriteAllText((Join-Path $scratch 'Program.cs'), 'await PilotServiceTests.Run(); Console.WriteLine("PilotServiceTests PASS");')
& dotnet run --project (Join-Path $scratch 'test.csproj') -c Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
