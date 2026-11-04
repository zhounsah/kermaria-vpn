$ErrorActionPreference = 'Stop'
$cred = Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPBuild.cred.xml'
$wdkId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$wdkId -ScriptBlock {
    param($cred,$wdkId)
    $vm = Get-VM -Id $wdkId
    if ($vm.Name -ne 'KVP-WDK-BUILD-LAB' -or $vm.State -ne 'Running') { throw 'WDK identity/state mismatch' }
    Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $source = 'C:\LAB_ONLY\reprise-package-20261104'
        $target = 'C:\LAB_ONLY\C2-25H2-package-20261104'
        $tool = 'D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x86\Inf2Cat.exe'
        if (Test-Path -LiteralPath $target) { throw 'Candidate directory already exists' }
        $expected = @{
            'KermariaVpnLabDataTrial.inf' = '1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
            'KermariaVpnLabDataTrial.sys' = '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
            'kermariavpnlabdatatrial.cat' = 'BF64E94E198770FDC9FC4377F516669EDD53B56BCE38084680C3455751BF9FD4'
        }
        foreach ($name in $expected.Keys) {
            $path = Join-Path $source $name
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected[$name]) { throw "Historical package mismatch: $name" }
        }
        if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw 'Inf2Cat missing' }
        New-Item -ItemType Directory -Path $target | Out-Null
        foreach ($name in $expected.Keys) { Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $target $name) }
        $ErrorActionPreference = 'Continue'
        $output = (& $tool "/driver:$target" '/os:10_25H2_X64' 2>&1 | Out-String)
        $code = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $files = foreach ($name in ($expected.Keys | Sort-Object)) {
            $path = Join-Path $target $name
            [pscustomobject]@{ Name=$name; Length=(Get-Item -LiteralPath $path).Length; SHA256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash; Authenticode=(Get-AuthenticodeSignature -LiteralPath $path).Status.ToString() }
        }
        if ($code -ne 0) { throw "Inf2Cat 25H2 failed with code $code : $output" }
        foreach ($name in @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys')) {
            if (($files | Where-Object Name -eq $name).SHA256 -ne $expected[$name]) { throw "Candidate member changed: $name" }
        }
        [pscustomobject]@{ Utc=[DateTime]::UtcNow.ToString('o'); Computer=$env:COMPUTERNAME; Source=$source; Target=$target; Inf2Cat=$tool; TargetOS='10_25H2_X64'; Inf2CatExitCode=$code; Inf2CatOutput=$output; Files=$files; InstallGate='NO_GO_UNSIGNED'; DriverInstallAttempted=$false }
    }
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'catalog-25h2-result.json') -Encoding utf8
$result | Select-Object TargetOS,Inf2CatExitCode,InstallGate,Files | ConvertTo-Json -Depth 4
