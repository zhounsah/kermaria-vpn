# LAB_ONLY : assemble le SYS Release et l'INF d'un même build EWDK déjà présent
# dans la VM de construction. Relais SRV-01 en mémoire, sans signature/install.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][PSCredential]$GuestCredential,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')][string]$BuildRunId,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')][string]$PackageRunId,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ReleaseSysSha256
)
$ErrorActionPreference = 'Stop'
$vmId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$vmName = 'KVP-WDK-BUILD-LAB'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path
$localEvidence = Join-Path $repo "lab\evidence\phase10c-packaging\$PackageRunId"
if (Test-Path -LiteralPath $localEvidence) { throw 'Preuves locales déjà présentes.' }
$hostSession = $null
try {
    $hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
    $result = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$vmId,$vmName,$BuildRunId,$PackageRunId,$SourceCommit,$ReleaseSysSha256 -ScriptBlock {
        param($credential,$expectedId,$expectedName,$buildId,$packageId,$commit,$sysHash)
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Name $expectedName -ErrorAction Stop
        if ($vm.Id -ne $expectedId -or $vm.State -ne 'Running') { throw 'VM de construction inattendue ou arrêtée.' }
        $switch = Get-VMSwitch -Name 'vSwitch-KVP-WDK-LAB' -ErrorAction Stop
        $nic = @(Get-VMNetworkAdapter -VMName $expectedName -ErrorAction Stop)
        if ($switch.SwitchType -ne 'Private' -or $nic.Count -ne 1 -or $nic[0].SwitchName -ne $switch.Name) {
            throw 'Isolation réseau de la VM inattendue.'
        }
        if ((Get-VMFirmware -VMName $expectedName -ErrorAction Stop).SecureBoot -ne 'On') {
            throw 'Secure Boot attendu.'
        }
        $guest = $null
        try {
            $guest = New-PSSession -VMId $expectedId -Credential $credential -ErrorAction Stop
            Invoke-Command -Session $guest -ArgumentList $buildId,$packageId,$commit,$sysHash -ScriptBlock {
                param($buildId,$packageId,$commit,$sysHash)
                $ErrorActionPreference = 'Stop'
                if ($env:COMPUTERNAME -in @('RDC-07','SRV-01','KERMARIA-SRV-01')) { throw 'Invité de laboratoire attendu.' }
                $build = "C:\LAB_ONLY\wdk-$buildId"
                $package = "C:\LAB_ONLY\$packageId"
                $tool = 'D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x86\Inf2Cat.exe'
                if (Test-Path -LiteralPath $package) { throw 'Dossier de paquet déjà présent.' }
                if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw 'Inf2Cat absent.' }
                $source = Get-Content -LiteralPath (Join-Path $build 'summary.json') -Raw | ConvertFrom-Json
                if ($source.SourceCommit -ne $commit -or $source.ReleaseExitCode -ne 0 -or $source.InfVerifWExitCode -ne 0) {
                    throw 'Build source ou validations incompatibles.'
                }
                # Sans empreinte relevée avant et après InfVerif, un ancien
                # résumé ne prouve pas que cet INF est celui qui a été validé.
                $infSource = Join-Path $build 'KermariaVpnLab-candidate.inf'
                if ($source.InfUnchanged -ne $true -or
                    $source.InfSHA256Before -notmatch '^[0-9A-Fa-f]{64}$' -or
                    $source.InfSHA256After -ne $source.InfSHA256Before -or
                    (Get-FileHash -LiteralPath $infSource -Algorithm SHA256).Hash -ne $source.InfSHA256Before) {
                    throw 'INF non attribuable à la validation InfVerif du build ; reconstruire les preuves.'
                }
                $sys = @($source.Artifacts | Where-Object { $_.Path -match '\\Release\\KermariaVpnLabScaffold\.sys$' })
                if ($sys.Count -ne 1 -or $sys[0].SHA256 -ne $sysHash -or
                    (Get-FileHash -LiteralPath $sys[0].Path -Algorithm SHA256).Hash -ne $sysHash) {
                    throw 'SYS Release non conforme au manifeste.'
                }
                New-Item -ItemType Directory -Path $package | Out-Null
                Copy-Item -LiteralPath $sys[0].Path -Destination (Join-Path $package 'KermariaVpnLabScaffold.sys')
                Copy-Item -LiteralPath $infSource -Destination (Join-Path $package 'KermariaVpnLab.inf')
                if ((Get-FileHash -LiteralPath (Join-Path $package 'KermariaVpnLab.inf') -Algorithm SHA256).Hash -ne $source.InfSHA256Before) {
                    throw 'INF modifié pendant la copie du paquet.'
                }
                $os = '/os:10_GE_X64,Server2025_X64'
                & $tool "/driver:$package" $os /nocat *> (Join-Path $package 'Inf2Cat-nocat.log')
                $checkCode = $LASTEXITCODE
                & $tool "/driver:$package" $os *> (Join-Path $package 'Inf2Cat.log')
                $catalogCode = $LASTEXITCODE
                $cat = Join-Path $package 'KermariaVpnLab.cat'
                if ($checkCode -ne 0 -or $catalogCode -ne 0 -or -not (Test-Path -LiteralPath $cat -PathType Leaf)) {
                    throw "Inf2Cat échoué : contrôle=$checkCode génération=$catalogCode"
                }
                [pscustomobject]@{
                    Mode='LAB_ONLY'; SourceCommit=$commit; BuildRunId=$buildId; PackageRunId=$packageId
                    GuestComputer=$env:COMPUTERNAME; OSVersion=[Environment]::OSVersion.VersionString
                    Inf2CatPath=$tool; TargetOS='10_GE_X64,Server2025_X64'
                    NoCatExitCode=$checkCode; CatalogExitCode=$catalogCode
                    Inf2CatNoCatLog=(Get-Content -LiteralPath (Join-Path $package 'Inf2Cat-nocat.log') -Raw)
                    Inf2CatLog=(Get-Content -LiteralPath (Join-Path $package 'Inf2Cat.log') -Raw)
                    Files=@(Get-ChildItem -LiteralPath $package -File | Where-Object { $_.Extension -in @('.inf','.sys','.cat') } |
                        ForEach-Object { [pscustomobject]@{Name=$_.Name;Length=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash;Signature=(Get-AuthenticodeSignature -LiteralPath $_.FullName).Status.ToString()} })
                    DriverInstallAttempted=$false
                }
            } -ErrorAction Stop
        } finally { if ($null -ne $guest) { Remove-PSSession $guest } }
    } -ErrorAction Stop
    New-Item -ItemType Directory -Path $localEvidence | Out-Null
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $localEvidence 'summary.json') -Encoding UTF8
    $result
} finally { if ($null -ne $hostSession) { Remove-PSSession $hostSession } }
