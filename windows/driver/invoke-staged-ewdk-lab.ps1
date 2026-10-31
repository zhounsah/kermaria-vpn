# LAB_ONLY. À lancer depuis le dépôt sur RDC-07 avec un PSCredential obtenu
# interactivement. Le secret n'est ni écrit dans le dépôt ni journalisé.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][PSCredential]$GuestCredential,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')][string]$RunId,
    [Parameter(Mandatory)][string]$ArchivePath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ArchiveSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$SourceCommit
)

$ErrorActionPreference = 'Stop'
$vmId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$vmName = 'KVP-WDK-BUILD-LAB'
$guestEvidence = "C:\LAB_ONLY\wdk-$RunId"
$hostEvidence = "D:\VMs\KVP-WDK-BUILD-LAB\LAB_ONLY-wdk-$RunId"
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$localEvidence = Join-Path $repo "lab\evidence\phase9-wdk-runs\$RunId"
$runner = Join-Path $PSScriptRoot 'run-staged-ewdk-lab.ps1'
if (Test-Path -LiteralPath $localEvidence) { throw 'Preuves locales déjà présentes : choisir un autre RunId.' }
$runnerText = Get-Content -LiteralPath $runner -Raw -Encoding UTF8

$hostSession = $null
try {
    $hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
    $result = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$runnerText,$RunId,$vmId,$vmName,$guestEvidence,$hostEvidence,$ArchivePath,$ArchiveSha256,$SourceCommit -ScriptBlock {
        param($credential,$scriptText,$runId,$expectedId,$expectedName,$guestPath,$hostPath,$sourceArchive,$sourceHash,$sourceCommit)
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Name $expectedName -ErrorAction Stop
        if ($vm.Id -ne $expectedId -or $vm.State -ne 'Running') { throw 'Identité ou état de la VM de construction inattendu.' }
        $switch = Get-VMSwitch -Name 'vSwitch-KVP-WDK-LAB' -ErrorAction Stop
        if ($switch.SwitchType -ne 'Private') { throw 'Le commutateur de construction doit etre Private.' }
        $adapter = @(Get-VMNetworkAdapter -VMName $expectedName -ErrorAction Stop)
        if ($adapter.Count -ne 1 -or $adapter[0].SwitchName -ne $switch.Name) { throw 'Attache réseau de la VM inattendue.' }
        if (Test-Path -LiteralPath $hostPath) { throw 'Staging hôte déjà présent : choisir un autre RunId.' }

        $guest = $null
        try {
            $guest = New-PSSession -VMId $expectedId -Credential $credential -ErrorAction Stop
            $summary = Invoke-Command -Session $guest -ScriptBlock ([scriptblock]::Create($scriptText)) -ArgumentList $guestPath,$sourceArchive,$sourceHash,$sourceCommit -ErrorAction Stop
            New-Item -ItemType Directory -Path $hostPath -ErrorAction Stop | Out-Null
            # Copier les preuves de premier niveau, jamais l'arbre source extrait.
            $names = @(Invoke-Command -Session $guest -ArgumentList $guestPath -ScriptBlock {
                param($root)
                Get-ChildItem -LiteralPath $root -File -ErrorAction Stop |
                    Where-Object { $_.Extension -in @('.log', '.txt', '.json', '.exitcode', '.binlog', '.inf') } |
                    Select-Object -ExpandProperty Name
            } -ErrorAction Stop)
            foreach ($name in $names) {
                Copy-Item -LiteralPath (Join-Path $guestPath $name) -Destination (Join-Path $hostPath $name) -FromSession $guest -ErrorAction Stop
            }
            [pscustomobject]@{ Summary = $summary; HostEvidence = $hostPath; VmId = $vm.Id; RunId = $runId }
        } finally {
            if ($null -ne $guest) { Remove-PSSession $guest }
        }
    } -ErrorAction Stop
    New-Item -ItemType Directory -Path $localEvidence -ErrorAction Stop | Out-Null
    Copy-Item -Path (Join-Path $result.HostEvidence '*') -Destination $localEvidence -FromSession $hostSession -ErrorAction Stop
    [pscustomobject]@{ VmId = $result.VmId; RunId = $RunId; LocalEvidence = $localEvidence; GuestEvidence = $guestEvidence; Summary = $result.Summary }
} finally {
    if ($null -ne $hostSession) { Remove-PSSession $hostSession }
}
