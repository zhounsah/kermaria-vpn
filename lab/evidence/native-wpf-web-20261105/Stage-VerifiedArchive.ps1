param(
    [Parameter(Mandatory)][ValidateSet('Agent','Wpf')][string]$Kind
)
$ErrorActionPreference = 'Stop'
$vmName = 'KVP-P10-WPF-NATIVE-20261105'
$vmId = [guid](Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot 'vm-created.json') | ConvertFrom-Json).Id
$credentialPath = Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNativeWpf20261105.cred.xml'
$cred = Import-Clixml -LiteralPath $credentialPath
$base = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns'
if ($Kind -eq 'Agent') {
    $source = Join-Path $base 'agent-prep-20261105-8e3fa15'
    $zip = Join-Path $source 'agent-8e3fa15-win-x64.zip'
    $manifest = Get-Content -Raw -Encoding UTF8 (Join-Path $source 'manifest-public.json') | ConvertFrom-Json
    $expectedHash = '83C4D1C11330FA32D529357A59AE2DBD40BF256833B959D420825409BBD09B19'
    $rows = @($manifest.files | ForEach-Object { [pscustomobject]@{ Path=$_.path; Size=$_.size; Hash=$_.sha256 } })
    $exeName = 'Kermaria.Agent.exe'
} else {
    $source = Join-Path $base 'wpf-prep-20261105-8e3fa15'
    $zip = Join-Path $source 'wpf-8e3fa15-win-x64.zip'
    $manifest = Get-Content -Raw -Encoding UTF8 (Join-Path $source 'manifest-public.json') | ConvertFrom-Json
    $expectedHash = $manifest.ArchiveHash
    $rows = @($manifest.Files | ForEach-Object { [pscustomobject]@{ Path=$_.name; Size=$_.bytes; Hash=$_.sha256 } })
    $exeName = 'Kermaria.Client.exe'
}
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -cne $expectedHash) { throw 'Local archive mismatch' }
if (@($rows | Where-Object { $_.Path -match '(^[\\/]|(^|[\\/])\.\.([\\/]|$)|:)' }).Count) { throw 'Unsafe manifest path' }
$folder = "C:\LAB_ONLY\KVP-$Kind-8e3fa15-20261105"
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $hostSession -ArgumentList $vmId,$vmName,$cred,$folder -ScriptBlock {
        param($id,$name,$cred,$folder)
        if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Host mismatch' }
        $vm = Get-VM -Id $id
        $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
        $nic = @(Get-VMNetworkAdapter -VM $vm)
        if ($vm.Name -cne $name -or $vm.State -ne 'Running' -or $switch.SwitchType -ne 'Private' -or $nic.Count -ne 1 -or $nic[0].SwitchId -ne $switch.Id) { throw 'VM identity/isolation mismatch' }
        $global:KvpNativeGuest = New-PSSession -VMId $id -Credential $cred
        Invoke-Command -Session $global:KvpNativeGuest -ArgumentList $folder -ScriptBlock {
            param($folder)
            if ($env:COMPUTERNAME -cne 'KVP-P10-WPF-05') { throw 'Guest identity mismatch' }
            if (Test-Path -LiteralPath $folder) {
                $existing = @(Get-ChildItem -LiteralPath $folder -Force)
                if ($existing.Count -ne 1 -or $existing[0].Name -ne 'package.zip' -or $existing[0].Length -ne 0) { throw 'Target contains data' }
                return
            }
            New-Item -ItemType Directory -Path $folder | Out-Null
            $acl = Get-Acl -LiteralPath $folder
            $acl.SetAccessRuleProtection($true,$false)
            foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
                $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
                $acl.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $folder -AclObject $acl
            [IO.File]::Create((Join-Path $folder 'package.zip')).Dispose()
        }
    }
    $stream = [IO.File]::OpenRead($zip)
    try {
        $buffer = New-Object byte[] (2MB)
        while (($count = $stream.Read($buffer,0,$buffer.Length)) -gt 0) {
            $chunk = New-Object byte[] $count
            [Array]::Copy($buffer,$chunk,$count)
            $payload = [pscustomobject]@{ Data=$chunk; Folder=$folder }
            Invoke-Command -Session $hostSession -ArgumentList $payload -ScriptBlock {
                param($payload)
                Invoke-Command -Session $global:KvpNativeGuest -ArgumentList $payload -ScriptBlock {
                    param($payload)
                    $file = [IO.File]::Open((Join-Path $payload.Folder 'package.zip'),[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::None)
                    try { $file.Write($payload.Data,0,$payload.Data.Length) } finally { $file.Dispose() }
                }
            }
        }
    } finally { $stream.Dispose() }
    $result = Invoke-Command -Session $hostSession -ArgumentList $rows,$expectedHash,$folder,$exeName -ScriptBlock {
        param($rows,$expectedHash,$folder,$exeName)
        Invoke-Command -Session $global:KvpNativeGuest -ArgumentList $rows,$expectedHash,$folder,$exeName -ScriptBlock {
            param($rows,$expectedHash,$folder,$exeName)
            $zip = Join-Path $folder 'package.zip'
            $package = Join-Path $folder 'package'
            if ((Get-FileHash $zip -Algorithm SHA256).Hash -cne $expectedHash) { throw 'Guest archive hash mismatch' }
            Expand-Archive -LiteralPath $zip -DestinationPath $package
            $files = @(Get-ChildItem -LiteralPath $package -Recurse -File)
            if ($files.Count -ne $rows.Count) { throw 'File count mismatch' }
            foreach ($row in $rows) {
                $path = Join-Path $package $row.Path
                if (-not (Test-Path -LiteralPath $path) -or (Get-Item -LiteralPath $path).Length -ne $row.Size -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $row.Hash) { throw "File mismatch: $($row.Path)" }
            }
            [pscustomobject]@{ Utc=[datetime]::UtcNow.ToString('o'); Guest=$env:COMPUTERNAME; Folder=$folder; ArchiveHash=$expectedHash; FileCount=$files.Count; ExeHash=(Get-FileHash (Join-Path $package $exeName) -Algorithm SHA256).Hash }
        }
    }
    $result | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $PSScriptRoot "stage-$($Kind.ToLower()).json")
    $result | ConvertTo-Json -Depth 4 -Compress
} finally {
    try { Invoke-Command -Session $hostSession -ScriptBlock { if ($global:KvpNativeGuest) { Remove-PSSession $global:KvpNativeGuest } } -ErrorAction SilentlyContinue } catch {}
    Remove-PSSession $hostSession
}
