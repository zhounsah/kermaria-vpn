[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]+$')][string]$Name)
$ErrorActionPreference='Stop'
$workspace=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$patch=Join-Path $workspace ('.codex/'+$Name)
if(Test-Path -LiteralPath $patch){throw 'PRESERVE_EXISTING_PATCH'}
New-Item -ItemType Directory $patch|Out-Null
Copy-Item (Join-Path $workspace '.codex/build/cargo/release/kvp-server-lab.exe') $patch
Copy-Item (Join-Path $PSScriptRoot 'Run-Speed8Rust.ps1') $patch
$files=@(Get-ChildItem $patch -File | ForEach-Object {@{name=$_.Name;sha256=(Get-FileHash $_.FullName).Hash}})
@{mode='LAB_ONLY';files=$files}|ConvertTo-Json -Depth 4|Set-Content (Join-Path $patch 'manifest.json') -Encoding utf8
$zip=$patch+'.zip'
Compress-Archive -Path (Join-Path $patch '*') -DestinationPath $zip
& (Join-Path $PSScriptRoot '../speed8-qualification/Copy-Speed8Payload.ps1') -Role Controller -ZipPath $zip -Name $Name | Out-Null
$install={
 $root='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-rust-20261113-a1'
 $patch='C:\LAB_ONLY\speed8-tunnel-20261112\PATCH_NAME'
 if(Get-Process kvp-server-lab -ErrorAction SilentlyContinue){throw 'ENGINE_MUST_BE_STOPPED'}
 foreach($name in @('kvp-server-lab.exe','Run-Speed8Rust.ps1','manifest.json')){Copy-Item (Join-Path $patch $name) (Join-Path $root $name) -Force}
 Start-ScheduledTask KVP-RC1-Rust-20261113
 [pscustomobject]@{mode='LAB_ONLY';engineSha256=(Get-FileHash "$root\kvp-server-lab.exe").Hash;policyJournalLength=(Get-Item "$root\policy-state").Length;patch='PATCH_NAME'}
}
& (Join-Path $PSScriptRoot '../speed8-qualification/Invoke-Speed8Guest.ps1') -Role Controller -ScriptBlock ([ScriptBlock]::Create($install.ToString().Replace('PATCH_NAME',$Name)))
