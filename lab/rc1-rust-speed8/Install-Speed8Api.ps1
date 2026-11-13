[CmdletBinding()]
param([string]$Payload='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-api-a1')
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KVP-MCTRL-LAB' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'28a326a2-2bb1-4480-899e-71825c2b9405'){throw 'CONTROLLER_REQUIRED'}
$target='C:\Program Files\KermariaVPN\ControlApiLab'
$backup='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-rust-20261113-a1\api-binary-before'
if(Test-Path $backup){throw 'PRESERVE_API_BACKUP'}
New-Item -ItemType Directory $backup|Out-Null
& icacls.exe $backup /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
if($LASTEXITCODE -ne 0){throw 'ACL_FAILED'}
$files=@(Get-ChildItem -LiteralPath $Payload -File)
if(!($files.Name -contains 'Kermaria.ControlApi.dll') -or !($files.Name -contains 'Kermaria.ControlApi.exe')){throw 'API_PAYLOAD_REQUIRED'}
$manifest=@($files|ForEach-Object { $old=Join-Path $target $_.Name; [pscustomobject]@{name=$_.Name;existed=(Test-Path -LiteralPath $old);sha256=(Get-FileHash $_.FullName).Hash;oldSha256=$(if(Test-Path $old){(Get-FileHash $old).Hash}else{$null})} })
$manifest|ConvertTo-Json -Depth 4|Set-Content (Join-Path $backup 'installed-files.json') -Encoding utf8
Stop-Service KermariaVpnControlApiLab
try {
 foreach($file in $manifest){$old=Join-Path $target $file.name;if($file.existed){Copy-Item -LiteralPath $old -Destination (Join-Path $backup $file.name)};Copy-Item -LiteralPath (Join-Path $Payload $file.name) -Destination $old -Force;if((Get-FileHash $old).Hash -cne $file.sha256){throw 'API_HASH_MISMATCH'}}
 Start-Service KermariaVpnControlApiLab
}catch{
 $failure=$_
 foreach($file in $manifest){$old=Join-Path $target $file.name;if($file.existed -and (Test-Path -LiteralPath (Join-Path $backup $file.name))){Copy-Item -LiteralPath (Join-Path $backup $file.name) -Destination $old -Force}elseif(!$file.existed -and (Test-Path -LiteralPath $old)){Remove-Item -LiteralPath $old}}
 Start-Service KermariaVpnControlApiLab
 throw $failure
}
[pscustomobject]@{mode='LAB_ONLY';apiSha256=(Get-FileHash (Join-Path $target 'Kermaria.ControlApi.dll')).Hash;files=$manifest.Count;backup=$backup;crlPreserved=(Test-Path (Join-Path $target 'wwwroot\crl\adcs-home.txt'))}
