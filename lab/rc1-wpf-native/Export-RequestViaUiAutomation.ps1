$ErrorActionPreference='Stop'
$dir='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-wpf-inspection-20261113'
$target=Join-Path $dir 'adapter-request-native.json'
try{
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName System.Windows.Forms
$proc=@(Get-CimInstance Win32_Process -Filter "Name='Kermaria.L3Active.Client.exe'")
if($proc.Count -ne 1 -or $proc[0].SessionId -ne 1){throw 'GUI_SESSION_MISMATCH'}
$focus=[System.Windows.Automation.AutomationElement]::FocusedElement
if($focus.Current.ProcessId -ne $proc[0].ProcessId -or
   $focus.Current.ClassName -ne 'Edit' -or $focus.Current.AutomationId -ne '1001' -or
   $focus.Current.Name -notlike 'kermaria-demande-adaptateur-*'){
 throw 'SAVE_FILENAME_FOCUS_NOT_VERIFIED'
}
if(Test-Path -LiteralPath $target){throw 'OUTPUT_ALREADY_EXISTS'}
[System.Windows.Forms.SendKeys]::SendWait('^a')
[System.Windows.Forms.SendKeys]::SendWait($target)
[System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
Start-Sleep -Seconds 3
if(!(Test-Path -LiteralPath $target)){throw 'NATIVE_FILE_NOT_CREATED'}
$file=Get-Item -LiteralPath $target
if($file.Length -le 20 -or $file.Length -gt 4096){throw 'OUTPUT_LENGTH_OUT_OF_RANGE'}
$doc=Get-Content -LiteralPath $target -Raw -Encoding UTF8 | ConvertFrom-Json
if($doc.schema -ne 'kermaria-adapter-request-v1' -or $doc.mode -ne 'LAB_ONLY' -or
 $doc.attestation -ne 'untrusted_request_only' -or $doc.kind -ne 'l3' -or
 [DateTimeOffset]$doc.expiresAt -le [DateTimeOffset]::UtcNow -or
 [string]::IsNullOrWhiteSpace($doc.machineId) -or
 [string]::IsNullOrWhiteSpace($doc.organizationId)){
 throw 'NATIVE_EXPORT_CONTENT_INVALID'
}
$result=[pscustomobject]@{
 At=[DateTimeOffset]::UtcNow.ToString('o');GuiPid=$proc[0].ProcessId;
 FileSize=$file.Length;Sha256=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash;
 Schema=$doc.schema;Kind=$doc.kind;MachineId=$doc.machineId;
 OrganizationId=$doc.organizationId;Attestation=$doc.attestation;
 ExpiresAt=$doc.expiresAt;Result='PASS_NATIVE_FILE_EXPORT'
}
[IO.File]::WriteAllText((Join-Path $dir 'adapter-request-native-result.json'),
 ($result|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
}catch{
 [IO.File]::WriteAllText((Join-Path $dir 'adapter-request-native-error.txt'),($_|Out-String),
 [Text.UTF8Encoding]::new($false))
 throw
}