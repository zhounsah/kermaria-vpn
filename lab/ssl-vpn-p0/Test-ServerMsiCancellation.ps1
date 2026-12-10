$ErrorActionPreference='Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'ServerMsiCancellation.cs')
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class MsiRecordFixture {
    [DllImport("msi.dll")] public static extern uint MsiCreateRecord(uint fields);
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    public static extern uint MsiRecordSetStringW(uint record, uint field, string value);
    [DllImport("msi.dll")] public static extern uint MsiCloseHandle(uint record);
}
"@
$observe=[ServerMsiCancellation].GetMethod('ObserveMessage',[Reflection.BindingFlags]'Static,NonPublic')
$r=[ServerMsiCancellation+Result]::new()
function Send-Action([string]$name,[string]$description) {
 $record=[MsiRecordFixture]::MsiCreateRecord(3)
 if(-not $record){throw 'No MSI record'}
 try {
  if(([MsiRecordFixture]::MsiRecordSetStringW($record,1,$name) -ne 0) -or
     ([MsiRecordFixture]::MsiRecordSetStringW($record,2,$description) -ne 0)){throw 'Cannot create action record'}
  $observe.Invoke($null,@($r,[uint32]0x08000000,$record))
 } finally {$null=[MsiRecordFixture]::MsiCloseHandle($record)}
}
function Send-Progress { $observe.Invoke($null,@($r,[uint32]0x0A000000,[uint32]0)) }
if((Send-Action 'InstallFiles' 'Descriptive MSI text') -ne 0 -or (Send-Progress) -ne 0){throw 'Cancellation before InstallExecute'}
if((Send-Action 'AnotherAction' 'InstallExecute') -ne 0 -or $r.InstallExecuteObserved){throw 'Action description was treated as name'}
if((Send-Action 'InstallExecute' 'Deferred actions') -ne 0 -or -not $r.InstallExecuteObserved){throw 'Action name not recognized'}
if((Send-Progress) -ne 0 -or (Send-Action 'InstallFiles' 'File copy') -ne 0 -or (Send-Progress) -ne 2){throw 'Expected IDCANCEL after the ordered actions'}
if((Send-Progress) -ne 0 -or -not $r.CancellationRequested -or $r.ActionStartMessages -ne 4 -or $r.ProgressMessages -ne 4){throw 'One-shot cancellation and counters required'}
'PASS MSI native records, action-name field, sequencing and one-shot IDCANCEL. No installer invoked.'
