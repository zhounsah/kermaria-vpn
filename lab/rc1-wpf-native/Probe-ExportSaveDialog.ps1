$ErrorActionPreference='Stop'
$dest='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-wpf-inspection-20261113'
try {
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$source=@"
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Windows.Automation;
using System.Runtime.InteropServices;
public static class KvpSaveDialogProbe {
 [UnmanagedFunctionPointer(CallingConvention.Winapi)]
 public delegate bool Callback(IntPtr window,IntPtr data);
 [DllImport("user32.dll")] static extern bool EnumWindows(Callback cb,IntPtr data);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint id);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder text,int max);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 static string lastError;
 public static string LastError{get{return lastError;}}
 public static string[] Visible(uint pid){
  var found=new List<string>();
  Callback cb=(h,data)=>{
   uint process;GetWindowThreadProcessId(h,out process);
   if(process==pid&&IsWindowVisible(h)){
    var title=new StringBuilder(256);GetWindowText(h,title,title.Capacity);
    found.Add(h.ToInt64().ToString()+":"+title.ToString());
   }
   return true;
  };
  EnumWindows(cb,IntPtr.Zero);return found.ToArray();
 }
 public static void ClickAsync(AutomationElement button){
  var thread=new Thread(()=>{
   try{((InvokePattern)button.GetCurrentPattern(InvokePattern.Pattern)).Invoke();}
   catch(Exception ex){lastError=ex.GetType().Name+":"+ex.Message;}
  });
  thread.IsBackground=true;thread.SetApartmentState(ApartmentState.MTA);thread.Start();
 }
}
"@
$ref=@([AppDomain]::CurrentDomain.GetAssemblies()|Where-Object {
 $_.GetName().Name -in @('UIAutomationClient','UIAutomationTypes')
}|Select-Object -ExpandProperty Location)
if($ref.Count -ne 2){throw 'UIA_REFS_MISSING'}
Add-Type -TypeDefinition $source -ReferencedAssemblies $ref
$procs=@(Get-CimInstance Win32_Process -Filter "Name='Kermaria.L3Active.Client.exe'")
if($procs.Count -ne 1 -or $procs[0].SessionId -ne 1){throw 'GUI_NOT_UNIQUE'}
$pidTarget=[uint32]$procs[0].ProcessId
$baseline=@([KvpSaveDialogProbe]::Visible($pidTarget))
$matches=@($baseline|Where-Object{($_ -split ':',2)[1] -like 'Demander une carte*'})
if($matches.Count -ne 1){throw 'REQUEST_DIALOG_NOT_UNIQUE'}
$h=[long](($matches[0] -split ':',2)[0])
$el=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$h)
$controls=$el.FindAll([System.Windows.Automation.TreeScope]::Descendants,
 [System.Windows.Automation.Condition]::TrueCondition)
$details=@($controls|ForEach-Object{[pscustomobject]@{
 Name=$_.Current.Name;AutomationId=$_.Current.AutomationId;
 Type=$_.Current.ControlType.ProgrammaticName;
 Enabled=$_.Current.IsEnabled
}})
$buttons=@($controls|Where-Object{$_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and $_.Current.Name -eq 'Exporter pour approbation'})
if($buttons.Count -ne 1 -or -not $buttons[0].Current.IsEnabled){throw 'EXPORT_BUTTON_UNAVAILABLE'}
[KvpSaveDialogProbe]::ClickAsync($buttons[0])
$after=$baseline
for($i=0;$i -lt 120;$i++){
 Start-Sleep -Milliseconds 100
 $after=@([KvpSaveDialogProbe]::Visible($pidTarget))
 if(@($after|Where-Object{$_ -notin $baseline}).Count -gt 0){break}
}
$newWindows=@($after|Where-Object {$_ -notin $baseline})
[IO.File]::WriteAllText((Join-Path $dest 'save-dialog-probe.json'),
 (([pscustomobject]@{Utc=[DateTimeOffset]::UtcNow.ToString('o');Pid=$pidTarget;
 Before=$baseline;After=$after;New=$newWindows;FormControls=$details;
 InvokeError=[KvpSaveDialogProbe]::LastError})|ConvertTo-Json -Depth 7),
 [Text.UTF8Encoding]::new($false))
if($newWindows.Count -lt 1){throw 'SAVE_DIALOG_NOT_FOUND'}
}catch{
 [IO.File]::WriteAllText((Join-Path $dest 'save-dialog-error.txt'),($_|Out-String),
  [Text.UTF8Encoding]::new($false))
 throw
}