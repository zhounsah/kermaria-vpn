$ErrorActionPreference='Stop'
$dest='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-wpf-inspection-20261113'
try {
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$src=@"
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Windows.Automation;
using System.Runtime.InteropServices;
public static class KvpAdapterRequestProbe {
 [UnmanagedFunctionPointer(CallingConvention.Winapi)]
 public delegate bool Callback(IntPtr window,IntPtr ignored);
 [DllImport("user32.dll")] static extern bool EnumWindows(Callback cb,IntPtr ignored);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint id);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder text,int cap);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 private static string lastError;
 public static string LastError {get{return lastError;}}
 public static long[] Find(uint pid,string prefix){
  var result=new List<long>();
  Callback cb=(h,ignored)=>{
   uint owner;GetWindowThreadProcessId(h,out owner);
   if(owner==pid&&IsWindowVisible(h)){
    var name=new StringBuilder(256);GetWindowText(h,name,name.Capacity);
    if(name.ToString().StartsWith(prefix,StringComparison.OrdinalIgnoreCase))result.Add(h.ToInt64());
   }return true;
  };
  EnumWindows(cb,IntPtr.Zero);return result.ToArray();
 }
 public static void InvokeAsync(AutomationElement button){
  var thread=new Thread(()=>{
   try{((InvokePattern)button.GetCurrentPattern(InvokePattern.Pattern)).Invoke();}
   catch(Exception ex){lastError=ex.GetType().Name+":"+ex.Message;}
  });
  thread.IsBackground=true;
  thread.SetApartmentState(ApartmentState.MTA);
  thread.Start();
 }
}
"@
$refs=@([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
 $_.GetName().Name -in @('UIAutomationClient','UIAutomationTypes')
}|Select-Object -ExpandProperty Location)
if($refs.Count -ne 2){throw 'UIA_REFS_UNAVAILABLE'}
Add-Type -TypeDefinition $src -ReferencedAssemblies $refs
$process=@(Get-CimInstance Win32_Process -Filter "Name='Kermaria.L3Active.Client.exe'")
if($process.Count -ne 1 -or $process[0].SessionId -ne 1){throw 'GUI_NOT_UNIQUE_SESSION1'}
$pidTarget=[uint32]$process[0].ProcessId
$handles=@([KvpAdapterRequestProbe]::Find($pidTarget,'Adaptateurs'))
if($handles.Count -ne 1){throw 'ADAPTER_MODAL_NOT_UNIQUE'}
$window=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$handles[0])
$buttons=$window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
 [System.Windows.Automation.PropertyCondition]::new(
  [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
  [System.Windows.Automation.ControlType]::Button))
$request=@($buttons|Where-Object{$_.Current.Name -match '^Demander une carte L2/L3'})
if($request.Count -ne 1 -or -not $request[0].Current.IsEnabled){throw 'REQUEST_BUTTON_UNAVAILABLE'}
[KvpAdapterRequestProbe]::InvokeAsync($request[0])
$dialogHandle=0L
for($i=0;$i -lt 150;$i++){
 Start-Sleep -Milliseconds 100
 $match=@([KvpAdapterRequestProbe]::Find($pidTarget,'Demander une carte'))
 if($match.Count -eq 1){$dialogHandle=[long]$match[0];break}
}
$controls=@()
$title=''
if($dialogHandle -ne 0){
 $dialog=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$dialogHandle)
 $title=$dialog.Current.Name
 $children=$dialog.FindAll([System.Windows.Automation.TreeScope]::Descendants,
   [System.Windows.Automation.Condition]::TrueCondition)
 $controls=@($children|ForEach-Object{[pscustomobject]@{
   Name=$_.Current.Name;Type=$_.Current.ControlType.ProgrammaticName;
   Enabled=$_.Current.IsEnabled
 }}|Where-Object Name|Select-Object -First 70)
}
$result=[pscustomobject]@{
 Utc=[DateTimeOffset]::UtcNow.ToString('o');ProcessId=$pidTarget;
 AdapterDialogTitle=$window.Current.Name;
 RequestButtonEnabled=$request[0].Current.IsEnabled;
 RequestDialogFound=$dialogHandle -ne 0;
 RequestDialogTitle=$title;RequestDialogHandle=$dialogHandle;
 Controls=$controls;InvokeError=[KvpAdapterRequestProbe]::LastError
}
[IO.File]::WriteAllText((Join-Path $dest 'adapter-request-dialog.json'),
 ($result|ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))
if($dialogHandle -eq 0){throw 'REQUEST_DIALOG_NOT_OPEN'}
}catch{
 [IO.File]::WriteAllText((Join-Path $dest 'adapter-request-error.txt'),($_|Out-String),
  [Text.UTF8Encoding]::new($false))
 throw
}