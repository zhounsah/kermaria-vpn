param([switch]$CloseAfterRead)
$ErrorActionPreference='Stop'
$dest='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-wpf-inspection-20261113'
try {
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$source=@"
using System;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
public static class KvpWin32Modal {
 [UnmanagedFunctionPointer(CallingConvention.Winapi)]
 public delegate bool Callback(IntPtr hwnd, IntPtr ignored);
 [DllImport("user32.dll")] private static extern bool EnumWindows(Callback cb, IntPtr data);
 [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetWindowText(IntPtr h,StringBuilder buf,int cap);
 [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr h,uint msg,IntPtr w,IntPtr l);
 public static long[] Find(uint expected, string prefix){
  var results=new List<long>();
  Callback cb=(h,ignored)=>{
   uint pid;GetWindowThreadProcessId(h,out pid);
   if(pid==expected && IsWindowVisible(h)){
    var name=new StringBuilder(256);GetWindowText(h,name,name.Capacity);
    if(name.ToString().StartsWith(prefix,StringComparison.OrdinalIgnoreCase))
      results.Add(h.ToInt64());
   }
   return true;
  };
  EnumWindows(cb,IntPtr.Zero);return results.ToArray();
 }
 public static bool RequestClose(long handle){return PostMessage(new IntPtr(handle),0x0010,IntPtr.Zero,IntPtr.Zero);}
}
"@
Add-Type -TypeDefinition $source
$procs=@(Get-CimInstance Win32_Process -Filter "Name = 'Kermaria.L3Active.Client.exe'")
if($procs.Count -ne 1 -or $procs[0].SessionId -ne 1){throw 'EXPECTED_INTERACTIVE_WPF_PROCESS'}
$handles=@([KvpWin32Modal]::Find([uint32]$procs[0].ProcessId,'Enregistrer la demande'))
if($handles.Count -ne 1){throw 'MODAL_NOT_UNIQUE'}
$modal=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$handles[0])
if($modal.Current.Name -notmatch '^Enregistrer'){throw 'MODAL_UIA_IDENTITY_NOT_MATCHING'}
$all=$modal.FindAll([System.Windows.Automation.TreeScope]::Descendants,
  [System.Windows.Automation.Condition]::TrueCondition)
$buttons=@($all|ForEach-Object{[pscustomobject]@{
  Name=$_.Current.Name;Type=$_.Current.ControlType.ProgrammaticName;
  Id=$_.Current.AutomationId;Class=$_.Current.ClassName;
  Enabled=$_.Current.IsEnabled
}}|Where-Object{$_.Type -match 'Button|Edit|ComboBox|Text|ListItem'}|Select-Object -First 85)
$info=[pscustomobject]@{UTC=[DateTimeOffset]::UtcNow.ToString('o');
 ProcessId=$procs[0].ProcessId;Title=$modal.Current.Name;
 Handle=$handles[0];TotalControls=$all.Count;Buttons=$buttons;
 CloseRequested=[bool]$CloseAfterRead}
[IO.File]::WriteAllText((Join-Path $dest 'save-dialog-controls.json'),
  ($info|ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))
if($CloseAfterRead){if(-not [KvpWin32Modal]::RequestClose($handles[0])){throw 'WM_CLOSE_FAILED'}}
}catch{
 [IO.File]::WriteAllText((Join-Path $dest 'save-dialog-inspect-error.txt'),($_|Out-String),
  [Text.UTF8Encoding]::new($false))
 throw
}