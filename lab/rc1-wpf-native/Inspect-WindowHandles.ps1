$ErrorActionPreference = 'Stop'
$src=@"
using System;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
public static class KvpTopWindows {
 [UnmanagedFunctionPointer(CallingConvention.Winapi)]
 public delegate bool Callback(IntPtr hWnd, IntPtr lParam);
 [DllImport("user32.dll")] private static extern bool EnumWindows(Callback cb, IntPtr lParam);
 [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd,out uint pid);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetWindowText(IntPtr hWnd,StringBuilder sb,int max);
 [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);
 public static string[] Collect(uint target) {
  var list=new List<string>();
  Callback callback=(h,l)=>{
   uint pid;GetWindowThreadProcessId(h,out pid);
   if(pid==target) {
    var name=new StringBuilder(512);
    GetWindowText(h,name,name.Capacity);
    list.Add(h.ToInt64().ToString()+":"+IsWindowVisible(h)+":"+name.ToString());
   }
   return true;
  };
  EnumWindows(callback,IntPtr.Zero);
  return list.ToArray();
 }
}
"@
Add-Type -TypeDefinition $src
$procs=@(Get-CimInstance Win32_Process -Filter "Name = 'Kermaria.L3Active.Client.exe'")
if($procs.Count -ne 1 -or $procs[0].SessionId -ne 1){throw 'NO_UNIQUE_GUI'}
$entries=[KvpTopWindows]::Collect([uint32]$procs[0].ProcessId)
$target='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-wpf-inspection-20261113\handles.json'
[IO.File]::WriteAllText($target,
  ([pscustomobject]@{Utc=[DateTimeOffset]::UtcNow.ToString('o');ProcessId=$procs[0].ProcessId;
  Entries=$entries}|ConvertTo-Json -Depth 4),
  [Text.UTF8Encoding]::new($false))