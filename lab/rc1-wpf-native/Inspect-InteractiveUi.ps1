$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$p = @(Get-CimInstance Win32_Process -Filter "Name = 'Kermaria.L3Active.Client.exe'")
if($p.Count -ne 1 -or $p[0].SessionId -ne 1){throw 'UNIQUE_GUI_REQUIRED'}
$root = [System.Windows.Automation.AutomationElement]::RootElement
$condition = [System.Windows.Automation.PropertyCondition]::new(
 [System.Windows.Automation.AutomationElement]::ProcessIdProperty,[int]$p[0].ProcessId)
$windows = $root.FindAll([System.Windows.Automation.TreeScope]::Children,$condition)
$data = @()
foreach($w in $windows){
 $controls=$w.FindAll([System.Windows.Automation.TreeScope]::Descendants,
  [System.Windows.Automation.Condition]::TrueCondition)
 $data += [pscustomobject]@{Title=$w.Current.Name;ProcessId=$p[0].ProcessId;
  ControlNames=@($controls|ForEach-Object{$_.Current.Name}|Where-Object{$_}|Select-Object -First 50)}
}
$dest='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-wpf-inspection-20261113'
[IO.Directory]::CreateDirectory($dest)|Out-Null
[IO.File]::WriteAllText((Join-Path $dest 'windows.json'),
  (([pscustomobject]@{At=[DateTimeOffset]::UtcNow.ToString('o');Windows=$data})|ConvertTo-Json -Depth 6),
  [Text.UTF8Encoding]::new($false))
$bounds=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp=[System.Drawing.Bitmap]::new($bounds.Width,$bounds.Height)
$g=[System.Drawing.Graphics]::FromImage($bmp)
try {
 $g.CopyFromScreen($bounds.Location,[System.Drawing.Point]::Empty,$bounds.Size)
 $bmp.Save((Join-Path $dest 'screen.png'),[System.Drawing.Imaging.ImageFormat]::Png)
}finally{$g.Dispose();$bmp.Dispose()}