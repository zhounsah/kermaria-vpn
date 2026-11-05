$ErrorActionPreference='Stop'
$zip='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\wpf-prep-20261105-8e3fa15\wpf-8e3fa15-win-x64.zip'
$manifest=Get-Content -Raw -LiteralPath 'C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\wpf-prep-20261105-8e3fa15\manifest-public.json' | ConvertFrom-Json
if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -cne $manifest.ArchiveHash){throw 'Archive locale divergente'}
$cred=Import-Clixml -LiteralPath (Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') 'KVPC2Disposable.cred.xml')
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try{
 Invoke-Command -Session $hostSession -ArgumentList $cred -ScriptBlock {
  param($cred)
  $ErrorActionPreference='Stop'
  if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01'){throw 'Hôte inattendu'}
  $v=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b')
  $sw=Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
  if($v.Name -cne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $v.State -ne 'Running' -or $sw.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -VM $v | Where-Object SwitchId -eq $sw.Id).Count -ne 1){throw 'Identité ou isolation divergente'}
  $global:KvpWpfGuest=New-PSSession -VMId $v.Id -Credential $cred
  Invoke-Command -Session $global:KvpWpfGuest -ScriptBlock {
   $ErrorActionPreference='Stop'
   $dir='C:\LAB_ONLY\KVP-WPF-8e3fa15-20261105'
   $svc=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
   $ports=@(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*')
   if($env:COMPUTERNAME -cne 'KVP-P10D-C2' -or $svc.State -ne 'Running' -or $svc.StartName -ne 'LocalSystem' -or $ports.Count -ne 1 -or $ports[0].Status -ne 'Disconnected' -or (Test-Path -LiteralPath $dir)){throw 'Préconditions invité divergentes'}
   $sid=(New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\KvpC2Admin")).Translate([Security.Principal.SecurityIdentifier])
   $p=Get-Content -Raw 'C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json' | ConvertFrom-Json
   if(@($p.Profiles | Where-Object {$_.Id -ceq 'c2-lab' -and $_.AuthorizedSids -contains $sid.Value}).Count -ne 1){throw 'SID non autorisé'}
   $acl=[Security.AccessControl.DirectorySecurity]::new()
   $admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
   $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
   $acl.SetOwner($admin);$acl.SetAccessRuleProtection($true,$false)
   $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
   foreach($id in @($admin,$system)){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id,'FullControl',$inherit,'None','Allow'))}
   $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'ReadAndExecute',$inherit,'None','Allow'))
   [IO.Directory]::CreateDirectory($dir,$acl) | Out-Null
   $stream=[IO.File]::Open((Join-Path $dir 'wpf.zip'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   $stream.Dispose()
  }
 }
 $stream=[IO.File]::OpenRead($zip)
 try{
  $buf=New-Object byte[] (3MB);$index=0
  while(($read=$stream.Read($buf,0,$buf.Length)) -gt 0){
   $chunk=New-Object byte[] $read;[Array]::Copy($buf,$chunk,$read)
   Invoke-Command -Session $hostSession -ArgumentList (,$chunk) -ScriptBlock {
    param([byte[]]$data)
    Invoke-Command -Session $global:KvpWpfGuest -ArgumentList (,$data) -ScriptBlock {
     param([byte[]]$data)
     $f=[IO.File]::Open('C:\LAB_ONLY\KVP-WPF-8e3fa15-20261105\wpf.zip',[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::None)
     try{$f.Write($data,0,$data.Length)}finally{$f.Dispose()}
    } -ErrorAction Stop
   } -ErrorAction Stop
   $index++
  }
 }finally{$stream.Dispose()}
 $result=Invoke-Command -Session $hostSession -ArgumentList $manifest -ScriptBlock {
  param($m)
  Invoke-Command -Session $global:KvpWpfGuest -ArgumentList $m -ScriptBlock {
   param($m)
   $ErrorActionPreference='Stop'
   $dir='C:\LAB_ONLY\KVP-WPF-8e3fa15-20261105';$zip=Join-Path $dir 'wpf.zip';$package=Join-Path $dir 'package'
   if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -cne $m.ArchiveHash){throw 'Archive invitée divergente'}
   Expand-Archive -LiteralPath $zip -DestinationPath $package -ErrorAction Stop
   $all=@(Get-ChildItem -LiteralPath $package -File -Recurse)
   if($all.Count -ne @($m.Files).Count){throw 'Nombre de fichiers divergent'}
   foreach($row in $m.Files){
    $path=Join-Path $package $row.name
    if(-not (Test-Path -LiteralPath $path) -or (Get-Item -LiteralPath $path).Length -ne $row.bytes -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $row.sha256){throw "Fichier divergent: $($row.name)"}
   }
   [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Folder=$dir;ArchiveHash=$m.ArchiveHash;Count=$all.Count;ExeHash=(Get-FileHash (Join-Path $package 'Kermaria.Client.exe')).Hash;DllHash=(Get-FileHash (Join-Path $package 'Kermaria.Client.dll')).Hash;FolderAcl=(Get-Acl $dir).Sddl;ExeAcl=(Get-Acl (Join-Path $package 'Kermaria.Client.exe')).Sddl;Service=(Get-Service KermariaVpnLabAgent).Status.ToString()}
  } -ErrorAction Stop
 }
 $result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath 'lab/evidence/wpf-reprise-20261105/stage-8e3fa15-result.json' -Encoding utf8
 $result | ConvertTo-Json -Depth 5
}finally{
 try{Invoke-Command -Session $hostSession -ScriptBlock {if($global:KvpWpfGuest){Remove-PSSession $global:KvpWpfGuest}} -ErrorAction SilentlyContinue}catch{}
 Remove-PSSession $hostSession
}
