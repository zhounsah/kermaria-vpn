#!/usr/bin/env python3
"""Authenticated, audited, fixed LAB_ONLY guest operations; no arbitrary command input.

Uses only the fresh guest's generated local credential and NTLM message encryption.
Does not enable WinRM, change TrustedHosts, or alter Windows security configuration.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time

BASE = Path("/var/tmp/kvp-native-protocols-20261110")
RUNTIME = Path("/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/client-protocols-20261110/lab-runtime")

OPERATIONS = {
    "inspect": r"""
[ordered]@{
 computer=$env:COMPUTERNAME
 machine=(Get-CimInstance Win32_ComputerSystemProduct).UUID
 identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name
 nativeProfilesExist=(Test-Path C:\ProgramData\KermariaVpnL3Active\native-profiles.json)
 labProcesses=@(Get-Process -Name Kermaria.NativeLab -ErrorAction SilentlyContinue).Count
} | ConvertTo-Json
""",
    "inspect-native-metadata": r"""
foreach($name in @('native-profiles.json','native-trust.json','native-grant-wireguard.json','native-wireguard.lock','native-state-wireguard.json','native-wireguard.quarantine')){
 $path=Join-Path C:\ProgramData\KermariaVpnL3Active $name
 if(Test-Path $path){$a=Get-Acl -LiteralPath $path;[ordered]@{name=$name;owner=$a.Owner;protected=$a.AreAccessRulesProtected;length=(Get-Item -LiteralPath $path).Length} | ConvertTo-Json -Compress}
}
""",
    "inspect-native-driver": r"""
Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'" | Select-Object Name,State,Started,PathName | ConvertTo-Json -Compress
Get-NetAdapter -IncludeHidden | Where-Object {$_.Name -like 'Kermaria*'} | Select-Object Name,InterfaceIndex,Status,InterfaceDescription | ConvertTo-Json -Compress
""",
    "inspect-ras-provenance": r"""
$pbks=Get-Content C:\ProgramData\KermariaVpnL3Active\pbk.json -Raw | ConvertFrom-Json
foreach($p in $pbks){
 $file=[IO.FileInfo]::new($p.PhonebookPath)
 [ordered]@{path=$file.FullName;hashMatches=((Get-FileHash -LiteralPath $file.FullName).Hash -eq $p.PhonebookSha256);fileProtected=(Get-Acl -LiteralPath $file.FullName).AreAccessRulesProtected} | ConvertTo-Json -Compress
 $nodes=@($file.FullName);for($d=$file.Directory;$null -ne $d;$d=$d.Parent){$nodes+=$d.FullName}
 foreach($name in $nodes){
  $a=Get-Acl -LiteralPath $name;$trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
  $bad=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted -and ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ([int64]$_.FileSystemRights -band 0x500D0150) -ne 0} | ForEach-Object {[ordered]@{sid=$_.IdentityReference.Value;rights=[int64]$_.FileSystemRights}})
  [ordered]@{path=$name;owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value;untrustedDanger=$bad} | ConvertTo-Json -Compress -Depth 4
 }
}
""",
    "inspect-ras-fields": r"""
Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class RasFields{[DllImport("rasapi32.dll",CharSet=CharSet.Unicode,EntryPoint="RasGetEntryPropertiesW")]public static extern uint Read(string path,string name,IntPtr entry,ref uint size,IntPtr device,IntPtr devicesize);public static string Inspect(string path,string name){IntPtr p=Marshal.AllocHGlobal(65536);try{Marshal.Copy(new byte[65536],0,p,65536);Marshal.WriteInt32(p,6724);uint size=65536;uint result=Read(path,name,p,ref size,IntPtr.Zero,IntPtr.Zero);if(result!=0)return "error="+result;return "size="+size+" options="+Marshal.ReadInt32(p,4).ToString("X8")+" options2="+Marshal.ReadInt32(p,4048).ToString("X8")+" options3="+Marshal.ReadInt32(p,4052).ToString("X8")+" type="+Marshal.ReadInt32(p,3496)+" strategy="+Marshal.ReadInt32(p,4044)+" subentries="+Marshal.ReadInt32(p,3468)+" redials="+Marshal.ReadInt32(p,5608)+" alternate="+Marshal.ReadInt32(p,296)+" device="+Marshal.PtrToStringUni(IntPtr.Add(p,1892))+" host="+Marshal.PtrToStringUni(IntPtr.Add(p,38));}finally{Marshal.FreeHGlobal(p);}}}'
$pbks=Get-Content C:\ProgramData\KermariaVpnL3Active\pbk.json -Raw | ConvertFrom-Json
foreach($p in $pbks){[ordered]@{protocol=$p.Protocol;fields=[RasFields]::Inspect($p.PhonebookPath,$p.EntryName)} | ConvertTo-Json -Compress}
""",
    "inspect-ipsec-schema": r"""
$c=Get-CimClass -Namespace root/StandardCimv2 -ClassName MSFT_NetQuickModeSA
$c.CimClassProperties | Where-Object {$_.Name -match 'Direction|Cipher|Integrity|MmSaId|LocalEndpoint|RemoteEndpoint|IpProtocol|LocalPort|RemotePort'} | ForEach-Object {[ordered]@{name=$_.Name;type=$_.CimType.ToString();valueMap=@($_.Qualifiers | Where-Object Name -eq 'ValueMap' | Select-Object -ExpandProperty Value);values=@($_.Qualifiers | Where-Object Name -eq 'Values' | Select-Object -ExpandProperty Value)}} | ConvertTo-Json -Depth 5
""",
    "inspect-final": r"""
$peers=@('10.254.84.1','10.254.85.1','10.254.86.1')
$remaining=@(Get-NetRoute -AddressFamily IPv4 | Where-Object {$_.DestinationPrefix -in @('10.254.84.1/32','10.254.85.1/32','10.254.86.1/32')})
$active=@(Get-NetAdapter -IncludeHidden | Where-Object {($_.Name -like 'Kermaria VPN *' -or $_.Name -like 'KVPN-LAB-*') -and $_.Status -eq 'Up'})
$probes=@(foreach($peer in $peers){$ping=New-Object Net.NetworkInformation.Ping;try{$reply=$ping.Send($peer,1000);[ordered]@{peer=$peer;success=($reply.Status -eq [Net.NetworkInformation.IPStatus]::Success);status=$reply.Status.ToString()}}catch{[ordered]@{peer=$peer;success=$false;status=$_.Exception.GetType().Name}}finally{$ping.Dispose()}})
$os=Get-CimInstance Win32_OperatingSystem
[ordered]@{mode='LAB_ONLY';machine=(Get-CimInstance Win32_ComputerSystemProduct).UUID;os=$os.Caption;version=$os.Version;build=$os.BuildNumber;remainingPeerRoutes=$remaining.Count;activeNativeAdapters=$active.Count;afterDisconnectProbes=$probes;nativeModuleVersion=[Diagnostics.FileVersionInfo]::GetVersionInfo('C:\LAB_ONLY\payload\Kermaria.NativeVpn.dll').ProductVersion} | ConvertTo-Json -Depth 5
""",
    "inspect-prepare-error": r"""
$path='C:\LAB_ONLY\prepare-guest-error.txt'
if(Test-Path $path){Get-Content -LiteralPath $path | Select-Object -Last 45}
""",
    "inspect-native-error": r"""
foreach($path in @('C:\LAB_ONLY\native-error.txt','C:\LAB_ONLY\native-results.json')){
 if(Test-Path $path){Get-Content -LiteralPath $path | Select-Object -Last 60}
}
""",
    "retire-prepare-only": r"""
if(@(Get-Process -Name Kermaria.NativeLab -ErrorAction SilentlyContinue).Count){throw 'Banc encore actif'}
$state='C:\ProgramData\KermariaVpnL3Active'
if(Test-Path (Join-Path $state 'native-profiles.json')){throw 'Configuration native existe : retraite automatique interdite'}
if(Test-Path $state){
 if([IO.File]::ReadAllText((Join-Path $state 'campaign-token')) -cnotmatch '^[0-9a-f]{32}$'){throw 'Marque de campagne invalide'}
 $retired='C:\ProgramData\KermariaVpnL3Active-prepare-failed-01'
 if(Test-Path $retired){throw 'Destination de retraite déjà présente'}
 Move-Item -LiteralPath $state -Destination $retired
}
if(Test-Path C:\LAB_ONLY\payload-prepare-failed-01){throw 'Payload déjà retiré'}
Move-Item -LiteralPath C:\LAB_ONLY\payload -Destination C:\LAB_ONLY\payload-prepare-failed-01
'LAB_PREPARATION_RETIRED_NO_NATIVE_CONFIG'
""",
    "start-signed-bootstrap": r"""
if(@(Get-Process -Name Kermaria.NativeLab -ErrorAction SilentlyContinue).Count){throw 'Banc encore actif'}
Start-ScheduledTask -TaskName KVPN-LAB-BOOT
'SIGNED_BOOTSTRAP_STARTED'
""",
    "shutdown": r"""
& "$env:SystemRoot\System32\shutdown.exe" /s /f /t 2 /d p:0:0 /c 'Fin de phase LAB_ONLY Kermaria native'
if($LASTEXITCODE -ne 0){throw 'Arrêt invité refusé'}
'LAB_SHUTDOWN_REQUESTED'
""",
}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", required=True, action="store_true")
    parser.add_argument("--operation", required=True, choices=OPERATIONS)
    args = parser.parse_args()
    pid = int((BASE / "windows-qemu.pid").read_text())
    command = Path(f"/proc/{pid}/cmdline").read_bytes()
    if b"qemu-system-x86_64" not in command or b"KVP-NATIVE-LAB-20261110" not in command:
        raise RuntimeError("Exact disposable QEMU not identified")
    target = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
    if os.fstat(target).st_ino == os.stat("/proc/self/ns/net").st_ino:
        raise RuntimeError("Refusing guest in host namespace")
    os.setns(target, 0)
    os.close(target)
    sys.path.insert(0, str(RUNTIME / "winrm-python"))
    os.environ["NO_PROXY"] = "198.18.90.2"
    import winrm
    machine = (RUNTIME / "windows-machine-id.txt").read_text().strip()
    guard = f"""$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KVP-NATIVE-LAB' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'{machine}'){{throw 'VM hors périmètre'}}
"""
    script = guard + OPERATIONS[args.operation]
    secret = (RUNTIME / "windows-admin.secret").read_text().strip()
    session = winrm.Session("http://198.18.90.2:5985/wsman", auth=(r"KVP-NATIVE-LAB\Administrateur", secret),
                            transport="ntlm", message_encryption="always", operation_timeout_sec=20, read_timeout_sec=30)
    result = session.run_ps(script)
    audit = {"timestamp": time.time(), "mode": "LAB_ONLY", "operation": args.operation, "machine_id": machine,
             "script_sha256": hashlib.sha256(script.encode()).hexdigest(), "exit_code": result.status_code}
    with (RUNTIME / "guest-control-audit.jsonl").open("a") as output:
        output.write(json.dumps(audit) + "\n")
    if args.operation == "inspect-final" and result.status_code == 0:
        (RUNTIME / "windows-final-inspection.json").write_bytes(result.std_out)
    print(json.dumps(audit))
    print(result.std_out.decode("utf-8", errors="replace"))
    if result.status_code:
        print(result.std_err.decode("utf-8", errors="replace")[:3000], file=sys.stderr)
    sys.exit(result.status_code)
