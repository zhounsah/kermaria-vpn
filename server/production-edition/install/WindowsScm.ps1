#requires -Version 7.2
# Dot-source adapter. Native SCM is local only; no remote computer parameter.
# BinaryPath is the EXACT SCM ImagePath command line, starting with a quoted,
# absolute release .exe verified by the caller. Hash = SHA256(UTF8(ImagePath)).
# Guard(operation,name,metadata) and Journal(event,name,metadata) must return
# exactly $true (no other pipeline output). Journal must persist before returning.
# Metadata contains hashes only, never ImagePath/arguments. The orchestrator owns
# journal protection/signing and release verification. This adapter remembers only
# creations it performed AND durably journaled in this process. For a new process,
# the caller must additionally attest a verified, protected persistent CREATED
# record using TransactionCreatedJournalVerified and supply its BinaryIdentity.
# An intent alone is insufficient. Backend(operation,parameters) is for pure tests.

$script:KvpScmOwned = @{}
$script:KvpScmUnconfirmed = @{}

function Assert-KvpServiceName {
    param([string]$Name)
    if ($Name -cnotin @('KermariaVpnServerEngine','KermariaVpnServerManagement','KermariaVpnServerCrl')) {
        throw 'Service name is outside the three-service allowlist.'
    }
}

function Assert-KvpCommandHash {
    param([string]$Hash)
    if ($Hash -cnotmatch '^[0-9a-fA-F]{64}$') { throw 'ExpectedCommandSha256 must be SHA256 hex.' }
}

function Get-KvpCommandHash {
    param([string]$CommandLine)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($CommandLine))).ToLowerInvariant()
}

function Assert-KvpBinaryPath {
    param([string]$BinaryPath)
    if ([string]::IsNullOrEmpty($BinaryPath) -or $BinaryPath -match '[\x00-\x1f\x7f]' -or
        $BinaryPath -notmatch '^"(?<exe>[A-Za-z]:\\[^"%]+\.exe)"(?:[ \t].*)?$') {
        throw 'BinaryPath must begin with a quoted absolute release executable.'
    }
    $exe = $Matches.exe
    if (-not [string]::Equals([IO.Path]::GetFullPath($exe), $exe, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Executable path must be canonical and absolute.'
    }
}

function Invoke-KvpAcknowledgedCallback {
    param([scriptblock]$Callback, [object[]]$Arguments, [string]$Kind)
    if ($null -eq $Callback) { throw "$Kind callback required." }
    $reply = @(& $Callback @Arguments)
    if ($reply.Count -ne 1 -or $reply[0] -isnot [bool] -or -not $reply[0]) {
        throw "$Kind callback did not acknowledge success."
    }
}

function Initialize-KvpNativeScm {
    if ('Kermaria.Install.NativeScm' -as [type]) { return }
    # Add-Type compiles in memory; keep any compiler scratch under this project.
    $scratch = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../../.codex/scm-adapter-compile'))
    [IO.Directory]::CreateDirectory($scratch) | Out-Null
    $oldTemp, $oldTmp = $env:TEMP, $env:TMP
    try {
        $env:TEMP = $scratch; $env:TMP = $scratch
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Install {
    public sealed class ScmRecord {
        public string Name, CommandLineSha256, Account, State, BinaryIdentity, RawImagePath;
        public uint ServiceType, StartType;
    }
    public static class NativeScm {
        const uint CONNECT=1, CREATE=2, QUERY_CONFIG=1, QUERY_STATUS=4, START=16, STOP=32, DELETE=0x10000;
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct Config {
            public uint Type, Start, Error;
            public IntPtr Binary, Group;
            public uint Tag;
            public IntPtr Dependencies, Account, Display;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Status {
            public uint Type, State, Accepted, Win32Exit, SpecificExit, Checkpoint, WaitHint, Pid, Flags;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct FileInfo {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern IntPtr CreateServiceW(IntPtr manager, string name, string display, uint access,
            uint type, uint start, uint error, string binary, string group, IntPtr tag,
            string dependencies, string account, string password);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)] static extern bool CloseServiceHandle(IntPtr handle);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)] static extern bool QueryServiceConfigW(IntPtr service, IntPtr buffer, uint size, out uint needed);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)] static extern bool QueryServiceStatusEx(IntPtr service, int level, out Status status, uint size, out uint needed);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)] static extern bool StartServiceW(IntPtr service, uint count, IntPtr args);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)] static extern bool ControlService(IntPtr service, uint control, out Status status);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)] static extern bool DeleteService(IntPtr service);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)] static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfo info);

        static void Check(bool success) { if (!success) throw new Win32Exception(Marshal.GetLastWin32Error()); }
        static void Name(string name) {
            if (name!="KermariaVpnServerEngine" && name!="KermariaVpnServerManagement" && name!="KermariaVpnServerCrl")
                throw new InvalidOperationException("Service outside allowlist");
        }
        static string Hash(string value) { return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant(); }
        static string Exe(string command) {
            if (command==null || Regex.IsMatch(command,@"[\x00-\x1f\x7f]")) throw new InvalidOperationException("Invalid command line");
            var match=Regex.Match(command,"^\"(?<exe>[A-Za-z]:\\\\[^\"%]+\\.exe)\"(?:[ \\t].*)?$",RegexOptions.IgnoreCase);
            if (!match.Success) throw new InvalidOperationException("Quoted absolute release exe required");
            string exe=match.Groups["exe"].Value;
            if (!String.Equals(Path.GetFullPath(exe),exe,StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Noncanonical executable");
            return exe;
        }
        static FileStream LockBinary(string command) {
            string exe=Exe(command);
            for (string path=exe; path!=null; path=Path.GetDirectoryName(path))
                if ((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("Reparse release path");
            return new FileStream(exe,FileMode.Open,FileAccess.Read,FileShare.Read);
        }
        static string Identity(FileStream file) {
            Check(GetFileInformationByHandle(file.SafeFileHandle,out var info));
            file.Position=0;
            return Convert.ToHexString(SHA256.HashData(file)).ToLowerInvariant()+":"+
                info.Volume.ToString("x8")+":"+info.IndexHigh.ToString("x8")+info.IndexLow.ToString("x8");
        }
        public static string InspectBinary(string command) { using(var file=LockBinary(command)) return Identity(file); }
        static IntPtr Manager(uint access) {
            var h=OpenSCManagerW(null,null,access); if(h==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error()); return h;
        }
        static Status QueryStatus(IntPtr service) {
            Check(QueryServiceStatusEx(service,0,out var status,(uint)Marshal.SizeOf<Status>(),out _)); return status;
        }
        static ScmRecord Record(IntPtr service,string name) {
            uint needed;
            if(QueryServiceConfigW(service,IntPtr.Zero,0,out needed) || Marshal.GetLastWin32Error()!=122 || needed==0 || needed>65536)
                throw new InvalidOperationException("Cannot size SCM configuration");
            var buffer=Marshal.AllocHGlobal((int)needed);
            try {
                Check(QueryServiceConfigW(service,buffer,needed,out needed));
                var config=Marshal.PtrToStructure<Config>(buffer);
                string scmImage=Marshal.PtrToStringUni(config.Binary);
                using(var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))
                using(var key=root.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+name,false)) {
                    if(key==null) throw new InvalidOperationException("SCM registry key missing");
                    var kind=key.GetValueKind("ImagePath");
                    if(kind!=RegistryValueKind.String && kind!=RegistryValueKind.ExpandString) throw new InvalidOperationException("Invalid ImagePath kind");
                    string raw=key.GetValue("ImagePath",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if(raw==null || !String.Equals(scmImage,raw,StringComparison.Ordinal)) throw new InvalidOperationException("SCM/registry ImagePath mismatch");
                    var status=QueryStatus(service);
                    return new ScmRecord { Name=name, RawImagePath=raw, CommandLineSha256=Hash(raw),
                        Account=Marshal.PtrToStringUni(config.Account), ServiceType=config.Type,StartType=config.Start,
                        State=status.State==1?"Stopped":status.State==4?"Running":"Pending:"+status.State };
                }
            } finally { Marshal.FreeHGlobal(buffer); }
        }
        public static ScmRecord Read(string name) {
            Name(name); var manager=Manager(CONNECT);
            try {
                var service=OpenServiceW(manager,name,QUERY_CONFIG|QUERY_STATUS);
                if(service==IntPtr.Zero) { int error=Marshal.GetLastWin32Error(); if(error==1060)return null; throw new Win32Exception(error); }
                try { return Record(service,name); } finally { CloseServiceHandle(service); }
            } finally { CloseServiceHandle(manager); }
        }
        static void Validate(ScmRecord record,string commandHash) {
            if(!String.Equals(record.CommandLineSha256,commandHash,StringComparison.OrdinalIgnoreCase) ||
                !String.Equals(record.Account,"LocalSystem",StringComparison.OrdinalIgnoreCase) || record.ServiceType!=16 || record.StartType!=3)
                throw new InvalidOperationException("SCM ownership mismatch");
        }
        public static ScmRecord Create(string name,string command,string commandHash,string identity) {
            Name(name);
            if(!String.Equals(Hash(command),commandHash,StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Command hash mismatch");
            using(var file=LockBinary(command)) {
                if(!String.Equals(Identity(file),identity,StringComparison.Ordinal)) throw new InvalidOperationException("Release binary changed");
                var manager=Manager(CONNECT|CREATE);
                try {
                    // CreateService refuses ERROR_SERVICE_EXISTS; never open/adopt/modify.
                    var service=CreateServiceW(manager,name,name,QUERY_CONFIG|QUERY_STATUS,16,3,1,command,null,IntPtr.Zero,null,"LocalSystem",null);
                    if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                    try { var record=Record(service,name); Validate(record,commandHash); return record; }
                    finally { CloseServiceHandle(service); }
                } finally { CloseServiceHandle(manager); }
            }
        }
        public static void Mutate(string name,string operation,string commandHash,string identity) {
            Name(name);
            uint right=operation=="Start"?START:operation=="Stop"?STOP:operation=="Delete"?DELETE:0;
            if(right==0) throw new InvalidOperationException("Invalid operation");
            var manager=Manager(CONNECT);
            try {
                var service=OpenServiceW(manager,name,QUERY_CONFIG|QUERY_STATUS|right);
                if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                try {
                    var record=Record(service,name); Validate(record,commandHash);
                    using(var file=LockBinary(record.RawImagePath)) {
                        if(!String.Equals(Identity(file),identity,StringComparison.Ordinal)) throw new InvalidOperationException("Owned binary changed");
                        // Recheck using the SAME service handle while the binary is locked.
                        record=Record(service,name); Validate(record,commandHash);
                        if(operation=="Delete") {
                            if(record.State!="Stopped") throw new InvalidOperationException("Stop owned service before delete");
                            Check(DeleteService(service)); return;
                        }
                        string goal=operation=="Start"?"Running":"Stopped";
                        if(record.State==goal) return;
                        if(operation=="Start") {
                            if(record.State!="Stopped") throw new InvalidOperationException("Service not stopped");
                            Check(StartServiceW(service,0,IntPtr.Zero));
                        } else {
                            if(record.State!="Running") throw new InvalidOperationException("Service not running");
                            Check(ControlService(service,1,out _));
                        }
                        var deadline=DateTime.UtcNow.AddSeconds(30);
                        while(DateTime.UtcNow<deadline) {
                            if(QueryStatus(service).State==(operation=="Start"?4u:1u))return;
                            Thread.Sleep(100);
                        }
                        throw new TimeoutException("SCM state transition not confirmed");
                    }
                } finally { CloseServiceHandle(service); }
            } finally { CloseServiceHandle(manager); }
        }
    }
}
'@
    } finally { $env:TEMP = $oldTemp; $env:TMP = $oldTmp }
}

function Invoke-KvpScmBackend {
    param([string]$Operation, [hashtable]$Parameters, [scriptblock]$Backend)
    if ($null -ne $Backend) { return & $Backend $Operation $Parameters }
    Initialize-KvpNativeScm
    switch ($Operation) {
        'Get' { [Kermaria.Install.NativeScm]::Read($Parameters.Name) }
        'InspectBinary' { [Kermaria.Install.NativeScm]::InspectBinary($Parameters.BinaryPath) }
        'Create' { [Kermaria.Install.NativeScm]::Create($Parameters.Name, $Parameters.BinaryPath, $Parameters.ExpectedCommandSha256, $Parameters.BinaryIdentity) }
        default { [Kermaria.Install.NativeScm]::Mutate($Parameters.Name, $Operation, $Parameters.ExpectedCommandSha256, $Parameters.BinaryIdentity) }
    }
}

function Get-KvpScmRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [scriptblock]$Backend)
    Assert-KvpServiceName $Name
    $record = Invoke-KvpScmBackend 'Get' @{ Name=$Name } $Backend
    if ($null -ne $record) {
        [pscustomobject]@{ name=$record.Name; commandLineSha256=$record.CommandLineSha256; account=$record.Account; state=$record.State }
    }
}

function Assert-KvpScmRecord {
    param($Record, [string]$Name, [string]$ExpectedCommandSha256)
    if ($null -eq $Record -or $Record.Name -cne $Name -or
        $Record.CommandLineSha256 -ine $ExpectedCommandSha256 -or $Record.Account -ine 'LocalSystem' -or
        $Record.ServiceType -ne 16 -or $Record.StartType -ne 3 -or
        (Get-KvpCommandHash $Record.RawImagePath) -ine $ExpectedCommandSha256) {
        throw 'SCM/registry ownership, account or Manual own-process configuration mismatch.'
    }
}

function New-KvpServerService {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$BinaryPath,
        [Parameter(Mandatory)][string]$ExpectedCommandSha256,
        [Parameter(Mandatory)][scriptblock]$Guard,
        [Parameter(Mandatory)][scriptblock]$Journal,
        [scriptblock]$Backend
    )
    Assert-KvpServiceName $Name
    Assert-KvpCommandHash $ExpectedCommandSha256
    Assert-KvpBinaryPath $BinaryPath
    if ((Get-KvpCommandHash $BinaryPath) -ine $ExpectedCommandSha256) { throw 'Command line SHA256 mismatch.' }
    if ($script:KvpScmUnconfirmed.ContainsKey($Name)) { throw 'Unconfirmed creation; external recovery required.' }
    if ($script:KvpScmOwned.ContainsKey($Name)) { throw 'Creation already recorded; no replacement or adoption.' }
    if ($null -ne (Invoke-KvpScmBackend 'Get' @{Name=$Name} $Backend)) { throw 'Existing service refused; no adoption.' }
    $identity = Invoke-KvpScmBackend 'InspectBinary' @{BinaryPath=$BinaryPath} $Backend
    if ($identity -isnot [string] -or $identity -cnotmatch '^[0-9a-f]{64}:[0-9a-f]{8}:[0-9a-f]{16}$') { throw 'Release binary identity unavailable.' }
    $metadata = @{ commandLineSha256=$ExpectedCommandSha256.ToLowerInvariant(); binaryIdentity=$identity }
    Invoke-KvpAcknowledgedCallback $Guard @('Create',$Name,$metadata.Clone()) 'Guard'
    Invoke-KvpAcknowledgedCallback $Journal @('create_intent',$Name,$metadata.Clone()) 'Journal'
    if ($null -ne (Invoke-KvpScmBackend 'Get' @{Name=$Name} $Backend)) { throw 'Service appeared after intent; creation refused.' }
    $script:KvpScmUnconfirmed[$Name] = $true
    $record = Invoke-KvpScmBackend 'Create' @{Name=$Name; BinaryPath=$BinaryPath; ExpectedCommandSha256=$ExpectedCommandSha256; BinaryIdentity=$identity} $Backend
    Assert-KvpScmRecord $record $Name $ExpectedCommandSha256
    if ($record.State -cne 'Stopped') { throw 'Created service is not stopped; manual recovery required.' }
    Invoke-KvpAcknowledgedCallback $Journal @('created',$Name,$metadata.Clone()) 'Journal'
    $script:KvpScmOwned[$Name] = @{ CommandSha=$ExpectedCommandSha256; BinaryIdentity=$identity; Backend=$Backend }
    $script:KvpScmUnconfirmed.Remove($Name)
    Get-KvpScmRecord -Name $Name -Backend $Backend
}

function Assert-KvpOwnedService {
    param([string]$Name, [string]$ExpectedCommandSha256, [scriptblock]$Backend,
        [bool]$TransactionCreatedJournalVerified = $false, [string]$ExpectedBinaryIdentity)
    if ($script:KvpScmUnconfirmed.ContainsKey($Name)) { throw 'Unconfirmed creation in this process; refuse adoption or automatic recovery.' }
    $proof = $script:KvpScmOwned[$Name]
    if ($null -eq $proof) {
        if (-not $TransactionCreatedJournalVerified -or
            $ExpectedBinaryIdentity -cnotmatch '^[0-9a-f]{64}:[0-9a-f]{8}:[0-9a-f]{16}$') {
            throw 'Verified persistent created record and its binary identity required for process resume.'
        }
        $proof = @{ CommandSha=$ExpectedCommandSha256; BinaryIdentity=$ExpectedBinaryIdentity; Backend=$Backend }
    } elseif ($ExpectedBinaryIdentity -and $ExpectedBinaryIdentity -cne $proof.BinaryIdentity) {
        throw 'Persistent binary identity differs from the acknowledged creation.'
    }
    if ($proof.CommandSha -ine $ExpectedCommandSha256 -or -not [object]::ReferenceEquals($proof.Backend,$Backend)) {
        throw 'Creation proof does not match this command/backend.'
    }
    $record = Invoke-KvpScmBackend 'Get' @{Name=$Name} $Backend
    Assert-KvpScmRecord $record $Name $ExpectedCommandSha256
    $identity = Invoke-KvpScmBackend 'InspectBinary' @{BinaryPath=$record.RawImagePath} $Backend
    if ($identity -cne $proof.BinaryIdentity) { throw 'Owned service executable identity changed.' }
    $script:KvpScmOwned[$Name] = $proof
    $record
}

function Invoke-KvpOwnedService {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$ExpectedCommandSha256,
        [Parameter(Mandatory)][ValidateSet('Start','Stop','Delete')][string]$Operation,
        [Parameter(Mandatory)][bool]$CreatedByTransaction,
        [Parameter(Mandatory)][scriptblock]$Guard,
        [Parameter(Mandatory)][scriptblock]$Journal,
        [bool]$TransactionCreatedJournalVerified = $false,
        [string]$ExpectedBinaryIdentity,
        [scriptblock]$Backend
    )
    Assert-KvpServiceName $Name
    Assert-KvpCommandHash $ExpectedCommandSha256
    $Operation = @{start='Start'; stop='Stop'; delete='Delete'}[$Operation.ToLowerInvariant()]
    if (-not $CreatedByTransaction) { throw 'Transaction creation proof required.' }
    $null = Assert-KvpOwnedService $Name $ExpectedCommandSha256 $Backend $TransactionCreatedJournalVerified $ExpectedBinaryIdentity
    $identity = $script:KvpScmOwned[$Name].BinaryIdentity
    $metadata = @{ commandLineSha256=$ExpectedCommandSha256.ToLowerInvariant(); binaryIdentity=$identity }
    Invoke-KvpAcknowledgedCallback $Guard @($Operation,$Name,$metadata.Clone()) 'Guard'
    $intent = $Operation.ToLowerInvariant() + '_intent'
    Invoke-KvpAcknowledgedCallback $Journal @($intent,$Name,$metadata.Clone()) 'Journal'
    $record = Assert-KvpOwnedService $Name $ExpectedCommandSha256 $Backend
    if ($Operation -ieq 'Delete' -and $record.State -cne 'Stopped') { throw 'Stop the owned service before deletion.' }
    $null = Invoke-KvpScmBackend $Operation @{Name=$Name; ExpectedCommandSha256=$ExpectedCommandSha256; BinaryIdentity=$identity} $Backend
    $after = Invoke-KvpScmBackend 'Get' @{Name=$Name} $Backend
    if ($Operation -ieq 'Delete') {
        if ($null -ne $after) { throw 'Deletion is pending or unconfirmed; no deleted event.' }
        Invoke-KvpAcknowledgedCallback $Journal @('deleted',$Name,$metadata.Clone()) 'Journal'
        $script:KvpScmOwned.Remove($Name)
    } else {
        Assert-KvpScmRecord $after $Name $ExpectedCommandSha256
        $goal = if ($Operation -ieq 'Start') { 'Running' } else { 'Stopped' }
        if ($after.State -cne $goal) { throw 'SCM transition not confirmed.' }
        $event = if ($Operation -ieq 'Start') { 'started' } else { 'stopped' }
        Invoke-KvpAcknowledgedCallback $Journal @($event,$Name,$metadata.Clone()) 'Journal'
        Get-KvpScmRecord -Name $Name -Backend $Backend
    }
}
