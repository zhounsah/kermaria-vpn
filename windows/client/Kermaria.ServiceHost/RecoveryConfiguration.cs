using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.ServiceProtocol;

// Fixed MSI action: no user-supplied service, executable, script, command or recovery action.
internal static class RecoveryConfiguration
{
    [StructLayout(LayoutKind.Sequential)] struct FailureActions {public uint Reset;public IntPtr Reboot,Command;public uint Count;public IntPtr Actions;}
    [StructLayout(LayoutKind.Sequential)] struct ActionEntry {public uint Type,Delay;}
    [StructLayout(LayoutKind.Sequential)] struct FailureFlag {[MarshalAs(UnmanagedType.Bool)]public bool NonCrash;}
    [StructLayout(LayoutKind.Sequential)] struct Config {public uint Type,Start,Error;public IntPtr Binary,Group;public uint Tag;public IntPtr Dependencies,Account,Display;}
    [StructLayout(LayoutKind.Sequential)] struct SidInfo {public uint SidType;}
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenSCManager(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll",EntryPoint="QueryServiceConfigW",ExactSpelling=true,SetLastError=true)]static extern bool QueryConfig(IntPtr service,IntPtr data,uint size,out uint needed);
    [DllImport("advapi32.dll",EntryPoint="ChangeServiceConfig2W",ExactSpelling=true,SetLastError=true)]static extern bool ChangeActions(IntPtr service,uint level,ref FailureActions value);
    [DllImport("advapi32.dll",EntryPoint="ChangeServiceConfig2W",ExactSpelling=true,SetLastError=true)]static extern bool ChangeFlag(IntPtr service,uint level,ref FailureFlag value);
    [DllImport("advapi32.dll",EntryPoint="QueryServiceConfig2W",ExactSpelling=true,SetLastError=true)]static extern bool QueryActions(IntPtr service,uint level,IntPtr value,uint size,out uint needed);
    [DllImport("advapi32.dll",EntryPoint="ChangeServiceConfig2W",ExactSpelling=true,SetLastError=true)]static extern bool ChangeSidType(IntPtr service,uint level,ref SidInfo value);
    [DllImport("advapi32.dll",EntryPoint="QueryServiceConfig2W",ExactSpelling=true,SetLastError=true)]static extern bool QuerySidType(IntPtr service,uint level,ref SidInfo value,uint size,out uint needed);
    [DllImport("advapi32.dll")]static extern bool CloseServiceHandle(IntPtr handle);
    internal static void Configure()
    {
        if(!OperatingSystem.IsWindows()||!WindowsIdentity.GetCurrent().IsSystem)throw new UnauthorizedAccessException("Configuration MSI réservée à SYSTEM");
        string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"Kermaria VPN","Client");
        string host=Path.Combine(root,"host","Kermaria.ServiceHost.exe");
        if(!string.Equals(Environment.ProcessPath,host,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Configurateur hors du produit installé");
        string Command(string name)=>name switch {
            ServiceNames.Supervisor=>$"\"{host}\" --role supervisor",ServiceNames.Policy=>$"\"{host}\" --role policy",ServiceNames.Tray=>$"\"{host}\" --role tray",
            ServiceNames.Tunnel=>$"\"{Path.Combine(root,"service","Kermaria.Agent.exe")}\" --service-tunnel",
            ServiceNames.Updater=>$"\"{Path.Combine(root,"updater","Kermaria.Update.Service.exe")}\" --service-updater",_=>throw new InvalidDataException()
        };
        IntPtr manager=OpenSCManager(null,null,1);if(manager==IntPtr.Zero)throw new Win32Exception();
        var handles=new List<(string Name,IntPtr Handle)>();
        try {
            foreach(string name in ServiceNames.All) {
                IntPtr service=OpenService(manager,name,1|2|0x10);if(service==IntPtr.Zero)throw new Win32Exception();handles.Add((name,service));
                _=QueryConfig(service,IntPtr.Zero,0,out uint size);if(size is <32 or >65536)throw new InvalidDataException("Configuration SCM absente");
                IntPtr data=Marshal.AllocHGlobal((int)size);
                try {
                    if(!QueryConfig(service,data,size,out _))throw new Win32Exception();var config=Marshal.PtrToStructure<Config>(data);
                    if(config.Type!=0x10||!string.Equals(Marshal.PtrToStringUni(config.Account),"LocalSystem",StringComparison.OrdinalIgnoreCase)||!string.Equals(Marshal.PtrToStringUni(config.Binary),Command(name),StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Service différent du contrat MSI");
                }finally{Marshal.FreeHGlobal(data);}
            }
            foreach(var item in handles) {
                IntPtr entries=Marshal.AllocHGlobal(24);
                try {
                    for(int i=0;i<3;i++)Marshal.StructureToPtr(new ActionEntry{Type=1,Delay=new uint[]{10000,30000,60000}[i]},IntPtr.Add(entries,i*8),false);
                    var actions=new FailureActions{Reset=86400,Count=3,Actions=entries};
                    if(!ChangeActions(item.Handle,2,ref actions))throw new Win32Exception();
                    var flag=new FailureFlag{NonCrash=true};if(!ChangeFlag(item.Handle,4,ref flag))throw new Win32Exception();
                    _=QueryActions(item.Handle,2,IntPtr.Zero,0,out uint size);if(size is <24 or >65536)throw new InvalidDataException("Récupération SCM illisible");
                    IntPtr data=Marshal.AllocHGlobal((int)size);
                    try {
                        if(!QueryActions(item.Handle,2,data,size,out _))throw new Win32Exception();var actual=Marshal.PtrToStructure<FailureActions>(data);
                        if(actual.Reset!=86400||actual.Count!=3)throw new InvalidDataException("Récupération SCM non confirmée");
                        for(int i=0;i<3;i++){var action=Marshal.PtrToStructure<ActionEntry>(IntPtr.Add(actual.Actions,i*8));if(action.Type!=1||action.Delay!=new uint[]{10000,30000,60000}[i])throw new InvalidDataException("Délais SCM non confirmés");}
                    }finally{Marshal.FreeHGlobal(data);}
                    EventLog.WriteEntry("Application",JsonSerializer.Serialize(new{event_name="kermaria_service_recovery_configured",service=item.Name,resetSeconds=86400,delaysMilliseconds=new[]{10000,30000,60000},nonCrashFailures=true}),EventLogEntryType.Information);
                    // Le pilote NDIS autorise chaque IOCTL par SeAccessCheck sur
                    // NT SERVICE\KermariaVpnTunnel. Sans SERVICE_SID_TYPE_UNRESTRICTED
                    // ce SID est absent du jeton et le plan L2 est refusé en bloc.
                    // La table MsiServiceConfig n'est pas fiable (WiX WIX1149) : la
                    // configuration est posée ici puis relue avant de réussir.
                    if(item.Name==ServiceNames.Tunnel) {
                        var requested=new SidInfo{SidType=1};
                        if(!ChangeSidType(item.Handle,5,ref requested))throw new Win32Exception();
                        var observed=new SidInfo();
                        if(!QuerySidType(item.Handle,5,ref observed,(uint)Marshal.SizeOf<SidInfo>(),out _))throw new Win32Exception();
                        if(observed.SidType!=1)throw new InvalidDataException("Type de SID de service non confirmé");
                        EventLog.WriteEntry("Application",JsonSerializer.Serialize(new{event_name="kermaria_service_sid_type_configured",service=item.Name,serviceSidType="unrestricted"}),EventLogEntryType.Information);
                    }
                }finally{Marshal.FreeHGlobal(entries);}
            }
        }finally{foreach(var item in handles)CloseServiceHandle(item.Handle);CloseServiceHandle(manager);}
    }
}
