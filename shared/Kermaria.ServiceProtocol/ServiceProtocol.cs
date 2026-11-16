using System.IO.Pipes;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.ServiceProtocol;

public static class ServiceNames
{
    public const string Supervisor="KermariaVpnClientService",Tunnel="KermariaVpnClientTunnel",Policy="KermariaVpnClientPolicy",Tray="KermariaVpnClientTrayManager",Updater="KermariaVpnClientUpdater";
    public const string ControlPipe="KermariaVpnClientControlV1",TunnelPipe="KermariaVpnClientTunnelV1",PolicyPipe="KermariaVpnClientPolicyV1",TrayPipe="KermariaVpnClientTrayV1";
    public static readonly string[] All=[Supervisor,Tunnel,Policy,Tray,Updater];
    public static bool Valid(string name)=>All.Contains(name,StringComparer.Ordinal);
}
public sealed record ServiceHealth(string Name,string ScmState,bool? IpcResponsive,string Detail);
public sealed record ClientServicesHealth(DateTimeOffset ObservedAt,ServiceHealth[] Services,string TunnelState,string DataPlaneState);
public sealed record PolicyDecision(bool Allowed,string? ProfileHash,string Reason,DateTimeOffset CheckedAt);
public sealed record RoleRequest(int Version,string Challenge,string Operation,string? ProfileId=null);
public sealed record RoleReply(int Version,string Role,string Status,PolicyDecision? Policy=null,int? RegisteredSessions=null);

public static class LocalServicePipe
{
    public const PipeAccessRights ClientRights=PipeAccessRights.ReadData|PipeAccessRights.WriteData|PipeAccessRights.ReadAttributes|PipeAccessRights.ReadExtendedAttributes|PipeAccessRights.ReadPermissions|PipeAccessRights.Synchronize;
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint pid);
    public static string ScmState(string service)
    {
        if(!ServiceNames.Valid(service))throw new ArgumentException("Service inconnu");
        using var query=new ManagementObjectSearcher($"SELECT State FROM Win32_Service WHERE Name='{service}'");using var rows=query.Get();
        var states=rows.Cast<ManagementObject>().Select(r=>(string)r["State"]).ToArray();
        return states.Length==0?"NotInstalled":states.Length==1?states[0]:"Unavailable";
    }
    public static void VerifyServer(NamedPipeClientStream pipe,string service)
    {
        if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out uint pid))throw new IOException("Identité du serveur IPC inconnue");
        RequireServiceProcess(pid,service);
    }
    public static bool ClientIsService(NamedPipeServerStream pipe,string service)
    {
        if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out uint pid))return false;
        try{RequireServiceProcess(pid,service);return true;}catch(IOException){return false;}
    }
    public static uint ClientProcess(NamedPipeServerStream pipe)=>GetNamedPipeClientProcessId(pipe.SafePipeHandle,out uint pid)?pid:throw new IOException("Identité du client IPC inconnue");
    static void RequireServiceProcess(uint pid,string service)
    {
        if(pid==0||!ServiceNames.Valid(service))throw new IOException("Service non autorisé");
        using var query=new ManagementObjectSearcher($"SELECT ProcessId,StartName,State FROM Win32_Service WHERE Name='{service}'");using var rows=query.Get();
        var matches=rows.Cast<ManagementObject>().ToArray();
        if(matches.Length!=1||Convert.ToUInt32(matches[0]["ProcessId"])!=pid||
            (string)matches[0]["State"]!="Running"||!string.Equals((string)matches[0]["StartName"],"LocalSystem",StringComparison.OrdinalIgnoreCase))throw new IOException("Identité du service IPC non fiable");
    }
    public static NamedPipeServerStream Create(string name,IEnumerable<string>? users=null)
    {
        var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),PipeAccessRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null),ClientRights,AccessControlType.Allow));
        foreach(var sid in users??[])acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid),ClientRights,AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.FirstPipeInstance,0,0,acl);
    }
    public static async Task<string> Read(Stream stream,CancellationToken stop,int maximum=131072)
    {
        byte[] bytes=new byte[maximum+1];
        for(int i=0;i<bytes.Length;i++) {
            if(await stream.ReadAsync(bytes.AsMemory(i,1),stop)!=1)throw new EndOfStreamException();
            if(bytes[i]==10)return new UTF8Encoding(false,true).GetString(bytes,0,i);
        }
        throw new InvalidDataException("Message IPC trop volumineux");
    }
    public static Task Write(Stream stream,string value,CancellationToken stop)=>stream.WriteAsync(Encoding.UTF8.GetBytes(value+"\n"),stop).AsTask();
    public static bool Challenge(string value)=>value.Length==64&&value.All(Uri.IsHexDigit);
    public static async Task<string> Exchange(string service,string name,Func<string,string> request,CancellationToken stop)
    {
        await using var pipe=new NamedPipeClientStream(".",name,ClientRights,PipeOptions.Asynchronous,TokenImpersonationLevel.Impersonation,HandleInheritability.None);
        await pipe.ConnectAsync(stop);VerifyServer(pipe,service);
        string challenge=await Read(pipe,stop,64);if(!Challenge(challenge))throw new InvalidDataException("Défi IPC invalide");
        await Write(pipe,request(challenge),stop);return await Read(pipe,stop);
    }
    public static async Task<RoleReply> Call(string service,string name,string operation,string? profile,CancellationToken stop)
    {
        string json=await Exchange(service,name,c=>JsonSerializer.Serialize(new RoleRequest(1,c,operation,profile)),stop);
        var response=JsonSerializer.Deserialize<RoleReply>(json)??throw new InvalidDataException("Réponse IPC absente");
        if(response.Version!=1||response.Role!=service)throw new InvalidDataException("Réponse IPC incohérente");return response;
    }
}
