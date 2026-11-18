using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;
internal sealed record ActiveConnectionPolicy(string Schema,string? StartupProfileId=null,bool Reconnect=true,int MaximumRetries=5)
{
    internal static ActiveConnectionPolicy Load()
    {
        string path=Path.Combine(L3ActiveProfiles.DirectoryPath,"service-runtime.json");
        if(!File.Exists(path))return new("kermaria-service-runtime-v1");
        var f=new FileInfo(path);PilotProfilesLab.CheckDirectory(f.Directory!);PilotProfilesLab.CheckAcl(f.GetAccessControl());L3ServiceLab.RequireDacl(f.GetAccessControl());
        if((f.Attributes&FileAttributes.ReparsePoint)!=0||f.Length is <=0 or >8192)throw new InvalidDataException("Politique de démarrage invalide");
        using var doc=JsonDocument.Parse(File.ReadAllBytes(path));PilotProfilesLab.ValidateUnique(doc.RootElement);
        var value=doc.Deserialize<ActiveConnectionPolicy>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow})??throw new InvalidDataException();
        if(value.Schema!="kermaria-service-runtime-v1"||(value.StartupProfileId is not null&&!L3ActiveProfiles.ValidId(value.StartupProfileId))||value.MaximumRetries is <0 or >10)throw new InvalidDataException("Politique de démarrage inconnue");return value;
    }
    internal static bool Retryable(Exception error)=>error switch {
        InvalidDataException or UnauthorizedAccessException or System.Security.Authentication.AuthenticationException=>false,
        HttpRequestException h=>h.StatusCode is null or System.Net.HttpStatusCode.ServiceUnavailable or System.Net.HttpStatusCode.BadGateway or System.Net.HttpStatusCode.GatewayTimeout,
        IOException or SocketException or TimeoutException or OperationCanceledException=>true,
        _=>false
    };
    internal static TimeSpan RetryDelay(int attempt)=>TimeSpan.FromSeconds(Math.Min(60,5*Math.Pow(2,Math.Clamp(attempt,0,4))));
}
internal static class ActiveTransportBinding
{
    internal static IPAddress Resolve(L3ActiveProfile profile,IPAddress remote, int? port = null)
    {
        using var socket=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);
        socket.Connect(new IPEndPoint(remote,port ?? profile.TransportRemotePort)); // Selects a route; sends no packet.
        var address=((IPEndPoint)socket.LocalEndPoint!).Address;
        if(!IsAssigned(address,profile.AdapterName)||(!profile.EthernetDhcp &&
            (address.Equals(IPAddress.Parse(profile.LocalIp))||address.Equals(IPAddress.Parse(profile.PeerIp)))))throw new InvalidDataException("Liaison physique du transport non vérifiée");
        return address;
    }
    internal static bool IsAssigned(IPAddress address,string vpnAdapter)=>NetworkInterface.GetAllNetworkInterfaces().Any(n=>n.OperationalStatus==OperationalStatus.Up&&!string.Equals(n.Name,vpnAdapter,StringComparison.OrdinalIgnoreCase)&&n.GetIPProperties().UnicastAddresses.Any(a=>a.Address.Equals(address)));
}
