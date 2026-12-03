using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;
internal sealed class ClientPolicyConflictException() : UnauthorizedAccessException("Le profil Always On diffère du profil machine imposé.");
internal sealed record ClientPresentationPolicy(bool AllowAdvanced = true, string? ForcedProfileId = null,
    bool AllowDisconnect = true, bool AllowProfileChanges = true)
{
    internal string? Refusal(L3ActiveControlRequest request)
    {
        if (!AllowDisconnect && (request.Operation is "Disconnect" or "SuspendManagedConnection" or "ConnectManagedOverrideProfile" or "CancelManagedOverride" ||
            request.Operation == "AssignManagedAdapter" && request.Assignment?.DisconnectBeforeApply == true))
            return "policy_disconnect_denied";
        if (ForcedProfileId is not null &&
            (request.Operation == "Connect" && !ActiveConnectionPolicy.ProfileIdEquals(request.ProfileId, ForcedProfileId) ||
             request.Operation is "ConnectDirectEthernet" or "ConnectManagedOverrideProfile" or "AssignManagedAdapter" or "SelectManagedTrafficMode" or "EnrollManagedMachine"))
            return "policy_profile_required";
        if (!AllowProfileChanges && request.Operation is "ReviewCommercialProfile" or "ImportCommercialProfile" or "ReviewDirectEthernetServer" or "ConnectDirectEthernet" or
            "EnrollManagedMachine" or "AssignManagedAdapter" or "SelectManagedTrafficMode" or "ConnectManagedOverrideProfile")
            return "policy_profile_changes_denied";
        if (!AllowAdvanced && request.Operation is "ReviewCommercialProfile" or "ImportCommercialProfile" or
            "ReviewDirectEthernetServer" or "ConnectDirectEthernet" or "EnrollManagedMachine" or "AssignManagedAdapter" or
            "SelectManagedTrafficMode" or "SuspendManagedConnection" or "ConnectManagedOverrideProfile" or "CancelManagedOverride")
            return "policy_advanced_denied";
        return null;
    }
}

internal sealed record ActiveConnectionPolicy(string Schema,string? StartupProfileId=null,bool Reconnect=true,int MaximumRetries=5,
    ClientPresentationPolicy? PresentationPolicy=null, bool AdvancedRequiresAdministrator=false)
{
    // Profile identifiers that are not GUIDs retain their original ordinal semantics.
    internal static bool ProfileIdEquals(string? left, string? right) =>
        left is not null && right is not null &&
        (string.Equals(left, right, StringComparison.Ordinal) ||
         Guid.TryParse(left, out var leftGuid) && Guid.TryParse(right, out var rightGuid) && leftGuid == rightGuid);
    internal ClientPresentationPolicy EffectivePresentationPolicy => PresentationPolicy ?? new();
    internal ClientPresentationPolicy ForCaller(bool administrator) => EffectivePresentationPolicy with
    { AllowAdvanced = EffectivePresentationPolicy.AllowAdvanced && (!AdvancedRequiresAdministrator || administrator) };
    internal static ActiveConnectionPolicy Parse(byte[] bytes)
    {
        using var doc=JsonDocument.Parse(bytes);PilotProfilesLab.ValidateUnique(doc.RootElement);
        var value=doc.Deserialize<ActiveConnectionPolicy>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow})??throw new InvalidDataException();
        var forced = value.EffectivePresentationPolicy.ForcedProfileId;
        if(value.Schema!="kermaria-service-runtime-v1"||(value.StartupProfileId is not null&&!L3ActiveProfiles.ValidId(value.StartupProfileId))||value.MaximumRetries is <0 or >10 ||
            (forced is not null && (!L3ActiveProfiles.ValidId(forced) || value.StartupProfileId is not null && !ProfileIdEquals(value.StartupProfileId, forced))))
            throw new InvalidDataException("Politique de démarrage inconnue");
        return value;
    }
    internal static ActiveConnectionPolicy Load()
    {
        string path=Path.Combine(L3ActiveProfiles.DirectoryPath,"service-runtime.json");
        FileStream stream;
        try { stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete); }
        catch (FileNotFoundException) { return new("kermaria-service-runtime-v1"); }
        catch (DirectoryNotFoundException) { return new("kermaria-service-runtime-v1"); }
        using (stream)
        {
            var f=new FileInfo(path);PilotProfilesLab.CheckDirectory(f.Directory!);PilotProfilesLab.CheckAcl(f.GetAccessControl());L3ServiceLab.RequireDacl(f.GetAccessControl());
            if((f.Attributes&FileAttributes.ReparsePoint)!=0||stream.Length is <=0 or >8192)throw new InvalidDataException("Politique de démarrage invalide");
            using var buffer = new MemoryStream();
            stream.CopyTo(buffer);
            if (buffer.Length > 8192) throw new InvalidDataException("Politique de démarrage invalide");
            return Parse(buffer.ToArray());
        }
    }
    internal static bool IsUnavailable(Exception error) => error is IOException or InvalidDataException or UnauthorizedAccessException or
        System.Security.SecurityException or JsonException or ArgumentException;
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
