using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NetworkAccess;
using Kermaria.NativeGateway.Transport;

namespace Kermaria.NativeGateway.Host;

public sealed record HostIkePrincipalEntry(string Organization,string Hub,string ClientId,Guid MachineId,string SubjectSid,string ClientCertificateSha256,string Domain,string MachineSamAccount,string SourceRecordId,DateTimeOffset ExpiresAt);
public sealed record HostIkePrincipalMap(string Schema,Guid ServerMachineId,HostIkePrincipalEntry[] Entries);
public sealed record HostL2tpPortPolicyFile(string Schema,Guid ServerMachineId,string DeviceType,string MediaName,string DeviceName);
public sealed record HostRoleOwnershipFile(string Schema,string Mode,Guid ServerMachineId,string Organization,string Hub,string OwnershipId,int MaxNativeLeases,string IkeDeviceName,string L2tpDeviceName);
/// <summary>Source locale privilégiée issue du registre d'enrôlement/AD parent ; aucune déduction du nom machine depuis un GUID/SID/IP.</summary>
internal sealed class PrivateIkePrincipalResolver(NativeGatewayRuntimeConfig config) : IIkeMachinePrincipalResolver
{
    public ExpectedIkeMachinePrincipal? ResolveExpectedIkeMachinePrincipal(NativeBackendContext context)
    {
        var map=Read<HostIkePrincipalMap>(Path.Combine(config.StateRoot,"ike-machine-principals.json"));
        if(map.Schema!="kermaria-native-host-ike-principals-v1"||map.ServerMachineId!=config.ServerMachineId||map.Entries.Length>256)throw new InvalidDataException("Source de principal IKE invalide.");
        var matches=map.Entries.Where(e=>e.Organization==context.Organization&&e.Hub==context.Hub&&e.ClientId==context.ClientId&&e.MachineId==context.MachineId&&e.SubjectSid==context.SubjectSid&&e.ClientCertificateSha256.Equals(context.ClientCertificateSha256,StringComparison.OrdinalIgnoreCase)).ToArray();
        if(matches.Length!=1)return null;var entry=matches[0];
        if(string.IsNullOrWhiteSpace(entry.Domain)||entry.Domain.Length>255||entry.Domain.Any(char.IsControl)||entry.MachineSamAccount is not{Length:>1 and <=256}||!entry.MachineSamAccount.EndsWith('$')||entry.MachineSamAccount.Any(char.IsControl)||entry.SourceRecordId is not{Length:>0 and <=128}||entry.SourceRecordId.Any(char.IsControl)||entry.ExpiresAt.Offset!=TimeSpan.Zero||entry.ExpiresAt<context.ExpiresAt)return null;
        return new(entry.Domain,entry.MachineSamAccount,entry.SourceRecordId,entry.ExpiresAt);
    }
    internal static T Read<T>(string path)
    {
        HostStateSecurity.PrivatePath(path,false);byte[]bytes=File.ReadAllBytes(path);
        return StrictJson.Read<T>(bytes);
    }
    internal static RrasL2tpNativePortPolicy ReadPortPolicy(NativeGatewayRuntimeConfig config)
    {
        var p=Read<HostL2tpPortPolicyFile>(Path.Combine(config.StateRoot,"l2tp-native-port-policy.json"));
        if(p.Schema!="kermaria-native-host-l2tp-port-v1"||p.ServerMachineId!=config.ServerMachineId||new[]{p.DeviceType,p.MediaName,p.DeviceName}.Any(x=>x is not{Length:>0 and <=128}||x.Any(char.IsControl)))throw new InvalidDataException("Marqueurs de port L2TP natifs absents/non vérifiés.");
        return new(p.DeviceType,p.MediaName,p.DeviceName);
    }
}

