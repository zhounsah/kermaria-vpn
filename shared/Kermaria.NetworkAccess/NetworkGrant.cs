using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.NetworkAccess;

public sealed record SignedNetworkGrant(string Payload, string Signature);
public sealed record NetworkGrant(string Schema, string Organization, string ClientId, string ClientCertificateSha256,
    string GatewayCertificateSha256, long ConfigurationRevision, long GrantSequence, DateTimeOffset NotBefore,
    DateTimeOffset ExpiresAt, string ClientIp, string GatewayIp, string ClientMac, string GatewayMac, string Hub,
    uint ClientPort, uint GatewayPort, ushort Vlan, string[] AllowedPrefixes,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool AllowInternetEgress = false);

public static class NetworkGrantVerifier
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters=true, MaxDepth=5 };
    public static NetworkGrant Verify(SignedNetworkGrant envelope, string spkiBase64, string clientId, string certificateSha256, DateTimeOffset now)
    {
        if (envelope.Payload is null || envelope.Payload.Length > 131072 || envelope.Signature is null || envelope.Signature.Length > 128)
            throw new InvalidDataException("Enveloppe réseau invalide");
        byte[] body=Convert.FromBase64String(envelope.Payload), signature=Convert.FromBase64String(envelope.Signature), spki=Convert.FromBase64String(spkiBase64);
        if (body.Length is 0 or > 65536 || signature.Length != 64 || spki.Length is 0 or > 1024) throw new InvalidDataException("Tailles réseau invalides");
        using var key=ECDsa.Create(); key.ImportSubjectPublicKeyInfo(spki,out int read);
        if(read != spki.Length || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            !key.VerifyData(body,signature,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new CryptographicException("Signature réseau refusée");
        using var document=JsonDocument.Parse(body); NoDuplicates(document.RootElement);
        var grant=document.Deserialize<NetworkGrant>(Json) ?? throw new InvalidDataException("Droit réseau absent");
        Validate(grant,now);
        if(grant.ClientId != clientId || !string.Equals(grant.ClientCertificateSha256,certificateSha256,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Droit lié à un autre client");
        return grant;
    }
    public static SignedNetworkGrant Sign(NetworkGrant grant, ECDsa key, DateTimeOffset now)
    {
        Validate(grant,now);
        if(key.KeySize!=256 || key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7") throw new CryptographicException("Clé réseau P-256 requise");
        byte[] body=JsonSerializer.SerializeToUtf8Bytes(grant,Json);
        return new(Convert.ToBase64String(body),Convert.ToBase64String(key.SignData(body,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
    }
    public static void Validate(NetworkGrant grant, DateTimeOffset now)
    {
        CheckLifetime(grant, now);
        if(grant.Schema!="kermaria-vpn-network-grant-v1" || !Id(grant.Organization) || !Id(grant.ClientId) || !Id(grant.Hub) ||
            !Hash(grant.ClientCertificateSha256) || !Hash(grant.GatewayCertificateSha256) ||
            string.Equals(grant.ClientCertificateSha256,grant.GatewayCertificateSha256,StringComparison.OrdinalIgnoreCase) ||
            grant.ConfigurationRevision<=0 || grant.GrantSequence<=0 ||
            grant.ClientPort==0 || grant.GatewayPort==0 || grant.ClientPort==grant.GatewayPort || grant.Vlan is <1 or >4094)
            throw new InvalidDataException("Droit réseau incohérent ou expiré");
        var a=PrivateAddress(grant.ClientIp); var b=PrivateAddress(grant.GatewayIp);
        var aa=a.GetAddressBytes(); var bb=b.GetAddressBytes();
        if(!aa.AsSpan(0,3).SequenceEqual(bb.AsSpan(0,3)) || (aa[3]&0xfc)!=(bb[3]&0xfc) ||
            (aa[3]&3) is 0 or 3 || (bb[3]&3) is 0 or 3 || a.Equals(b)) throw new InvalidDataException("Paire réseau /30 invalide");
        if(Mac(grant.ClientMac).AsSpan().SequenceEqual(Mac(grant.GatewayMac))) throw new InvalidDataException("MAC identiques");
        if(grant.AllowedPrefixes is null || grant.AllowedPrefixes.Length is <1 or >128 ||
            grant.AllowedPrefixes.Distinct(StringComparer.Ordinal).Count()!=grant.AllowedPrefixes.Length) throw new InvalidDataException("Préfixes réseau absents ou dupliqués");
        var prefixes=grant.AllowedPrefixes.Select(Prefix).ToArray();
        for(int i=0;i<prefixes.Length;i++) {
            if(prefixes[i].Contains(a)||prefixes[i].Contains(b)) throw new InvalidDataException("Préfixe recouvrant le tunnel");
            for(int j=0;j<i;j++) if(prefixes[i].Contains(prefixes[j].BaseAddress)||prefixes[j].Contains(prefixes[i].BaseAddress))
                throw new InvalidDataException("Préfixes réseau superposés");
        }
    }
    // Le droit doit avoir passé Verify/Validate avant publication. Ce contrôle reste
    // nécessaire à chaque E/S, sans reparser sa structure et ses préfixes immuables.
    public static void CheckLifetime(NetworkGrant grant, DateTimeOffset now)
    {
        if (grant.NotBefore >= grant.ExpiresAt || grant.ExpiresAt - grant.NotBefore > TimeSpan.FromMinutes(15) ||
            now < grant.NotBefore || now >= grant.ExpiresAt)
            throw new InvalidDataException("Droit réseau incohérent ou expiré");
    }
    public static NetworkGrant RestrictVerifiedPrefixes(NetworkGrant grant, IReadOnlyList<string> requestedPrefixes)
    {
        if (requestedPrefixes.Count > 128 || requestedPrefixes.Distinct(StringComparer.Ordinal).Count() != requestedPrefixes.Count)
            throw new InvalidDataException("Préfixes demandés invalides ou dupliqués.");

        var approved = grant.AllowedPrefixes.Select(Prefix).ToArray();
        foreach (var requested in requestedPrefixes.Select(Prefix))
            if (!approved.Any(prefix => prefix.PrefixLength <= requested.PrefixLength && prefix.Contains(requested.BaseAddress)))
                throw new System.Security.Authentication.AuthenticationException("Route administrée absente des droits réseau signés.");

        return grant with { AllowedPrefixes = [.. requestedPrefixes] };
    }

    public static NetworkGrant SelectInternetEgress(NetworkGrant verified, bool requested)
    {
        if (requested && !verified.AllowInternetEgress)
            throw new System.Security.Authentication.AuthenticationException("La sortie Internet n’est pas autorisée par le droit signé.");
        return verified with { AllowInternetEgress = requested };
    }

    public static bool Allows(NetworkGrant grant, IPAddress address) =>
        grant.AllowedPrefixes.Any(p => Prefix(p).Contains(address)) ||
        grant.AllowInternetEgress && InternetIpv4.Allows(address);
    public static IPAddress[] ValidateDnsServers(NetworkGrant grant, IReadOnlyList<string>? servers)
    {
        if(servers is null)return [];
        if(servers.Count>8)throw new InvalidDataException("Trop de serveurs DNS");
        var result = servers.Select(value => IPAddress.TryParse(value, out var address) &&
            address.AddressFamily == AddressFamily.InterNetwork && address.ToString() == value
            ? address : throw new InvalidDataException("DNS IPv4 canonique requis.")).ToArray();
        if(result.Distinct().Count()!=result.Length||result.Any(ip=>!Allows(grant,ip)))
            throw new InvalidDataException("Serveur DNS absent des réseaux autorisés ou dupliqué");
        return result;
    }
    public static IPNetwork Prefix(string value)
    {
        if(!IPNetwork.TryParse(value,out var network) || network.BaseAddress.AddressFamily!=AddressFamily.InterNetwork || network.PrefixLength is <8 or >32 ||
            network.ToString()!=value || !Private(network.BaseAddress)) throw new InvalidDataException("Préfixe privé canonique requis");
        var bytes=network.BaseAddress.GetAddressBytes();
        int minimum=bytes[0]==10?8:bytes[0]==172?12:16;
        if(network.PrefixLength<minimum)throw new InvalidDataException("Le préfixe déborde des adresses privées");
        return network;
    }
    public static byte[] Mac(string value)
    {
        if(value is not {Length:12} || !value.All(Uri.IsHexDigit)) throw new InvalidDataException("MAC invalide");
        var bytes=Convert.FromHexString(value); if((bytes[0]&1)!=0 || bytes.All(b=>b==0)) throw new InvalidDataException("MAC unicast non nulle requise"); return bytes;
    }
    private static IPAddress PrivateAddress(string value)
    {
        if(!IPAddress.TryParse(value,out var ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=value||!Private(ip)) throw new InvalidDataException("IPv4 privée requise");return ip;
    }
    private static bool Private(IPAddress ip) { var b=ip.GetAddressBytes();return b.Length==4&&(b[0]==10||b[0]==172&&b[1] is >=16 and <=31||b[0]==192&&b[1]==168); }
    private static bool Hash(string value)=>value is {Length:64}&&value.All(Uri.IsHexDigit);
    private static bool Id(string value)=>value is {Length:>0 and <=64}&&value.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_');
    private static void NoDuplicates(JsonElement value)
    {
        if(value.ValueKind==JsonValueKind.Object) {var names=new HashSet<string>(StringComparer.Ordinal);foreach(var item in value.EnumerateObject()){if(!names.Add(item.Name))throw new InvalidDataException("Champ dupliqué");NoDuplicates(item.Value);}}
        else if(value.ValueKind==JsonValueKind.Array)foreach(var item in value.EnumerateArray())NoDuplicates(item);
    }
}
