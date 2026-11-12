using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Agent;

internal sealed record Policy(string Mode, string GuestUuid, string Organization, string Hub, ulong Revision,
    string ClientMac, string PeerMac, uint Port, ushort Vlan, string PeerIp, string ClientIp,
    string ClientSha256, long ExpiresAtUnixSeconds)
{
    internal const string ControllerHash = "0C8BACC480A5A45C9DBCF52F6335456BEB4947038C45BA7EC9900BCEDA99D37B";
    internal const string ClientHash = "F2BBBD5B73E5D6CE53411AC313B0F373FD34187BC91B0D94B19CE5F76668DCD0";
    internal const string RootHash = "FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319";
    internal static Policy Load(string file, string signature, X509Certificate2 signer)
    {
        byte[] bytes = ReadBounded(file, 8192), sig = ReadBounded(signature, 1024);
        using RSA? rsa = signer.GetRSAPublicKey(); using ECDsa? ec = signer.GetECDsaPublicKey();
        bool valid = rsa is not null ? rsa.VerifyData(bytes, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) :
            ec is not null && ec.VerifyData(bytes, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        if (!valid) throw new AuthenticationException("Signature de politique refusée");
        return Parse(bytes);
    }
    internal static byte[] ReadBounded(string path, int maximum)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length <= 0 || stream.Length > maximum) throw new InvalidDataException("Taille de fichier invalide");
        byte[] bytes = new byte[checked((int)stream.Length)]; stream.ReadExactly(bytes); return bytes;
    }
    internal static Policy Parse(byte[] bytes)
    {
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 2 });
        if (json.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Objet requis");
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in json.RootElement.EnumerateObject()) if (!keys.Add(property.Name)) throw new InvalidDataException("Champ dupliqué");
        var policy = json.Deserialize<Policy>(new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true }) ?? throw new InvalidDataException();
        policy.Validate(); return policy;
    }
    internal void Validate()
    {
        static bool Id(string? s) => s is { Length: > 0 and <= 64 } && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Mode != "LAB_ONLY" || GuestUuid != "28A326A2-2BB1-4480-899E-71825C2B9405" || !Id(Organization) || !Id(Hub) ||
            Revision != 1 || ClientMac != "028800000002" || PeerMac != "028800000001" || Port != 801 || Vlan != 88 ||
            PeerIp != "10.254.88.1" || ClientIp != "10.254.88.2" || ClientSha256 != ClientHash ||
            ExpiresAtUnixSeconds <= now + 2 || ExpiresAtUnixSeconds > now + 3600)
            throw new AuthenticationException("Politique hors périmètre ou expirée");
        _ = new IpOverEthernetAdapter(Convert.FromHexString(PeerMac), Convert.FromHexString(ClientMac), System.Net.IPAddress.Parse(PeerIp), System.Net.IPAddress.Parse(ClientIp));
    }
    internal static X509Certificate2 Find(StoreName storeName, string hash, bool privateKey)
    {
        using var store = new X509Store(storeName, StoreLocation.LocalMachine); store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Cast<X509Certificate2>().Where(c => Convert.ToHexString(SHA256.HashData(c.RawData)) == hash).ToArray();
        if (found.Length != 1 || (privateKey && !found[0].HasPrivateKey)) throw new AuthenticationException("Certificat absent, ambigu ou clé inaccessible");
        return found[0];
    }
}
