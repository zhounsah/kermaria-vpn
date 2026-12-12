using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.NetworkAccess;

public sealed record ManagedNativeEnvelope(string Payload, string Signature);
public sealed record ManagedNativeCapabilities(string Schema, string Mode, string Organization, string ClientId,
    Guid MachineId, string SubjectSid, string ClientCertificateSha256, string Hub, string Origin,
    string[] Protocols, bool Ready, string State, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt);
public sealed record ManagedNativeStageRequest(string ClientId, string ProfileId, string Protocol, Guid MachineId,
    string[] DnsServers, Guid RequestId, Guid? LeaseId = null);
public sealed record ManagedNativeUserAuthorization(string Schema, string Mode, string Organization,
    string ClientId, string ProfileId, Guid MachineId, string SubjectSid, string ClientCertificateSha256,
    string Hub, string Protocol, string RequestSha256, Guid? LeaseId, long PolicyRevision, long Sequence,
    DateTimeOffset NotBefore, DateTimeOffset ExpiresAt);
public sealed record ManagedNativeOpenRequest(ManagedNativeStageRequest Request, ManagedNativeEnvelope UserAuthorization);
public sealed record ManagedNativeConfirmRequest(Guid LeaseId, string ClientIp, ManagedNativeEnvelope Stage);
public sealed record ManagedNativeLeaseRequest(Guid LeaseId, ManagedNativeEnvelope Lease,
    ManagedNativeStageRequest? UserRequest = null, ManagedNativeEnvelope? UserAuthorization = null);
public sealed record ManagedNativeStageReply(ManagedNativeEnvelope Stage, byte[] SecretMaterial);
// Signed expectations only. This does not attest EAP consumption, identity or transport.
public sealed record ManagedNativeSstpEap(uint TypeId, string Identity, string ConfigurationSha256)
{
    public override string ToString() => "ManagedNativeSstpEap [masquée]";
}
public sealed record ManagedNativeStage(string Schema, string Mode, Guid LeaseId, string Organization,
    string ClientId, string ProfileId, Guid MachineId, string SubjectSid, string ClientCertificateSha256,
    string Hub, string Protocol, long PolicyRevision, long Sequence, string Origin, string ServerName,
    string EndpointIp, ushort EndpointPort, string PeerIp, string ClientPool, string? AssignedClientIp,
    string ServerCertificateThumbprint, string[] AllowedPrefixes, string[] DnsServers,
    string? UserName, string? Domain, string? WireGuardPeerPublicKey, string SecretSha256,
    DateTimeOffset NotBefore, DateTimeOffset ExpiresAt)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ManagedNativeSstpEap? SstpEap { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OpenVpnServerCertificateSha256 { get; init; }
}
public sealed record ManagedNativeLease(string Schema, string Mode, Guid LeaseId, string Organization,
    string ClientId, string ProfileId, Guid MachineId, string SubjectSid, string ClientCertificateSha256,
    string Hub, string Protocol, string StageSha256, string ClientIp, string PeerIp,
    long PolicyRevision, long Sequence, string[] AllowedPrefixes, string[] DnsServers,
    DateTimeOffset NotBefore, DateTimeOffset ExpiresAt);

// Local SYSTEM-to-SYSTEM broker messages. These are never accepted as HTTP bodies.
public sealed record NativeBackendContext(Guid LeaseId, string Organization, string ClientId, string Hub,
    string Protocol, Guid MachineId, string SubjectSid, string ClientCertificateSha256,
    long PolicyRevision, string[] AllowedPrefixes, string[] DnsServers, DateTimeOffset ExpiresAt,
    string TransportClientIp);
public sealed record NativeBackendRequest(string Operation, Guid RequestId, Guid LeaseId,
    NativeBackendContext? Context = null, string? ClientIp = null, string? LocalIp = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? ExpectedProtocolRevision = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? EnabledProtocols = null);
public sealed record NativeBackendStage(string PeerIp, string ClientPool, string? AssignedClientIp,
    ushort EndpointPort, string ServerCertificateThumbprint, string? UserName, string? Domain,
    string? WireGuardPeerPublicKey, byte[] SecretMaterial)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OpenVpnServerCertificateSha256 { get; init; }
}
public sealed record NativeBackendReply(bool Success, string State, NativeBackendStage? Stage = null,
    string? ClientIp = null, string? PeerIp = null, ulong? InterfaceLuid = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] NativeProtocolSelection? ProtocolSelection = null);
public sealed record NativeProtocolSelection(long Revision, string[] Provisioned, string[] Enabled, bool CanChange,
    Guid ServerMachineId, string Organization, string Hub);
public sealed record NativeGatewayRuntimeConfig(string Schema, string Mode, Guid ServerMachineId,
    string Organization, string Hub, string ServerName, string PhysicalAddress, string PipeName,
    string StateRoot, ushort ControlPort, string ServerCertificateThumbprint,
    string RasPoolPrefix, string RasGatewayIp, string RasFirstClientIp, string RasLastClientIp,
    string WireGuardPoolPrefix, string WireGuardGatewayIp, string WireGuardFirstClientIp, string WireGuardLastClientIp,
    ushort WireGuardListenPort, string WireGuardLibraryPath, string WireGuardLibrarySha256,
    string WireGuardToolPath, string WireGuardToolSha256, string BorrowedNatName, string BorrowedNatPrefix,
    string[] ExistingReservations,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? EnabledProtocols = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? WindowsIpsecRegistrationSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? OpenVpnRegistrationSha256 = null);

public static class ManagedNativeContract
{
    public const string Mode = "PREPRODUCTION_CANDIDATE";
    public const string CapabilitiesSchema = "kermaria-managed-native-capabilities-v1";
    public const string StageSchema = "kermaria-managed-native-stage-v1";
    public const string LeaseSchema = "kermaria-managed-native-lease-v1";
    public const string UserAuthorizationSchema = "kermaria-managed-native-user-authorization-v1";
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 12 };
#if KVP_OPENVPN_CANDIDATE
    public static bool OpenVpnCandidateBuild => true;
#else
    public static bool OpenVpnCandidateBuild => false;
#endif
    public static bool Protocol(string? value) => value is "ikev2" or "l2tp_ipsec" or "wireguard" ||
        OpenVpnCandidateBuild && value == "openvpn";
    public static bool Id(string? value) => value is { Length: > 0 and <= 64 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    public static bool Hash(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    public static bool Sid(string? value) => value is { Length: > 12 and <= 184 } && value.StartsWith("S-1-5-21-", StringComparison.Ordinal) && value.Skip(9).All(c => char.IsAsciiDigit(c) || c == '-');
    public static string ProfileId(string baseId, string protocol)
    {
        if (!Id(baseId) || !Protocol(protocol)) throw new InvalidDataException("Profil natif gere invalide");
        return "native-" + Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(baseId + ":" + protocol)))[..24];
    }
    public static string Digest(ManagedNativeEnvelope envelope) => Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(envelope.Payload)));
    public static string RequestDigest(ManagedNativeStageRequest request) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(request, Json)));
    public static void Validate(ManagedNativeUserAuthorization user, DateTimeOffset now)
        => ValidateUser(user, now, candidate: null);

    // Narrow validation for a dormant SSTP candidate; Protocol() and availability remain closed.
    public static void ValidateSstpUserCandidate(ManagedNativeUserAuthorization user, DateTimeOffset now)
        => ValidateUser(user, now, "sstp");

    public static void ValidateOpenVpnUserCandidate(ManagedNativeUserAuthorization user, DateTimeOffset now)
        => ValidateUser(user, now, "openvpn");

    private static void ValidateUser(ManagedNativeUserAuthorization user, DateTimeOffset now, string? candidate)
    {
        Lifetime(user.NotBefore, user.ExpiresAt, now, TimeSpan.FromSeconds(90));
        if (user.Schema != UserAuthorizationSchema || user.Mode != Mode || !Id(user.Organization) || !Id(user.ClientId) ||
            !Id(user.ProfileId) || user.MachineId == Guid.Empty || !Sid(user.SubjectSid) || !Hash(user.ClientCertificateSha256) ||
            !Id(user.Hub) || !(candidate is null ? Protocol(user.Protocol) : user.Protocol == candidate) || !Hash(user.RequestSha256) || user.LeaseId == Guid.Empty || user.PolicyRevision <= 0 || user.Sequence <= 0)
            throw new InvalidDataException("Preautorisation Kerberos native invalide");
    }

    public static ManagedNativeEnvelope Sign<T>(T value, ECDsa key)
    {
        CheckKey(key);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, Json);
        if (bytes.Length > 32768) throw new InvalidDataException("Document natif gere trop grand");
        return new(Convert.ToBase64String(bytes), Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
    }
    public static T Verify<T>(ManagedNativeEnvelope envelope, string spki)
    {
        if (envelope.Payload is not { Length: > 0 and <= 65536 } || envelope.Signature is not { Length: > 0 and <= 128 } || spki is not { Length: > 0 and <= 2048 })
            throw new InvalidDataException("Enveloppe native geree invalide");
        byte[] bytes = Convert.FromBase64String(envelope.Payload), signature = Convert.FromBase64String(envelope.Signature);
        using var key = ECDsa.Create(); byte[] publicKey = Convert.FromBase64String(spki);
        key.ImportSubjectPublicKeyInfo(publicKey, out int used); CheckKey(key);
        if (used != publicKey.Length || bytes.Length > 32768 || signature.Length != 64 || !key.VerifyData(bytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new CryptographicException("Signature native geree refusee");
        return Read<T>(bytes);
    }
    public static T Read<T>(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is <= 0 or > 131072) throw new InvalidDataException("Message natif gere trop grand");
        using var doc = JsonDocument.Parse(bytes.ToArray()); NoDuplicates(doc.RootElement);
        return doc.Deserialize<T>(Json) ?? throw new InvalidDataException("Document natif gere absent");
    }
    public static void Lifetime(DateTimeOffset before, DateTimeOffset expiry, DateTimeOffset now, TimeSpan maximum)
    {
        if (before.Offset != TimeSpan.Zero || expiry.Offset != TimeSpan.Zero || before >= expiry || expiry - before > maximum || now < before || now >= expiry)
            throw new InvalidDataException("Droit natif gere expire ou incoherent");
    }
    public static void Validate(ManagedNativeStage stage, DateTimeOffset now)
        => ValidateStage(stage, now, candidate: null);

    // Does not verify a signature and does not authorize or enable a tunnel.
    public static void ValidateSstpStageCandidate(ManagedNativeStage stage, DateTimeOffset now)
        => ValidateStage(stage, now, "sstp");

    public static void ValidateOpenVpnStageCandidate(ManagedNativeStage stage, DateTimeOffset now)
        => ValidateStage(stage, now, "openvpn");

    private static void ValidateStage(ManagedNativeStage stage, DateTimeOffset now, string? candidate)
    {
        Lifetime(stage.NotBefore, stage.ExpiresAt, now, TimeSpan.FromMinutes(3));
        if (stage.Schema != StageSchema || stage.Mode != Mode || stage.LeaseId == Guid.Empty || stage.MachineId == Guid.Empty ||
            !Id(stage.Organization) || !Id(stage.ClientId) || !Id(stage.ProfileId) || !Id(stage.Hub) || !Sid(stage.SubjectSid) ||
            !Hash(stage.ClientCertificateSha256) || !(candidate is null ? Protocol(stage.Protocol) : stage.Protocol == candidate) || stage.PolicyRevision <= 0 || stage.Sequence <= 0 ||
            stage.EndpointPort == 0 || !Hash(stage.SecretSha256) || stage.ServerCertificateThumbprint is not { Length: 40 } || !stage.ServerCertificateThumbprint.All(Uri.IsHexDigit) ||
            Uri.CheckHostName(stage.ServerName) != UriHostNameType.Dns)
            throw new InvalidDataException("Plan natif gere incoherent");
        _ = Origin(stage.Origin, stage.ServerName); _ = Address(stage.EndpointIp);
        var pool = NetworkGrantVerifier.Prefix(stage.ClientPool); _ = Address(stage.PeerIp);
        if (!pool.Contains(IPAddress.Parse(stage.PeerIp)) || stage.AssignedClientIp is not null && !pool.Contains(IPAddress.Parse(stage.AssignedClientIp)))
            throw new InvalidDataException("Adresses natives hors pool du hub");
        Rights(stage.AllowedPrefixes, stage.DnsServers, stage.ClientPool);
        if (candidate == "sstp")
        {
            var eap = stage.SstpEap;
            if (eap is null || eap.TypeId is 0 or > byte.MaxValue || !Hash(eap.ConfigurationSha256) ||
                eap.Identity is not { Length: > 0 and <= 256 } || eap.Identity.Any(c => char.IsControl(c) || char.IsSurrogate(c)) ||
                stage.UserName is not null || stage.Domain is not null || stage.WireGuardPeerPublicKey is not null)
                throw new InvalidDataException("Attentes EAP SSTP invalides");
        }
        else if (stage.SstpEap is not null) throw new InvalidDataException("Attentes SSTP hors protocole");
        if (candidate == "openvpn")
        {
            if (stage.OpenVpnServerCertificateSha256 is not { } pin || !Hash(pin) ||
                stage.AssignedClientIp is null || stage.AssignedClientIp == stage.PeerIp ||
                stage.UserName is not null || stage.Domain is not null || stage.WireGuardPeerPublicKey is not null)
                throw new InvalidDataException("Identite serveur ou adresse de stage OpenVPN absente.");
            _ = Address(stage.AssignedClientIp);
        }
        else if (stage.OpenVpnServerCertificateSha256 is not null)
            throw new InvalidDataException("Identite serveur OpenVPN hors protocole.");
        if (stage.Protocol == "wireguard")
        {
            if (stage.UserName is not null || stage.Domain is not null || stage.AssignedClientIp is null || stage.WireGuardPeerPublicKey is null ||
                Convert.FromBase64String(stage.WireGuardPeerPublicKey).Length != 32) throw new InvalidDataException("Identite WireGuard geree invalide");
        }
        else if (stage.Protocol == "l2tp_ipsec" && (stage.UserName is not { Length: > 0 and <= 256 } || stage.UserName.Any(char.IsControl)))
            throw new InvalidDataException("Identite technique L2TP absente");
    }
    public static void Validate(ManagedNativeLease lease, DateTimeOffset now) => ValidateLease(lease, now, false);

    public static void ValidateOpenVpnLeaseCandidate(ManagedNativeLease lease, DateTimeOffset now) => ValidateLease(lease, now, true);

    private static void ValidateLease(ManagedNativeLease lease, DateTimeOffset now, bool openVpnCandidate)
    {
        Lifetime(lease.NotBefore, lease.ExpiresAt, now, TimeSpan.FromMinutes(3));
        if (lease.Schema != LeaseSchema || lease.Mode != Mode || lease.LeaseId == Guid.Empty || lease.MachineId == Guid.Empty ||
            !Id(lease.Organization) || !Id(lease.ClientId) || !Id(lease.ProfileId) || !Id(lease.Hub) || !Sid(lease.SubjectSid) ||
            !Hash(lease.ClientCertificateSha256) || !Hash(lease.StageSha256) || !(openVpnCandidate ? lease.Protocol == "openvpn" : Protocol(lease.Protocol)) || lease.PolicyRevision <= 0 || lease.Sequence <= 0)
            throw new InvalidDataException("Bail natif gere incoherent");
        _ = Address(lease.ClientIp); _ = Address(lease.PeerIp);
        if (lease.ClientIp == lease.PeerIp) throw new InvalidDataException("Adresses natives identiques");
        Rights(lease.AllowedPrefixes, lease.DnsServers, null);
    }
    public static Uri Origin(string value, string serverName)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.UserInfo.Length != 0 || uri.Query.Length != 0 ||
            uri.Fragment.Length != 0 || uri.AbsolutePath != "/" || !uri.IdnHost.Equals(serverName, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Origine native geree invalide");
        return uri;
    }
    public static IPAddress Address(string value)
    {
        if (!IPAddress.TryParse(value, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || ip.ToString() != value || IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any))
            throw new InvalidDataException("Adresse native geree invalide");
        return ip;
    }
    // The managed client applies DNS after native confirmation. A resolver must
    // already be reachable under the same signed prefixes as the data traffic.
    public static void ValidateBackendRights(NativeBackendContext context, string clientPool) =>
        Rights(context.AllowedPrefixes, context.DnsServers, clientPool);

    private static void Rights(string[] prefixes, string[] dns, string? pool)
    {
        if (prefixes is not { Length: > 0 and <= 128 } || prefixes.Distinct(StringComparer.Ordinal).Count() != prefixes.Length || dns is null || dns.Length > 8 || dns.Distinct(StringComparer.Ordinal).Count() != dns.Length)
            throw new InvalidDataException("Droits natifs geres invalides");
        var networks = prefixes.Select(NetworkGrantVerifier.Prefix).ToArray();
        foreach (string server in dns) if (!networks.Any(n => n.Contains(Address(server)))) throw new InvalidDataException("DNS hors droits natifs");
        if (pool is not null)
        {
            var native = NetworkGrantVerifier.Prefix(pool);
            if (networks.Any(n => n.Contains(native.BaseAddress) || native.Contains(n.BaseAddress))) throw new InvalidDataException("Reseau autorise recouvrant le pool natif");
        }
    }
    private static void CheckKey(ECDsa key)
    {
        if (key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new CryptographicException("Cle native P-256 requise");
    }
    private static void NoDuplicates(JsonElement item)
    {
        if (item.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in item.EnumerateObject()) { if (!names.Add(p.Name)) throw new InvalidDataException("Champ natif duplique"); NoDuplicates(p.Value); }
        }
        else if (item.ValueKind == JsonValueKind.Array) foreach (var x in item.EnumerateArray()) NoDuplicates(x);
    }
}
