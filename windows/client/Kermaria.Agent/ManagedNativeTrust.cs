using System.Diagnostics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NetworkAccess;
using Kermaria.NativeVpn;

namespace Kermaria.Agent;

internal sealed record ManagedNativeSettings(string ClientId, string PublicKey);
internal static class ManagedNativeTrust
{
    internal static ManagedNativeSettings Load(L3ActiveProfile profile)
    {
        if (profile.DeploymentScope != ManagedNativeContract.Mode || profile.WindowsAuthenticationEndpoint is null)
            throw new AuthenticationException("Profil candidat Kerberos requis");
        string path = L3ActiveProfiles.UpdateTrustPath;
        return ReadProvisionedMetadata(profile, NativeClientProfiles.ReadProtected(path, 65536));
    }

    internal static ManagedNativeSettings ReadProvisionedMetadata(L3ActiveProfile profile, ReadOnlyMemory<byte> bytes)
    {
        using var doc = JsonDocument.Parse(bytes);
        if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Métadonnées gérées invalides.");
        PilotProfilesLab.ValidateUnique(doc.RootElement);
        string Value(string name) => doc.RootElement.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.String &&
            field.GetString() is { } value && !string.IsNullOrWhiteSpace(value)
                ? value : throw new InvalidDataException($"Paramètre géré absent ou invalide: {name}.");
        if (Value("deploymentScope") != profile.DeploymentScope || !Value("clientCertificateSha256").Equals(profile.ClientSha256, StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException("Identités updater et VPN divergentes");
        string id = Value("clientId"), key = Value("metadataPublicKey");
        if (!ManagedNativeContract.Id(id)) throw new InvalidDataException("Identifiant client invalide");
        _ = KerberosOrigin(profile, id);
        using var verifier = ECDsa.Create();
        byte[] spki = Convert.FromBase64String(key); verifier.ImportSubjectPublicKeyInfo(spki, out int used);
        if (used != spki.Length || verifier.KeySize != 256 || verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new AuthenticationException("Clé de métadonnées P-256 requise");
        return new(id, key);
    }
    internal static Uri KerberosOrigin(L3ActiveProfile profile, string clientId)
    {
        if (!Uri.TryCreate(profile.WindowsAuthenticationEndpoint, UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.Port <= 0 ||
            !uri.IdnHost.Equals(profile.ServerName, StringComparison.OrdinalIgnoreCase) || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 ||
            uri.AbsolutePath != "/api/v1/client/windows-network-grant" || uri.Query != "?clientId=" + Uri.EscapeDataString(clientId))
            throw new InvalidDataException("Origine Kerberos gérée invalide");
        return new Uri(uri.GetLeftPart(UriPartial.Authority) + "/");
    }
    internal static void Identity(string organization, string clientId, Guid machineId, string sid, string cert, string hub,
        ManagedNativeTemplate template, ManagedNativeSettings settings, Guid machine, string subject)
    {
        if (organization != template.Base.Organization || clientId != settings.ClientId || machineId != machine || sid != subject ||
            !cert.Equals(template.Base.ClientSha256, StringComparison.OrdinalIgnoreCase) || hub != template.Base.Hub)
            throw new AuthenticationException("Document natif non lié à la session Windows et machine");
    }
    internal static void User(ManagedNativeUserAuthorization value, ManagedNativeStageRequest request, ManagedNativeTemplate template,
        ManagedNativeSettings settings, Guid machine, string sid)
    {
        if (template.Protocol == "sstp") ManagedNativeContract.ValidateSstpUserCandidate(value, DateTimeOffset.UtcNow);
        else if (template.Protocol == "openvpn") ManagedNativeContract.ValidateOpenVpnUserCandidate(value, DateTimeOffset.UtcNow);
        else ManagedNativeContract.Validate(value, DateTimeOffset.UtcNow);
        Identity(value.Organization, value.ClientId, value.MachineId, value.SubjectSid, value.ClientCertificateSha256, value.Hub, template, settings, machine, sid);
        if (value.ProfileId != template.Id || value.Protocol != template.Protocol || value.LeaseId != request.LeaseId || value.RequestSha256 != ManagedNativeContract.RequestDigest(request))
            throw new AuthenticationException("Préautorisation native non liée à la requête");
    }
    internal static void Stage(ManagedNativeStage value, byte[] secret, ManagedNativeTemplate template, ManagedNativeSettings settings,
        Guid machine, string sid, ManagedNativeUserAuthorization user, Uri origin)
    {
        ManagedNativeContract.Validate(value, DateTimeOffset.UtcNow);
        ManagedNativeContract.Validate(user, DateTimeOffset.UtcNow);
        ManagedNativeContract.Lifetime(value.NotBefore, value.ExpiresAt, DateTimeOffset.UtcNow, TimeSpan.FromMinutes(2));
        Identity(value.Organization, value.ClientId, value.MachineId, value.SubjectSid, value.ClientCertificateSha256, value.Hub, template, settings, machine, sid);
        if (value.ProfileId != template.Id || value.Protocol != template.Protocol || value.PolicyRevision != user.PolicyRevision ||
            value.ServerName != template.Base.ServerName || ManagedNativeContract.Origin(value.Origin, template.Base.ServerName) != origin ||
            !value.DnsServers.SequenceEqual(template.Base.DnsServers ?? [], StringComparer.Ordinal) ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(secret), Convert.FromHexString(value.SecretSha256)))
            throw new AuthenticationException("Préparation native divergente");
        PrivateRights(value.AllowedPrefixes, value.DnsServers);
        PrivateRights([value.ClientPool], []);
        if (value.Protocol == "wireguard" ? secret.Length != 32 : value.Protocol == "ikev2" ? secret.Length != 0 : secret.Length is < 20 or > 256)
            throw new AuthenticationException("Format de secret natif invalide");
        if (value.Protocol == "l2tp_ipsec" && (value.Domain is not { Length: > 0 and <= 15 } || value.Domain.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_' and not '.')))
            throw new AuthenticationException("Domaine technique L2TP invalide");
        if (value.Protocol == "l2tp_ipsec" && (value.UserName is not { Length: > 0 and <= 256 } || value.UserName.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_' and not '.')))
            throw new AuthenticationException("Compte technique L2TP invalide");
    }
    internal static void Lease(ManagedNativeLease value, ManagedNativeStage stage, ManagedNativeEnvelope stageEnvelope, string clientIp)
    {
        if (stage.Protocol == "openvpn") ManagedNativeContract.ValidateOpenVpnLeaseCandidate(value, DateTimeOffset.UtcNow);
        else ManagedNativeContract.Validate(value, DateTimeOffset.UtcNow);
        if (value.LeaseId != stage.LeaseId || value.Organization != stage.Organization || value.ClientId != stage.ClientId || value.ProfileId != stage.ProfileId ||
            value.MachineId != stage.MachineId || value.SubjectSid != stage.SubjectSid || value.ClientCertificateSha256 != stage.ClientCertificateSha256 ||
            value.Hub != stage.Hub || value.Protocol != stage.Protocol || value.StageSha256 != ManagedNativeContract.Digest(stageEnvelope) ||
            value.ClientIp != clientIp || value.PeerIp != stage.PeerIp || value.PolicyRevision != stage.PolicyRevision ||
            !value.AllowedPrefixes.SequenceEqual(stage.AllowedPrefixes, StringComparer.Ordinal) || !value.DnsServers.SequenceEqual(stage.DnsServers, StringComparer.Ordinal))
            throw new AuthenticationException("Bail natif divergent ; nouvelle connexion requise");
    }
    internal static void PrivateRights(string[] prefixes, string[] dns)
    {
        foreach (var prefix in prefixes)
        {
            var n = System.Net.IPNetwork.Parse(prefix);
            byte[] a = n.BaseAddress.GetAddressBytes();
            if (a.Length != 4 || n.ToString() != prefix || !(a[0] == 10 && n.PrefixLength >= 8 || a[0] == 172 && a[1] is >= 16 and <= 31 && n.PrefixLength >= 12 || a[0] == 192 && a[1] == 168 && n.PrefixLength >= 16))
                throw new InvalidDataException("Préfixe natif hors réseaux privés autorisés");
        }
        foreach (string address in dns) if (!prefixes.Select(System.Net.IPNetwork.Parse).Any(n => n.Contains(ManagedNativeContract.Address(address))))
            throw new InvalidDataException("DNS hors préfixes autorisés");
    }
}

internal sealed class ManagedNativeDeadline : INativeAuthorization
{
    private readonly object gate = new();
    private long start; private TimeSpan ttl; private DateTimeOffset expiry; private bool closed;
    internal ManagedNativeDeadline(DateTimeOffset expires) => Set(expires);
    internal void Set(DateTimeOffset expires)
    {
        lock (gate) { if (closed) throw new AuthenticationException("Bail fermé"); ttl = expires - DateTimeOffset.UtcNow;
            if (ttl <= TimeSpan.Zero || ttl > TimeSpan.FromMinutes(3)) throw new AuthenticationException("Durée native invalide");
            expiry = expires; start = Stopwatch.GetTimestamp(); }
    }
    public void Check() { lock (gate) if (closed || DateTimeOffset.UtcNow >= expiry || Stopwatch.GetElapsedTime(start) >= ttl) throw new AuthenticationException("Bail natif expiré"); }
    internal void Close() { lock (gate) closed = true; }
}

internal sealed class ManagedNativeReplay(string profile, string origin)
{
    private sealed record State(string Origin, Dictionary<string, Mark> Marks);
    private sealed record Mark(long Revision, long Sequence);
    private static readonly object Gate = new();
    internal static void CheckMark(long revision, long sequence, long priorRevision, long priorSequence)
    {
        if (revision <= 0 || sequence <= 0 || revision < priorRevision || sequence <= priorSequence)
            throw new AuthenticationException("Rejeu natif géré refusé");
    }
    internal void Accept(string channel, long revision, long sequence)
    {
        lock (Gate)
        {
            string path = Path.Combine(L3ActiveProfiles.DirectoryPath, "managed-native-" + profile + ".json");
            var state = File.Exists(path) ? ManagedNativeContract.Read<State>(NativeClientProfiles.ReadProtected(path)) : new State(origin, []);
            if (state.Origin != origin)
                throw new AuthenticationException("Rejeu natif géré refusé");
            state.Marks.TryGetValue(channel, out var prior); CheckMark(revision, sequence, prior?.Revision ?? 0, prior?.Sequence ?? 0);
            state.Marks[channel] = new(revision, sequence);
            string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                { JsonSerializer.Serialize(stream, state, ManagedNativeContract.Json); stream.Flush(true); }
                _ = NativeClientProfiles.ReadProtected(temporary);
                if (File.Exists(path)) File.Replace(temporary, path, null); else File.Move(temporary, path);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }
    }
}
