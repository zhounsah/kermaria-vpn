using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;

internal sealed class PasswordNetworkGrantSigner(string root, CommercialNativeBrokerHost? native, bool nativeConfigured,
    Func<string, DateTimeOffset, NetworkGrantSigningIdentity>? openDedicated = null)
{
    internal sealed record Settings(ulong Revision, string OrganizationId, string Source, string? CertificateSha256);
    internal sealed record Anchor(string SubjectPublicKeyInfo, string PublicKeySha256);

    internal bool NativeConfigured => nativeConfigured || File.Exists(Path.Combine(root, "commercial-native-broker.json"));
    internal bool NativeAvailable(string organization) => native?.CanSignPasswordGrant(organization) == true;

    internal static string SelectSource(string source, bool nativeConfigured, bool nativeAvailable) => source switch
    {
        "disabled" => "disabled",
        "commercial_native" when nativeConfigured && nativeAvailable => "commercial_native",
        "dedicated_ssl" when !nativeConfigured => "dedicated_ssl",
        _ => throw new InvalidDataException("password_grant_signer_source_unavailable")
    };

    internal Settings Read(string organization)
    {
        string path = PathFor(organization);
        StorageSecurity.VerifyFileIfPresent(path, true);
        if (!File.Exists(path)) return new(0, organization, "disabled", null);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (file.Length is < 2 or > 4096) throw new InvalidDataException("password_grant_signer_settings_invalid");
        byte[] raw = new byte[checked((int)file.Length)];
        file.ReadExactly(raw);
        if (file.ReadByte() != -1) throw new InvalidDataException("password_grant_signer_settings_invalid");
        var saved = ManagedNativeContract.Read<Settings>(raw);
        if (saved.OrganizationId != organization || saved.Revision == 0) throw new InvalidDataException("password_grant_signer_settings_invalid");
        Validate(saved);
        return saved;
    }

    internal Settings Configure(string organization, ulong expectedRevision, string source, string? certificateSha256,
        string actor, string reason)
    {
        string path = PathFor(organization), lockPath = path + ".lock";
        StorageSecurity.VerifyFileIfPresent(lockPath, true);
        using var gate = File.Exists(lockPath)
            ? new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None)
            : DirectoryAuthenticationStore.PrivateFile(lockPath);
        var previous = Read(organization);
        if (previous.Revision != expectedRevision) throw new InvalidOperationException("password_grant_signer_revision_conflict");
        var next = new Settings(checked(expectedRevision + 1), organization, source, certificateSha256?.ToUpperInvariant());
        Validate(next);
        if (next.Source != "disabled") _ = ReadAnchor(next, DateTimeOffset.UtcNow);
        if (string.IsNullOrWhiteSpace(reason) || !ProductConfiguration.Id(actor))
            throw new InvalidDataException("password_grant_signer_audit_required");
        string operation = path + "." + Guid.NewGuid().ToString("N");
        Write(operation + ".intent", new { at = DateTimeOffset.UtcNow, actor, reason, previous, next });
        Write(operation + ".pending", next);
        File.Move(operation + ".pending", path, true);
        Write(operation + ".applied", new { at = DateTimeOffset.UtcNow, actor, next.Revision });
        return next;
    }

    internal Anchor ReadAnchor(Settings settings, DateTimeOffset now, string? hub = null)
    {
        string spki = SelectSource(settings.Source, NativeConfigured, native?.CanSignPasswordGrant(settings.OrganizationId, hub) == true) switch
        {
            "commercial_native" => native!.ReadPasswordGrantPublicKey(settings.OrganizationId, now),
            "dedicated_ssl" => ReadDedicatedPublicKey(settings.CertificateSha256!, now),
            _ => throw new InvalidDataException("password_grant_signer_disabled")
        };
        PasswordNetworkGrantVerifier.ValidateAnchor(spki);
        return new(spki, Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(spki))));
    }

    internal SignedNetworkGrant Sign(PasswordNetworkGrant grant, DateTimeOffset now)
    {
        var settings = Read(grant.Organization);
        var signed = SelectSource(settings.Source, NativeConfigured, native?.CanSignPasswordGrant(settings.OrganizationId, grant.Hub) == true) switch
        {
            "commercial_native" => native!.IssuePasswordGrant(grant, now),
            "dedicated_ssl" => SignDedicated(settings.CertificateSha256!, grant, now),
            _ => throw new InvalidDataException("password_grant_signer_disabled")
        };
        if (Read(grant.Organization) != settings)
            throw new InvalidDataException("password_grant_signer_revision_conflict");
        return signed;
    }

    private SignedNetworkGrant SignDedicated(string pin, PasswordNetworkGrant grant, DateTimeOffset now)
    {
        using var signer = OpenDedicated(pin, now);
        return PasswordNetworkGrantVerifier.Sign(grant, signer.Key, now);
    }

    private string ReadDedicatedPublicKey(string pin, DateTimeOffset now)
    {
        using var signer = OpenDedicated(pin, now);
        return Convert.ToBase64String(signer.Key.ExportSubjectPublicKeyInfo());
    }

    private NetworkGrantSigningIdentity OpenDedicated(string pin, DateTimeOffset now) =>
        openDedicated is null ? CommercialNativeBrokerHost.OpenGrantSigner(pin, now) : openDedicated(pin, now);

    private string PathFor(string organization)
    {
        if (!ProductConfiguration.Id(organization)) throw new InvalidDataException("password_grant_signer_scope_invalid");
        StorageSecurity.Verify(root, true);
        return Path.Combine(root, "password-grant-signer-" + organization + ".json");
    }

    private static void Validate(Settings settings)
    {
        if (settings.Source is not ("disabled" or "commercial_native" or "dedicated_ssl") ||
            (settings.Source == "dedicated_ssl" ? !ManagedNativeContract.Hash(settings.CertificateSha256) :
                settings.CertificateSha256 is not null))
            throw new InvalidDataException("password_grant_signer_settings_invalid");
    }

    private static void Write<T>(string path, T document)
    {
        using var file = DirectoryAuthenticationStore.PrivateFile(path);
        JsonSerializer.Serialize(file, document, ManagedNativeContract.Json);
        file.Flush(true);
    }
}
