using System.Security.Cryptography;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record LocalHubGroup(string Id, string Name, string[] AllowModes, string[] DenyModes);
public sealed record LocalHubAccountInput(string Username, bool Enabled, string[] GroupIds, string[] AllowModes, string[] DenyModes,
    string? Password = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement FullName = default,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement Description = default,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AuthenticationType = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement RadiusUsername = default,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement ClientCertificateSha256 = default,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement ClientCertificateDerBase64 = default,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement SignedCertificate = default);
public sealed record HubSignedCertificateIdentity(string AuthoritySha256, string CommonName);
public sealed record LocalHubAccountChange(LocalHubGroup[] Groups, LocalHubAccountInput[] Accounts);
public sealed record LocalHubEffectiveMode(string Mode, bool Allowed, string[] Sources);
public sealed record LocalHubAccountView(string Username, bool Enabled, string[] GroupIds, string[] AllowModes, string[] DenyModes,
    string SubjectId, LocalHubEffectiveMode[] Effective, string? FullName = null, string? Description = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AuthenticationType = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RadiusUsername = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientCertificateSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HubSignedCertificateIdentity? SignedCertificate = null);
public sealed record LocalHubAccountsView(string Revision, LocalHubGroup[] Groups, LocalHubAccountView[] Accounts);

public sealed class LocalHubAccounts
{
    const int WorkFactor = 600_000;
    const int MaxBytes = 4 * 1024 * 1024;
    readonly string root, path;
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };
    static readonly string[] Modes = ["l2", "l3"];
    internal sealed record Account(string Username, bool Enabled, string[] GroupIds, string[] AllowModes, string[] DenyModes,
        Guid Id, byte[] Salt, byte[] PasswordHash)
    {
        // Missing for historical PBKDF2 rows: omitting null preserves their serialized digest.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PasswordAlgorithm { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public Guid? SessionEpoch { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? FullName { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Description { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? AuthenticationType { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? RadiusUsername { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ClientCertificateSha256 { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ClientCertificateDerBase64 { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public HubSignedCertificateIdentity? SignedCertificate { get; init; }
    }
    internal sealed record Hub(string Organization, string HubId, LocalHubGroup[] Groups, Account[] Accounts);
    internal sealed record Snapshot(int SchemaVersion, ulong Revision, Hub[] Hubs);

    public LocalHubAccounts(string root)
    {
        if (!Path.IsPathFullyQualified(root)) throw new InvalidDataException("Absolute data root required");
        this.root = Path.GetFullPath(root);
        path = Path.Combine(this.root, "local-hub-accounts.json");
    }

    public static bool ValidUsername(string? name) => name is { Length: > 0 and <= 64 } &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    public static bool ValidSubjectId(string? value) => value is { Length: 38 } &&
        value.StartsWith("local:", StringComparison.Ordinal) &&
        value[6..].All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f') &&
        value[6..].Any(c => c != '0');

    static bool ValidGroupId(string? id) => id is { Length: > 0 and <= 64 } &&
        id.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    static bool ValidModes(string[]? allow, string[]? deny) =>
        allow is { Length: <= 2 } && deny is { Length: <= 2 } &&
        allow.Concat(deny).All(mode => mode is "l2" or "l3") &&
        allow.Concat(deny).Distinct(StringComparer.Ordinal).Count() == allow.Length + deny.Length;

    static bool ValidPresentation(string? text, int limit) =>
        text is null || (text.Length > 0 && text.Length <= limit && text == text.Trim() && !text.Any(char.IsControl));

    static string? ReadPresentation(JsonElement value, string? current, int limit)
    {
        if (value.ValueKind == JsonValueKind.Undefined) return current;
        if (value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { } text || !ValidPresentation(text, limit))
            throw new InvalidDataException("Invalid local account name or description");
        return text;
    }

    static string SubjectId(Account account) => "local:" + account.Id.ToString("N");

    // Legacy records have no epoch. Their random password salt supplies a stable
    // value until the first password change or disable operation.
    static string SessionEpoch(Account account) => account.SessionEpoch?.ToString("N") ??
        Convert.ToHexStringLower(SHA256.HashData(account.Salt))[..32];

    public sealed record Authentication(string SubjectId, string SessionEpoch);
    public sealed record RadiusAuthentication(string ProviderUsername, Authentication Account, RadiusHubProvider Provider);
    internal static bool HasRadiusAccounts(Snapshot snapshot) =>
        snapshot.Hubs.Any(hub => hub.Accounts.Any(account => account.AuthenticationType == "radius"));

    private static string RadiusSessionEpoch(Account account, ulong providerRevision) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(
            FormattableString.Invariant($"KERMARIA-RADIUS-SESSION-V1\0{SessionEpoch(account)}\0{providerRevision}"))))[..32];

    private static bool ValidRadiusUsername(string? value)
    {
        try { return ValidPresentation(value, 253) && (value is null || new UTF8Encoding(false, true).GetByteCount(value) <= 253); }
        catch (EncoderFallbackException) { return false; }
    }

    static LocalHubEffectiveMode Resolve(Account account, LocalHubGroup[] groups, string mode)
    {
        if (!account.Enabled) return new(mode, false, ["account:disabled"]);

        List<string> allows = [], denies = [];
        if (account.AllowModes.Contains(mode, StringComparer.Ordinal)) allows.Add("account:allow");
        if (account.DenyModes.Contains(mode, StringComparer.Ordinal)) denies.Add("account:deny");
        foreach (var group in groups.Where(group => account.GroupIds.Contains(group.Id, StringComparer.Ordinal)))
        {
            if (group.AllowModes.Contains(mode, StringComparer.Ordinal)) allows.Add("group:" + group.Id + ":allow");
            if (group.DenyModes.Contains(mode, StringComparer.Ordinal)) denies.Add("group:" + group.Id + ":deny");
        }
        return denies.Count > 0 ? new(mode, false, [.. denies, .. allows]) :
            allows.Count > 0 ? new(mode, true, [.. allows]) : new(mode, false, ["default:deny"]);
    }

    public LocalHubAccountsView Read(string org, string hub)
    {
        var current = Load();
        return View(current, org, hub);
    }

    public byte[]? ReadClientCertificateDer(string org, string hub, string subject, string fingerprint)
    {
        var account = Load().Hubs.SingleOrDefault(item => item.Organization == org && item.HubId == hub)?.Accounts
            .SingleOrDefault(item => SubjectId(item) == subject);
        if (account is not { AuthenticationType: "certificate_password", ClientCertificateDerBase64: { } encoded } ||
            account.ClientCertificateSha256 != fingerprint)
            return null;
        HubIdentityDirectory.ValidateCertificate(encoded, fingerprint);
        return Convert.FromBase64String(encoded);
    }

    // Publication uses the same lock as account writes and product scope changes.
    public IDisposable LockForRevision(string org, string hub, string expectedRevision, ConfigurationStore product)
    {
        var gate = new HubIdentityDirectory(root).LockForScopeChange();
        try
        {
            if (product.RequiresAuthority() || ConfigurationStore.IsHaManaged(root))
                throw new ConfigurationAuthorityUnavailableException("Standalone publication is unavailable for HA-managed stores.");
            if (View(LoadStandalone(), org, hub).Revision != expectedRevision || !product.Read().Hubs.Any(item => item.OrganizationId == org && item.Id == hub))
                throw new InvalidOperationException("Local account scope or revision changed");
            return gate;
        }
        catch
        {
            gate.Dispose();
            throw;
        }
    }

    public bool HasEnabledAccount(string organizationId) => Load().Hubs.Any(hub => hub.Organization == organizationId &&
        hub.Accounts.Any(account => account.AuthenticationType != "signed_certificate" && Modes.Any(mode => Resolve(account, hub.Groups, mode).Allowed)));

    public string? Verify(string org, string hub, string username, string password, string mode)
        => VerifySession(org, hub, username, password, mode)?.SubjectId;

    public Authentication? VerifySession(string org, string hub, string username, string password, string mode,
        string? verifiedClientCertificateSha256 = null)
    {
        if (ConfigurationStore.IsHaManaged(root)) return null;
        var snapshot = LoadStandalone();
        var result = VerifySessionSnapshot(snapshot, org, hub, username, password, mode, verifiedClientCertificateSha256);
        return result is not null && LoadStandalone().Revision == snapshot.Revision &&
            !ConfigurationStore.IsHaManaged(root) ? result : null;
    }

    public RadiusAuthentication? PrepareRadiusAuthentication(string org, string hub, string username, string mode)
    {
        if (!ValidUsername(username) || mode is not ("l2" or "l3") || ConfigurationStore.IsHaManaged(root)) return null;
        var snapshot = LoadStandalone();
        var scope = snapshot.Hubs.SingleOrDefault(item => item.Organization == org && item.HubId == hub);
        var account = scope?.Accounts.SingleOrDefault(item => item.Username.Equals(username, StringComparison.OrdinalIgnoreCase));
        if (account is not { AuthenticationType: "radius" } || !Resolve(account, scope!.Groups, mode).Allowed) return null;
        var configured = new RadiusHubSettingsStore(root).Read(org, hub);
        if (configured?.Settings is not { } provider) return null;
        return new(account.RadiusUsername ?? account.Username, new(SubjectId(account), RadiusSessionEpoch(account, configured.Revision)), provider);
    }

    internal static string? VerifySnapshot(Snapshot snapshot, string org, string hub, string username, string password, string mode)
        => VerifySessionSnapshot(snapshot, org, hub, username, password, mode)?.SubjectId;

    internal static Authentication? VerifySessionSnapshot(Snapshot snapshot, string org, string hub, string username, string password, string mode,
        string? verifiedClientCertificateSha256 = null)
    {
        if (!ValidUsername(username) || password is not { Length: > 0 and <= 128 } || mode is not ("l2" or "l3")) return null;
        var scope = snapshot.Hubs.SingleOrDefault(item => item.Organization == org && item.HubId == hub);
        var entry = scope?.Accounts.SingleOrDefault(item => item.Username.Equals(username, StringComparison.OrdinalIgnoreCase));
        if (entry is { AuthenticationType: "radius" or "signed_certificate" }) return null;
        if (entry is { AuthenticationType: "certificate_password" } &&
            (!ValidCertificateDigest(verifiedClientCertificateSha256) ||
             !string.Equals(entry.ClientCertificateSha256, verifiedClientCertificateSha256, StringComparison.Ordinal))) return null;
        // Missing users incur Argon2 work and cannot authenticate. Legacy PBKDF2
        // has a different cost, so this does not guarantee account timing anonymity.
        if (entry?.PasswordAlgorithm is not null && entry.PasswordAlgorithm != LocalPasswordHash.Algorithm) return null;
        byte[] actual = entry is null || entry.PasswordAlgorithm == LocalPasswordHash.Algorithm
            ? LocalPasswordHash.Derive(password, entry?.Salt ?? new byte[32])
            : Rfc2898DeriveBytes.Pbkdf2(password, entry.Salt, WorkFactor, HashAlgorithmName.SHA256, 32);
        try
        {
            return entry is not null && scope is not null &&
                CryptographicOperations.FixedTimeEquals(actual, entry.PasswordHash) &&
                Resolve(entry, scope.Groups, mode).Allowed ? new Authentication(SubjectId(entry), SessionEpoch(entry)) : null;
        }
        finally { CryptographicOperations.ZeroMemory(actual); }
    }


    // This is a revocation filter, never a substitute for signed policy admission.
    internal static bool AllowsSubject(Snapshot snapshot, string org, string hub, string subject, int layer, string sessionEpoch,
        Func<ulong?>? radiusRevision = null)
    {
        if (layer is not (2 or 3)) return false;
        var scope = snapshot.Hubs.SingleOrDefault(item => item.Organization == org && item.HubId == hub);
        var account = scope?.Accounts.SingleOrDefault(item => SubjectId(item) == subject);
        if (account is null || scope is null || account.AuthenticationType == "signed_certificate" ||
            !Resolve(account, scope.Groups, layer == 2 ? "l2" : "l3").Allowed) return false;
        return account.AuthenticationType == "radius"
            ? radiusRevision?.Invoke() is ulong revision && RadiusSessionEpoch(account, revision) == sessionEpoch
            : SessionEpoch(account) == sessionEpoch;
    }

    internal Snapshot ReadStandaloneSnapshot() => LoadStandalone();

    internal Snapshot? ReadStandaloneMigrationSource() => ReadMigrationFile(path);

    internal Snapshot? ReadStandaloneMigrationArchive() => ReadMigrationFile(MigrationArchivePath);

    string MigrationArchivePath => Path.Combine(root, "local-hub-accounts-pre-ha.json");

    // The caller holds the common resource lock throughout migration.
    internal void ArchiveStandaloneMigrationSource(string expectedSha256)
    {
        var source = ReadStandaloneMigrationSource() ??
            throw new FileNotFoundException("Standalone local account migration source is absent.");
        if (SnapshotSha256(source) != expectedSha256)
            throw new InvalidOperationException("Standalone local account migration source changed.");
        string archive = MigrationArchivePath;
        if (MigrationFileExists(archive))
            throw new IOException("Standalone local account migration archive already exists.");
        ValidateMigrationFile(path);
        if (OperatingSystem.IsWindows())
        {
            const int writeThrough = 8;
            if (!MoveMigrationFile(path, archive, writeThrough))
                throw new IOException("Unable to archive standalone local accounts.", new Win32Exception(Marshal.GetLastWin32Error()));
        }
        else File.Move(path, archive, false);
        var retained = ReadStandaloneMigrationArchive();
        if (retained is null || SnapshotSha256(retained) != expectedSha256)
            throw new InvalidDataException("Standalone local account migration archive does not match the source.");
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool MoveMigrationFile(string source, string destination, int flags);

    static bool MigrationFileExists(string file)
    {
        try { _ = File.GetAttributes(file); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    void ValidateMigrationFile(string file)
    {
        var attributes = File.GetAttributes(file);
        if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new InvalidDataException("Invalid standalone local account migration file.");
        StorageSecurity.Verify(file, true);
        if (StorageSecurity.HasCommonMachineOwner(root)) StorageSecurity.RequireCommonMachineFileOwnerIfPresent(file);
    }

    Snapshot? ReadMigrationFile(string file)
    {
        if (!MigrationFileExists(file)) return null;
        StorageSecurity.Verify(root, false);
        ValidateMigrationFile(file);
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        long length = stream.Length;
        if (length is < 1 or > MaxBytes) throw new InvalidDataException("Invalid local account document size");
        byte[] bytes = new byte[checked((int)length)];
        try
        {
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1) throw new InvalidDataException("Standalone local account document size changed.");
            using var doc = JsonDocument.Parse(bytes);
            ConfigurationStore.Unique(doc.RootElement);
            var result = doc.Deserialize<Snapshot>(Json) ?? throw new InvalidDataException("Local accounts required");
            ValidateShape(result);
            ValidateMigrationFile(file);
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public LocalHubAccountsView Commit(string org, string hub, LocalHubAccountChange input, ulong expected,
        ConfigurationStore product, string actor, string reason)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256 || actor.Any(char.IsControl) ||
            string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(char.IsControl))
            throw new InvalidDataException("Administrator and change reason required");
        using var gate = new HubIdentityDirectory(root).LockForScopeChange();
        if (product.RequiresAuthority() || ConfigurationStore.IsHaManaged(root))
            throw new ConfigurationAuthorityUnavailableException("Standalone local account changes are unavailable for HA-managed stores.");
        var current = LoadStandalone();
        var configuration = product.Read();
        var next = BuildChange(current, org, hub, input, expected, configuration);
        if (product.RequiresAuthority() || ConfigurationStore.IsHaManaged(root))
            throw new ConfigurationAuthorityUnavailableException("Standalone local account changes are unavailable for HA-managed stores.");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(next, Json);
        ValidateFile(path);
        string change = Guid.NewGuid().ToString("N");
        string audit = Path.Combine(root, $"local-hub-accounts-{change}.intent.json");
        using (var file = DirectoryAuthenticationStore.PrivateFile(audit))
        {
            JsonSerializer.Serialize(file, new { actor, reason, org, hub, at = DateTimeOffset.UtcNow,
                fromRevision = expected, toRevision = next.Revision, digest = Convert.ToHexString(SHA256.HashData(bytes)) });
            file.Flush(true);
        }
        string pending = Path.Combine(root, $"local-hub-accounts-{change}.pending");
        try
        {
            using (var file = DirectoryAuthenticationStore.PrivateFile(pending)) { file.Write(bytes); file.Flush(true); }
            ValidateFile(pending);
            File.Move(pending, path, true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (File.Exists(pending)) File.Delete(pending);
        }
        return View(next, org, hub);
    }

    internal Snapshot BuildChange(Snapshot current, string org, string hub, LocalHubAccountChange input, ulong expected,
        ProductConfiguration product, bool allowRadius = true)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(input);
        if (input.Groups is not { Length: <= 128 } || input.Accounts is not { Length: <= 128 } ||
            input.Accounts.Any(account => account is null || !ValidUsername(account.Username) ||
                (account.Password is not null && (account.Password.Length is < 12 or > 128 || account.Password.Any(char.IsControl)))) ||
            input.Accounts.Select(account => account.Username).Distinct(StringComparer.OrdinalIgnoreCase).Count() != input.Accounts.Length ||
            input.Accounts.Count(account => account.Password is not null) > 8)
            throw new InvalidDataException("Invalid local account configuration");
        ValidateGroups(input.Groups);
        var groupIds = input.Groups.Select(group => group.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var account in input.Accounts) ValidateRights(account.GroupIds, account.AllowModes, account.DenyModes, groupIds);

        if (current.Revision != expected) throw new InvalidOperationException("Local account revision conflict");
        if (!product.Hubs.Any(item => item.OrganizationId == org && item.Id == hub))
            throw new InvalidDataException("Configured hub required");

        var prior = current.Hubs.SingleOrDefault(item => item.Organization == org && item.HubId == hub);
        var existing = (prior?.Accounts ?? []).ToDictionary(account => account.Username, StringComparer.OrdinalIgnoreCase);
        var accounts = input.Accounts.Select(next =>
        {
            existing.TryGetValue(next.Username, out var old);
            string authentication = next.AuthenticationType ?? old?.AuthenticationType ?? "password";
            if (authentication is not ("password" or "radius" or "certificate_password" or "signed_certificate") ||
                authentication == "radius" && !allowRadius ||
                (authentication is "radius" or "signed_certificate") && next.Password is not null)
                throw new InvalidDataException("Invalid account authentication method");
            bool radius = authentication == "radius";
            bool combined = authentication == "certificate_password";
            bool signed = authentication == "signed_certificate";
            bool passwordless = radius || signed;
            bool changedMethod = old is not null && (old.AuthenticationType ?? "password") != authentication;
            if (!passwordless && next.Password is null && (old is null || old.AuthenticationType is ("radius" or "signed_certificate")))
                throw new InvalidDataException("Local password required");
            if (radius && (old is null || changedMethod || next.Enabled && !old.Enabled) &&
                new RadiusHubSettingsStore(root).Read(org, hub)?.Settings is null)
                throw new InvalidDataException("Configured RADIUS provider required");
            string? fullName = ReadPresentation(next.FullName, old?.FullName, 128);
            string? description = ReadPresentation(next.Description, old?.Description, 512);
            string? radiusName = ReadPresentation(next.RadiusUsername, radius ? old?.RadiusUsername : null, 253);
            if (!ValidRadiusUsername(radiusName) || !radius && radiusName is not null)
                throw new InvalidDataException("Invalid provider username");
            string? certificate = ReadPresentation(next.ClientCertificateSha256, combined ? old?.ClientCertificateSha256 : null, 64);
            if (combined ? !ValidCertificateDigest(certificate) : certificate is not null)
                throw new InvalidDataException("Invalid client certificate reference");
            string? certificateDer = ReadPresentation(next.ClientCertificateDerBase64,
                combined && old?.ClientCertificateSha256 == certificate ? old?.ClientCertificateDerBase64 : null, 10924);
            if (certificateDer is not null)
            {
                if (!combined || certificate is null) throw new InvalidDataException("Unexpected client certificate");
                HubIdentityDirectory.ValidateCertificate(certificateDer, certificate);
            }
            var signedCertificate = next.SignedCertificate.ValueKind switch
            {
                JsonValueKind.Undefined => signed ? old?.SignedCertificate : null,
                JsonValueKind.Null => null,
                JsonValueKind.Object => next.SignedCertificate.Deserialize<HubSignedCertificateIdentity>(Json),
                _ => throw new InvalidDataException("Invalid signed certificate account")
            };
            if (signed ? !ValidSignedCertificate(signedCertificate) : signedCertificate is not null)
                throw new InvalidDataException("Explicit certificate authority and common name required");
            byte[] salt = passwordless ? [] : next.Password is null ? old!.Salt : RandomNumberGenerator.GetBytes(32);
            byte[] hash = passwordless ? [] : next.Password is null ? old!.PasswordHash : LocalPasswordHash.Derive(next.Password, salt);
            return new Account(next.Username, next.Enabled, next.GroupIds, next.AllowModes, next.DenyModes, old?.Id ?? Guid.NewGuid(), salt, hash)
            {
                AuthenticationType = authentication == "password" ? null : authentication,
                RadiusUsername = radiusName,
                ClientCertificateSha256 = certificate,
                ClientCertificateDerBase64 = certificateDer,
                SignedCertificate = signedCertificate,
                PasswordAlgorithm = passwordless ? null : next.Password is null ? old!.PasswordAlgorithm : LocalPasswordHash.Algorithm,
                SessionEpoch = old is null || changedMethod || next.Password is not null || old.Enabled && !next.Enabled ||
                    old.ClientCertificateSha256 != certificate || old.SignedCertificate != signedCertificate ||
                    radius && (old.RadiusUsername != radiusName || radiusName is null && old.Username != next.Username)
                    ? Guid.NewGuid() : old.SessionEpoch,
                FullName = fullName,
                Description = description
            };
        }).ToArray();
        var hubs = current.Hubs.Where(item => item.Organization != org || item.HubId != hub).ToList();
        if (accounts.Length > 0 || input.Groups.Length > 0) hubs.Add(new Hub(org, hub, input.Groups, accounts));
        var next = new Snapshot(1, checked(expected + 1), [.. hubs]);
        ValidateSnapshot(next, product);
        return next;
    }

    internal void EnsureNoStandaloneState()
    {
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return; }
        catch (DirectoryNotFoundException) { return; }
        throw new InvalidDataException("Standalone local account state exists; explicit handling is required.");
    }

    internal static void ValidateSnapshot(Snapshot snapshot, ProductConfiguration product)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(product);
        ValidateShape(snapshot);
        var hubs = product.Hubs.Select(hub => (hub.OrganizationId, hub.Id)).ToHashSet();
        if (snapshot.Hubs.Any(scope => !hubs.Contains((scope.Organization, scope.HubId))))
            throw new InvalidDataException("Remove local accounts and groups before removing their hub");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, Json);
        try
        {
            if (bytes.Length > MaxBytes) throw new InvalidDataException("Local account document exceeds limit");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static string SnapshotSha256(Snapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, Json);
        try { return Convert.ToHexStringLower(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal void ValidateScopes(ProductConfiguration product)
    {
        var hubs = product.Hubs.Select(hub => (hub.OrganizationId, hub.Id)).ToHashSet();
        if (LoadStandalone().Hubs.Any(scope => !hubs.Contains((scope.Organization, scope.HubId))))
            throw new InvalidDataException("Remove local accounts and groups before removing their hub");
    }

    internal static LocalHubAccountsView View(Snapshot snapshot, string org, string hub)
    {
        var scope = snapshot.Hubs.SingleOrDefault(item => item.Organization == org && item.HubId == hub);
        if (scope is null) return new(snapshot.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture), [], []);
        var accounts = scope.Accounts.Select(account => new LocalHubAccountView(account.Username, account.Enabled, account.GroupIds,
            account.AllowModes, account.DenyModes, SubjectId(account), Modes.Select(mode => Resolve(account, scope.Groups, mode)).ToArray(),
            account.FullName, account.Description, account.AuthenticationType, account.RadiusUsername, account.ClientCertificateSha256,
            account.SignedCertificate)).ToArray();
        return new(snapshot.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture), scope.Groups, accounts);
    }

    Snapshot Load() => ConfigurationStore.IsHaManaged(root)
        ? new ConfigurationStore(root).ReadReplicatedLocalAccounts()
        : LoadStandalone();

    Snapshot LoadStandalone()
    {
        StorageSecurity.Verify(root, false);
        if (!File.Exists(path)) return new Snapshot(1, 0, []);
        ValidateFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (file.Length is < 1 or > MaxBytes) throw new InvalidDataException("Invalid local account document size");
        using var doc = JsonDocument.Parse(file);
        ConfigurationStore.Unique(doc.RootElement);
        var result = doc.Deserialize<Snapshot>(Json) ?? throw new InvalidDataException("Local accounts required");
        ValidateShape(result);
        return result;
    }

    void ValidateFile(string file)
    {
        StorageSecurity.VerifyFileIfPresent(file, true);
        if (StorageSecurity.HasCommonMachineOwner(root)) StorageSecurity.RequireCommonMachineFileOwnerIfPresent(file);
    }

    static void ValidateGroups(LocalHubGroup[] groups)
    {
        if (groups is not { Length: <= 128 } || groups.Any(group => group is null || !ValidGroupId(group.Id) ||
            string.IsNullOrWhiteSpace(group.Name) || group.Name.Length > 128 || group.Name.Any(char.IsControl) ||
            !ValidModes(group.AllowModes, group.DenyModes)) ||
            groups.Select(group => group.Id).Distinct(StringComparer.Ordinal).Count() != groups.Length)
            throw new InvalidDataException("Invalid local groups");
    }

    static void ValidateRights(string[] ids, string[] allow, string[] deny, HashSet<string> groups)
    {
        if (!ValidModes(allow, deny) || ids is not { Length: <= 128 } ||
            ids.Any(id => !groups.Contains(id)) || ids.Distinct(StringComparer.Ordinal).Count() != ids.Length)
            throw new InvalidDataException("Invalid local account rights or group membership");
    }

    static void ValidateShape(Snapshot snapshot)
    {
        if (snapshot.SchemaVersion != 1 || snapshot.Hubs is not { Length: <= 1024 } ||
            snapshot.Hubs.Any(hub => hub is null || !ProductConfiguration.Id(hub.Organization) || !ProductConfiguration.Id(hub.HubId)) ||
            snapshot.Hubs.Select(hub => (hub.Organization, hub.HubId)).Distinct().Count() != snapshot.Hubs.Length)
            throw new InvalidDataException("Invalid local account document");
        var subjects = new HashSet<Guid>();
        foreach (var hub in snapshot.Hubs)
        {
            ValidateGroups(hub.Groups);
            var ids = hub.Groups.Select(group => group.Id).ToHashSet(StringComparer.Ordinal);
            if (hub.Accounts is not { Length: <= 128 } || hub.Accounts.Any(account => account is null || !ValidUsername(account.Username) ||
                !ValidPresentation(account.FullName, 128) || !ValidPresentation(account.Description, 512) ||
                account.Id == Guid.Empty || account.SessionEpoch == Guid.Empty || !subjects.Add(account.Id) ||
                !ValidStoredCredentials(account)) ||
                hub.Accounts.Select(account => account.Username).Distinct(StringComparer.OrdinalIgnoreCase).Count() != hub.Accounts.Length)
                throw new InvalidDataException("Invalid local accounts");
            var signedIdentities = hub.Accounts.Select(account => account.SignedCertificate).OfType<HubSignedCertificateIdentity>().ToArray();
            if (signedIdentities.Distinct().Count() != signedIdentities.Length)
                throw new InvalidDataException("A signed certificate identity may map to one account in its hub");
            foreach (var account in hub.Accounts) ValidateRights(account.GroupIds, account.AllowModes, account.DenyModes, ids);
        }
    }

    public static bool ValidCertificateDigest(string? digest) => digest is { Length: 64 } && digest.All(char.IsAsciiHexDigitLower);

    private static bool ValidSignedCertificate(HubSignedCertificateIdentity? identity)
    {
        try
        {
            return identity is not null && ValidCertificateDigest(identity.AuthoritySha256) && identity.CommonName is not null &&
                ValidPresentation(identity.CommonName, 128) && new UTF8Encoding(false, true).GetByteCount(identity.CommonName) <= 128;
        }
        catch (EncoderFallbackException) { return false; }
    }

    private static bool HasLocalPassword(Account account) => account.Salt is { Length: 32 } && account.PasswordHash is { Length: 32 } &&
        (account.PasswordAlgorithm is null or LocalPasswordHash.Algorithm);

    private static bool ValidStoredCredentials(Account account) => account.AuthenticationType switch
    {
        null => HasLocalPassword(account) && account.RadiusUsername is null && account.ClientCertificateSha256 is null &&
            account.ClientCertificateDerBase64 is null && account.SignedCertificate is null,
        "certificate_password" => HasLocalPassword(account) && account.RadiusUsername is null &&
            account.SessionEpoch is not null && ValidCertificateDigest(account.ClientCertificateSha256) &&
            (account.ClientCertificateDerBase64 is null or { Length: > 0 and <= 10924 }) && account.SignedCertificate is null,
        "radius" => account.Salt is { Length: 0 } && account.PasswordHash is { Length: 0 } &&
            account.PasswordAlgorithm is null && account.SessionEpoch is not null && account.ClientCertificateSha256 is null &&
            account.ClientCertificateDerBase64 is null &&
            account.SignedCertificate is null && ValidRadiusUsername(account.RadiusUsername),
        "signed_certificate" => account.Salt is { Length: 0 } && account.PasswordHash is { Length: 0 } &&
            account.PasswordAlgorithm is null && account.SessionEpoch is not null && account.ClientCertificateSha256 is null &&
            account.ClientCertificateDerBase64 is null && account.RadiusUsername is null && ValidSignedCertificate(account.SignedCertificate),
        _ => false
    };
}
