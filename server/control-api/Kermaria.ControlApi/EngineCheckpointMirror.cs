using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private const uint MoveReplaceExisting = 1;
    private const uint MoveWriteThrough = 8;
    internal sealed record InstalledStartupCustodian(string Host, int Port, string ServerCertificateSha256, string ClientCertificateSha256);
    internal sealed record InstalledIndexedAuthority(string History, string Directory, string TrustAnchor,
        string TrustAnchorSha256, string Checkpoint, string ProfileSha256, InstalledStartupCustodian? StartupCustodian);
    private sealed record IndexedCheckpointIntent(string OrganizationId, string AuthorityId, IndexedCheckpoint Current,
        IndexedCheckpoint Successor, string PolicySha256);

    internal static InstalledIndexedAuthority? ReadInstalledIndexedAuthority(string root, string organization, string authorityId)
    {
        string path = EngineConfig(root);
        if (!File.Exists(path)) return null;
        byte[] config = Read(path, 65536, true);
        using var parsed = JsonDocument.Parse(config);
        ConfigurationStore.Unique(parsed.RootElement);
        if (!parsed.RootElement.TryGetProperty("policy_organization", out var org) || org.GetString() != organization ||
            !parsed.RootElement.TryGetProperty("production_authority", out var authority) ||
            !authority.TryGetProperty("publication_directory", out var directory))
            return null;
        string history = authority.GetProperty("history").GetString() ?? "";
        if (CatalogAuthorityForHistory(root, history) != authorityId) return null;
        try
        {
            var owner = Owner(root);
            if (!Equal(Hash(config), owner.EngineConfigSha256)) throw new InvalidDataException("Installed policy scope changed");
            var startup = parsed.RootElement.TryGetProperty("startup_checkpoint_custodian", out var custodian) ?
                new InstalledStartupCustodian(custodian.GetProperty("host").GetString() ?? "", custodian.GetProperty("port").GetInt32(),
                    custodian.GetProperty("server_certificate_sha256").GetString() ?? "", custodian.GetProperty("client_certificate_sha256").GetString() ?? "") : null;
            return new(history, directory.GetString() ?? "", authority.GetProperty("trust_anchor").GetString() ?? "",
                authority.GetProperty("trust_anchor_sha256").GetString() ?? "", authority.GetProperty("checkpoint").GetString() ?? "",
                authority.GetProperty("profile_sha256").GetString() ?? "", startup);
        }
        catch (Refusal error) { throw new InvalidDataException("Indexed policy scope unavailable", error); }
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveIndexedFile(string currentPath, string newPath, uint flags);

    private static (byte[] Previous, byte[] Next)? IndexedPolicyPair(byte[] history)
    {
        using var parsed = JsonDocument.Parse(history);
        var entries = parsed.RootElement;
        if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() < 2) return null;

        static byte[] Decode(JsonElement bytes, int limit)
        {
            if (bytes.ValueKind != JsonValueKind.Array || bytes.GetArrayLength() < 1 || bytes.GetArrayLength() > limit)
                throw new InvalidDataException("Invalid signed renewal history");
            return bytes.EnumerateArray().Select(item => item.GetByte()).ToArray();
        }

        static byte[] Policy(JsonElement entry)
        {
            using var statement = JsonDocument.Parse(Decode(entry.GetProperty("document"), 8 * 1024 * 1024));
            ConfigurationStore.Unique(statement.RootElement);
            return Decode(statement.RootElement.GetProperty("policy_document"), 1_048_576);
        }

        return (Policy(entries[entries.GetArrayLength() - 2]), Policy(entries[entries.GetArrayLength() - 1]));
    }

    private static bool IsIndexedTimeOnlyChange(byte[] before, byte[] after, ulong now, bool allowExpiredPredecessor,
        bool allowExpiredRecovery = false)
    {
        static JsonObject ReadPolicy(byte[] document)
        {
            using var policy = JsonDocument.Parse(document);
            ConfigurationStore.Unique(policy.RootElement);
            return JsonNode.Parse(document)?.AsObject() ?? throw new InvalidDataException("Invalid renewal policy");
        }

        var previous = ReadPolicy(before);
        var next = ReadPolicy(after);
        ulong oldRevision = previous["revision"]!.GetValue<ulong>();
        ulong previousIssued = previous["issued_at"]!.GetValue<ulong>();
        ulong previousExpiry = previous["expires_at"]!.GetValue<ulong>();
        ulong nextIssued = next["issued_at"]!.GetValue<ulong>();
        ulong nextExpiry = next["expires_at"]!.GetValue<ulong>();
        if (oldRevision == ulong.MaxValue || next["revision"]!.GetValue<ulong>() != oldRevision + 1 ||
            (!allowExpiredPredecessor && previousExpiry <= now) || nextIssued > now || nextIssued < previousIssued ||
            (!allowExpiredRecovery && nextIssued >= previousExpiry) || nextExpiry <= previousExpiry || nextExpiry <= now)
            return false;
        foreach (string key in new[] { "revision", "issued_at", "expires_at" })
        {
            previous.Remove(key);
            next.Remove(key);
        }
        return JsonNode.DeepEquals(previous, next);
    }

    internal static bool UnchangedIndexedRenewal(byte[] history, ulong now) =>
        IndexedPolicyPair(history) is { } pair && IsIndexedTimeOnlyChange(pair.Previous, pair.Next, now, allowExpiredPredecessor: false);

    internal static bool MatchesIndexedAutomaticRenewal(byte[] history, AutomaticRenewalTarget target, ulong now,
        bool allowExpiredRecovery = false) =>
        IndexedPolicyPair(history) is { } pair &&
        Hash(pair.Previous).ToLowerInvariant() == target.PreviousPolicySha256 &&
        Hash(pair.Next).ToLowerInvariant() == target.PolicySha256 &&
        IsIndexedTimeOnlyChange(pair.Previous, pair.Next, now, allowExpiredPredecessor: true, allowExpiredRecovery);

    static CommercialCheckpointSettings? LoadConfiguredCheckpointCustodian(string root, string organization, string authorityId, string checkpoint)
    {
        string settingsPath = Path.Combine(root, "checkpoint-custodian-client.json");
        if (!File.Exists(settingsPath)) return null;
        var settings = JsonSerializer.Deserialize<CommercialCheckpointSettings>(Read(settingsPath, 8192, true), CommercialCheckpointClient.Json)
            ?? throw new Refusal("checkpoint_custodian_configuration_invalid");
        _ = settings.Validate();
        if (settings.OrganizationId != organization || settings.AuthorityId != authorityId ||
            !string.Equals(Path.GetFullPath(settings.CheckpointPath), Path.GetFullPath(checkpoint), StringComparison.OrdinalIgnoreCase))
            throw new Refusal("checkpoint_custodian_scope_mismatch");
        return settings;
    }

    internal static async Task RequireCurrentAutomaticCheckpoint(string root, AutomaticRenewalSettings delegation,
        AutomaticRenewalTarget target, CancellationToken stop)
    {
        var indexed = ReadInstalledIndexedAuthority(root, delegation.OrganizationId, delegation.AuthorityId)
            ?? throw new Refusal("automatic_renewal_requires_indexed_custody");
        if (indexed.TrustAnchorSha256 != delegation.TrustAnchorSha256)
            throw new Refusal("automatic_renewal_authority_mismatch");
        var settings = LoadConfiguredCheckpointCustodian(root, delegation.OrganizationId, delegation.AuthorityId, indexed.Checkpoint)
            ?? throw new Refusal("checkpoint_custodian_configuration_required");
        RequireConfiguredStartupCustodian(indexed.StartupCustodian, settings,
            delegation.CustodianServerCertificateSha256 ?? throw new Refusal("automatic_renewal_requires_indexed_custody"));
        byte[] local = Read(indexed.Checkpoint, 65536, false);
        var expected = JsonSerializer.Deserialize<IndexedCheckpoint>(local, CommercialCheckpointClient.Json);
        if (expected is not { Valid: true } || expected.Revision != target.PreviousRevision)
            throw new Refusal("checkpoint_mirror_invalid");
        using var identity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateSha256);
        using var client = new CommercialCheckpointClient(settings, identity);
        if (await client.ReadAsync(stop) != expected ||
            !CryptographicOperations.FixedTimeEquals(local, Read(indexed.Checkpoint, 65536, false)))
            throw new Refusal("checkpoint_custodian_divergence");
    }

    private static void RequireConfiguredStartupCustodian(InstalledStartupCustodian? startup,
        CommercialCheckpointSettings settings, string expectedServerPin)
    {
        var endpoint = settings.Validate();
        if (startup is null || settings.ServerCertificateSha256 != expectedServerPin ||
            !Equal(startup.ServerCertificateSha256, settings.ServerCertificateSha256) ||
            !Equal(startup.ClientCertificateSha256, settings.ClientCertificateSha256) ||
            startup.Port != endpoint.Port ||
            !(string.Equals(startup.Host, endpoint.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                System.Net.IPAddress.TryParse(startup.Host, out var installed) &&
                System.Net.IPAddress.TryParse(endpoint.IdnHost, out var configured) && installed.Equals(configured)))
            throw new Refusal("automatic_renewal_custody_changed");
    }

    /// <summary>Mirrors an observed independent decision after staging the exact signed history.</summary>
    static async Task<byte[]?> ReconcileIndexedCheckpoint(string root, string organization, string authorityId, string checkpoint,
        byte[] expectedFloor, byte[] expectedEngineConfiguration, CommercialPolicyAuthoringApi.IndexedPublication publication,
        string operation, string actor, string reason, CancellationToken stop, string? expectedCustodianPin = null,
        AutomaticRenewalTarget? automatic = null, IndexedPolicyChange? change = null)
    {
        var settings = LoadConfiguredCheckpointCustodian(root, organization, authorityId, checkpoint);
        if (change is not null) expectedCustodianPin = change.CustodianServerPin;
        if (expectedCustodianPin is not null)
        {
            if (settings is null) throw new Refusal("checkpoint_custodian_configuration_required");
            var indexed = ReadInstalledIndexedAuthority(root, organization, authorityId)
                ?? throw new Refusal("automatic_renewal_requires_indexed_custody");
            RequireConfiguredStartupCustodian(indexed.StartupCustodian, settings, expectedCustodianPin);
        }
        if (settings is null) return null;

        var before = JsonSerializer.Deserialize<IndexedCheckpoint>(expectedFloor, CommercialCheckpointClient.Json)
            ?? throw new Refusal("checkpoint_mirror_invalid");
        var target = new IndexedCheckpoint(publication.Revision, publication.PublicationSha256);
        if (!before.Valid || !target.Valid) throw new Refusal("checkpoint_mirror_invalid");
        if (change is not null && (!change.Quiesced || change.Target != target || before != change.Before && before != change.Target))
            throw new Refusal("indexed_policy_change_checkpoint_changed");
        if (!CryptographicOperations.FixedTimeEquals(expectedFloor, Read(checkpoint, 65536, false)) ||
            !CryptographicOperations.FixedTimeEquals(expectedEngineConfiguration, Read(EngineConfig(root), 65536, true)))
            throw new Refusal("checkpoint_mirror_scope_changed");
        using var identity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateSha256);
        using var client = new CommercialCheckpointClient(settings, identity);
        try
        {
            ulong now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            bool timeOnly = automatic is null ? UnchangedIndexedRenewal(publication.History, now) :
                MatchesIndexedAutomaticRenewal(publication.History, automatic, now);
            if (before.Revision != ulong.MaxValue && target.Revision == before.Revision + 1 &&
                (timeOnly || change is not null))
            {
                if (change is null)
                {
                    var intent = new IndexedCheckpointIntent(organization, authorityId, before, target, publication.PolicySha256);
                    string intentPath = Path.Combine(root, $"indexed-checkpoint-intent-{target.PublicationSha256}.json");
                    StageImmutableHistory(root, intentPath, JsonSerializer.SerializeToUtf8Bytes(intent, CommercialCheckpointClient.Json));
                }
                Audit(root, operation, change is null ? "indexed-custodian-renewal-requested" : "indexed-custodian-policy-change-requested", actor, reason);
                await client.AdvanceAsync(before, target, publication.History, stop);
            }
            else
            {
                var observed = await client.ReadAsync(stop);
                if (observed == before && before != target) return expectedFloor;
                if (observed != target) throw new Refusal("checkpoint_custodian_divergence");
            }
        }
        catch (HttpRequestException) { throw new Refusal("checkpoint_custodian_unavailable"); }

        Audit(root, operation, "indexed-custodian-confirmed", actor, reason);
        if (!CryptographicOperations.FixedTimeEquals(expectedFloor, Read(checkpoint, 65536, false)) ||
            !CryptographicOperations.FixedTimeEquals(expectedEngineConfiguration, Read(EngineConfig(root), 65536, true)))
            throw new Refusal("checkpoint_mirror_scope_changed");
        if (before == target) return expectedFloor;

        // The custodian has committed this exact digest. A retry can recover
        // after the response was lost or a local replacement was interrupted.
        byte[] mirror = JsonSerializer.SerializeToUtf8Bytes(target, CommercialCheckpointClient.Json);
        string directory = Path.GetDirectoryName(checkpoint) ?? throw new Refusal("checkpoint_mirror_invalid");
        StorageSecurity.Verify(directory, false);
        string temporary = Path.Combine(directory, ".checkpoint-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            Write(temporary, mirror);
            if (!MoveIndexedFile(temporary, checkpoint, MoveReplaceExisting | MoveWriteThrough))
                throw new IOException("Checkpoint mirror replacement was not confirmed", new Win32Exception(Marshal.GetLastWin32Error()));
            if (!CryptographicOperations.FixedTimeEquals(mirror, Read(checkpoint, 65536, false)))
                throw new Refusal("checkpoint_mirror_unconfirmed");
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
        Audit(root, operation, "indexed-checkpoint-mirrored", actor, reason);
        return mirror;
    }
}
