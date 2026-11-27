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
    internal sealed record InstalledIndexedAuthority(string History, string Directory, string TrustAnchor,
        string TrustAnchorSha256, string Checkpoint, string ProfileSha256);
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
            return new(history, directory.GetString() ?? "", authority.GetProperty("trust_anchor").GetString() ?? "",
                authority.GetProperty("trust_anchor_sha256").GetString() ?? "", authority.GetProperty("checkpoint").GetString() ?? "",
                authority.GetProperty("profile_sha256").GetString() ?? "");
        }
        catch (Refusal error) { throw new InvalidDataException("Indexed policy scope unavailable", error); }
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveIndexedFile(string currentPath, string newPath, uint flags);

    internal static bool UnchangedIndexedRenewal(byte[] history, ulong now)
    {
        using var parsed = JsonDocument.Parse(history);
        var entries = parsed.RootElement;
        if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() < 2) return false;
        const int policyLimit = 1_048_576;

        static JsonObject Policy(JsonElement entry)
        {
            byte[] Decode(JsonElement bytes, int limit)
            {
                if (bytes.ValueKind != JsonValueKind.Array || bytes.GetArrayLength() is < 1 || bytes.GetArrayLength() > limit)
                    throw new InvalidDataException("Invalid signed renewal history");
                return bytes.EnumerateArray().Select(item => item.GetByte()).ToArray();
            }
            using var statement = JsonDocument.Parse(Decode(entry.GetProperty("document"), 8 * 1024 * 1024));
            Kermaria.Configuration.ConfigurationStore.Unique(statement.RootElement);
            byte[] document = Decode(statement.RootElement.GetProperty("policy_document"), policyLimit);
            using var policy = JsonDocument.Parse(document);
            Kermaria.Configuration.ConfigurationStore.Unique(policy.RootElement);
            return JsonNode.Parse(document)?.AsObject() ?? throw new InvalidDataException("Invalid renewal policy");
        }

        var previous = Policy(entries[entries.GetArrayLength() - 2]);
        var next = Policy(entries[entries.GetArrayLength() - 1]);
        ulong oldRevision = previous["revision"]!.GetValue<ulong>();
        ulong previousIssued = previous["issued_at"]!.GetValue<ulong>();
        ulong previousExpiry = previous["expires_at"]!.GetValue<ulong>();
        ulong nextIssued = next["issued_at"]!.GetValue<ulong>();
        if (oldRevision == ulong.MaxValue || next["revision"]!.GetValue<ulong>() != oldRevision + 1 ||
            previousExpiry <= now || nextIssued > now || nextIssued < previousIssued ||
            next["expires_at"]!.GetValue<ulong>() <= previousExpiry)
            return false;
        foreach (string key in new[] { "revision", "issued_at", "expires_at" })
        {
            previous.Remove(key);
            next.Remove(key);
        }
        return JsonNode.DeepEquals(previous, next);
    }

    /// <summary>Mirrors an observed independent decision after staging the exact signed history.</summary>
    static async Task<byte[]?> ReconcileIndexedCheckpoint(string root, string organization, string authorityId, string checkpoint,
        byte[] expectedFloor, byte[] expectedEngineConfiguration, CommercialPolicyAuthoringApi.IndexedPublication publication,
        string operation, string actor, string reason, CancellationToken stop)
    {
        string settingsPath = Path.Combine(root, "checkpoint-custodian-client.json");
        if (!File.Exists(settingsPath)) return null;
        var settings = JsonSerializer.Deserialize<CommercialCheckpointSettings>(Read(settingsPath, 8192, true), CommercialCheckpointClient.Json)
            ?? throw new Refusal("checkpoint_custodian_configuration_invalid");
        _ = settings.Validate();
        if (settings.OrganizationId != organization || settings.AuthorityId != authorityId ||
            !string.Equals(Path.GetFullPath(settings.CheckpointPath), Path.GetFullPath(checkpoint), StringComparison.OrdinalIgnoreCase))
            throw new Refusal("checkpoint_custodian_scope_mismatch");

        var before = JsonSerializer.Deserialize<IndexedCheckpoint>(expectedFloor, CommercialCheckpointClient.Json)
            ?? throw new Refusal("checkpoint_mirror_invalid");
        var target = new IndexedCheckpoint(publication.Revision, publication.PublicationSha256);
        if (!before.Valid || !target.Valid) throw new Refusal("checkpoint_mirror_invalid");
        using var identity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateSha256);
        using var client = new CommercialCheckpointClient(settings, identity);
        try
        {
            if (before.Revision != ulong.MaxValue && target.Revision == before.Revision + 1 &&
                UnchangedIndexedRenewal(publication.History, checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())))
            {
                var intent = new IndexedCheckpointIntent(organization, authorityId, before, target, publication.PolicySha256);
                string intentPath = Path.Combine(root, $"indexed-checkpoint-intent-{target.PublicationSha256}.json");
                StageImmutableHistory(root, intentPath, JsonSerializer.SerializeToUtf8Bytes(intent, CommercialCheckpointClient.Json));
                Audit(root, operation, "indexed-custodian-renewal-requested", actor, reason);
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
