using System.ComponentModel;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class CommercialPolicyAuthoringApi
{
    private sealed record InitialProtectionInput(string OrganizationId, ulong ExpectedConfigurationRevision, bool ConfirmLocalCustody);
    private sealed record InitialProtectionIntent(string Version, string OrganizationId, string AuthorityId, string Actor, DateTimeOffset RequestedAt);
    private const string InitialProtectionVersion = "kermaria-initial-protection-v1";

    private static (string IssuerPath, string PublicKeyPath, string Publications) PrepareAuthorityStorage(
        string root, AuthoritySelection selection, string actor)
    {
        if (!OperatingSystem.IsWindows() || !Id(selection.AuthorityId) || !Id(selection.OrganizationId))
            throw new InvalidDataException("explicit organization and authority required");
        StorageSecurity.EnsurePrivateDirectory(root, machineOwned: true);
        StorageSecurity.EnsurePrivateDirectory(Path.Combine(root, "authorities"), machineOwned: true);
        string directory = AuthorityDirectory(root, selection.AuthorityId);
        StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
        string catalogPath = Path.Combine(directory, "authority.json");
        if (File.Exists(catalogPath))
        {
            if (Catalog(root, selection.AuthorityId).OrganizationId != selection.OrganizationId)
                throw new InvalidDataException("authority belongs to another organization");
        }
        else
        {
            var catalog = new AuthorityCatalog("kermaria-authority-catalog-v1", selection.OrganizationId, selection.AuthorityId, actor);
            ImmutablePublicFile(catalogPath, JsonSerializer.SerializeToUtf8Bytes(catalog, InputJson));
        }

        string issuer = AuthorityIssuerPath(directory);
        if (!File.Exists(Path.Combine(directory, "issuer.dpapi")) && Directory.Exists(Path.Combine(directory, "publications")))
            throw new InvalidDataException("Legacy publication storage requires explicit administrative review; no automatic migration");
        CustodianStorage(Path.GetDirectoryName(issuer)!, true, !File.Exists(issuer));
        if (File.Exists(issuer)) CustodianStorage(issuer, false, false);
        string publications = PublicationDirectory(directory);
        CustodianStorage(publications, true, true);
        CustodianStorage(Path.Combine(publications, "issuer.lock"), false, true);
        return (issuer, Path.Combine(directory, "issuer.pub"), publications);
    }

    private static string? InitialProtectionConflict(ProductConfiguration configuration, InitialProtectionInput input)
    {
        if (!input.ConfirmLocalCustody || !Id(input.OrganizationId)) return "initial_protection_confirmation_required";
        if (configuration.Revision != input.ExpectedConfigurationRevision) return "configuration_revision_changed";
        if (!configuration.Organizations.Any(x => x.Id == input.OrganizationId) ||
            !configuration.Hubs.Any(x => x.OrganizationId == input.OrganizationId))
            return "initial_protection_requires_hub";
        if (configuration.TrustAnchors.Any(x => x.Purpose == "data-policy"))
            return "initial_protection_existing_trust";
        return null;
    }

    private static bool HasPriorAuthorityStorage(string root, InitialProtectionIntent? intent)
    {
        if (!Directory.Exists(root)) return false;
        StorageSecurity.Verify(root, false);
        if (Directory.EnumerateFiles(root).Any(path => Path.GetFileName(path) != "initial-protection.json"))
            return true;
        foreach (string directory in Directory.EnumerateDirectories(root))
        {
            StorageSecurity.Verify(directory, false);
            switch (Path.GetFileName(directory))
            {
                case "authorities":
                case "independent-anchors":
                case "independent-checkpoints":
                    if (Directory.EnumerateFileSystemEntries(directory).Any(path =>
                        intent is null || !string.Equals(Path.GetFileName(path), intent.AuthorityId, StringComparison.Ordinal) ||
                        !Directory.Exists(path)))
                        return true;
                    break;
                default:
                    return true;
            }
        }
        return false;
    }

    internal static Policy CreateInitialDenyPolicy(string organization, ulong issuedAt, ulong expiresAt) =>
        new(2, false, organization, 1, issuedAt, expiresAt, 64, 64, [], [], [], null, []);

    private static Approval CreateInitialProtectionApproval(Policy policy, string authority, string actor, string custodian,
        string policyDigest, string deploymentBinding)
    {
        var revocations = new RevocationReview("First installation with denied VPN access", [], []);
        return new Approval(3, "PRODUCTION_NEW_INSTALLATION", "CREATE_ISSUER", authority, policy.OrganizationId,
            actor, custodian, policy.IssuedAt, policy.IssuedAt + 120, policyDigest, deploymentBinding, null, null,
            HashRevocationReview(revocations), [], [], policy.ExpiresAt);
    }

    private static async Task SignInitialPolicy(string root, InitialProtectionIntent intent, string actor, string issuer, string publicKey,
        string deploymentBinding, string custodian, Func<byte[], CancellationToken, Task<byte[]>> runner, CancellationToken stop)
    {
        async Task<JsonElement> Run(object payload) =>
            ReadUniqueJson(await runner(JsonSerializer.SerializeToUtf8Bytes(payload, CliJson), stop));

        ulong now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var policy = CreateInitialDenyPolicy(intent.OrganizationId, now, now + 7 * 24 * 60 * 60);
        string hash = (await Run(new { action = "hash_policy", policy })).GetProperty("policySha256").GetString() ?? "";
        if (!IsPolicyDigest(hash)) throw new InvalidDataException("policy digest unavailable");
        var approval = CreateInitialProtectionApproval(policy, intent.AuthorityId, actor, custodian, hash, deploymentBinding);
        async Task Execute(AuthoringRequest request)
        {
            var prepared = await Run(Payload(request, root, actor, false, null));
            string confirmation = prepared.GetProperty("confirmationSha256").GetString() ?? "";
            if (!IsPolicyDigest(confirmation) || prepared.GetProperty("policySha256").GetString() != hash)
                throw new InvalidDataException("signer review inconsistent");
            await Run(Payload(request, root, actor, true, confirmation));
        }

        if (!File.Exists(issuer) && !File.Exists(publicKey))
            await Execute(new AuthoringRequest("create_issuer", new IssuerRequest(policy, approval, issuer, publicKey), null));
        byte[] key = PublicFile(publicKey, 32);
        if (key.Length != 32 || !File.Exists(issuer)) throw new InvalidDataException("incomplete authority output");
        var genesis = approval with { Operation = "GENESIS", PublicKeySha256 = Hash(key) };
        await Execute(new AuthoringRequest("publish", null, new PublicationRequest(policy, genesis, issuer, publicKey, null, null, null)));
    }

    private static async Task<(string? AuthorityId, string? Error)> InitializeProtection(ConfigurationStore store, string root, InitialProtectionInput input,
        string actor, Func<byte[], CancellationToken, Task<byte[]>> runner, CancellationToken stop)
    {
        if (InitialProtectionConflict(store.Read(), input) is { } conflict)
            return (null, conflict);
        if (!OperatingSystem.IsWindows())
            return (null, "windows_required");

        string engineRoot = Path.GetDirectoryName(root)!;
        string intentPath = Path.Combine(root, "initial-protection.json");
        var intent = File.Exists(intentPath) ?
            ReadUniqueJson(PublicFile(intentPath, 8192)).Deserialize<InitialProtectionIntent>(InputJson) : null;
        if (intent is not null && (intent.Version != InitialProtectionVersion || intent.OrganizationId != input.OrganizationId ||
            !Id(intent.AuthorityId)))
            return (null, "initial_protection_existing_trust");
        if (HasPriorAuthorityStorage(root, intent) || ConfigurationStore.IsHaManaged(engineRoot) ||
            EngineProvisionApi.HasPendingIndexedPolicyChange(engineRoot) || EngineProvisionApi.HasEngineProvisioning(engineRoot))
            return (null, "initial_protection_existing_trust");

        if (intent is null)
        {
            // Verify the signed tool before persisting an intent. Unpackaged hosts
            // can display the assistant without provisioning any signing state.
            var probePolicy = CreateInitialDenyPolicy(input.OrganizationId, 1, 2);
            await runner(JsonSerializer.SerializeToUtf8Bytes(new { action = "hash_policy", policy = probePolicy }, CliJson), stop);
            if (InitialProtectionConflict(store.Read(), input) is { } changed)
                return (null, changed);
            StorageSecurity.EnsurePrivateDirectory(root, machineOwned: true);
            intent = new InitialProtectionIntent(InitialProtectionVersion, input.OrganizationId, Guid.NewGuid().ToString("N"), actor, DateTimeOffset.UtcNow);
            ImmutablePublicFile(intentPath, JsonSerializer.SerializeToUtf8Bytes(intent, InputJson));
        }

        string organization = intent.OrganizationId;
        string authority = intent.AuthorityId;
        string directory = AuthorityDirectory(root, authority);
        // Bind the chain to this installation's new authority without making a client profile a prerequisite.
        string deploymentBinding = Hash(Encoding.UTF8.GetBytes("KERMARIA-INITIAL-DEPLOYMENT-V1\0" + organization + "\0" + authority));
        using var identity = WindowsIdentity.GetCurrent();
        string custodian = identity.User?.Value ?? throw new InvalidDataException("custodian identity unavailable");
        var (issuer, publicKey, _) = PrepareAuthorityStorage(root, new AuthoritySelection(organization, authority), intent.Actor);
        object? publication = LatestPublication(directory, organization, authority);
        if (publication is null)
        {
            if (LatestRegistration(directory) is not null) throw new InvalidDataException("established trust cannot be replaced");
            await SignInitialPolicy(root, intent, actor, issuer, publicKey, deploymentBinding, custodian, runner, stop);
            publication = LatestPublication(directory, organization, authority) ?? throw new InvalidDataException("first publication unavailable");
        }
        var latest = JsonSerializer.SerializeToElement(publication);
        var policy = latest.GetProperty("policy").Deserialize<Policy>(InputJson) ?? throw new InvalidDataException("initial policy unavailable");
        var denyPolicy = CreateInitialDenyPolicy(organization, policy.IssuedAt, policy.ExpiresAt);
        if (latest.GetProperty("revision").GetUInt64() != 1 || latest.GetProperty("profileSha256").GetString() != deploymentBinding ||
            !JsonElement.DeepEquals(JsonSerializer.SerializeToElement(policy, PolicyJson), JsonSerializer.SerializeToElement(denyPolicy, PolicyJson)))
            throw new InvalidDataException("existing policy differs from the initial deny policy");
        if (InitialProtectionConflict(store.Read(), input) is { } revisionChanged)
            return (null, revisionChanged);

        var request = new PlaceTrustRequest(organization, authority, 1, true,
            latest.GetProperty("policySha256").GetString(), latest.GetProperty("trustReviewSha256").GetString());
        var plan = await PlanPlacement(root, request, runner, stop);
        var expectedTrust = new TrustSelection(organization, authority, plan.TrustPath, plan.TrustSha256,
            plan.CheckpointPath, plan.CheckpointSha256, true);
        var registration = LatestRegistration(directory);
        if (registration is null)
            await RegisterLocalTrust(root, expectedTrust, plan, actor, runner, stop);
        else if (registration.Selection != expectedTrust)
            return (null, "initial_protection_existing_trust");

        var verified = await InspectAuthority(root, authority, runner, stop);
        if (!verified.EnginePreparationReady || LatestRegistration(directory)?.Selection != expectedTrust)
            throw new InvalidDataException("initial trust could not be confirmed");
        return (authority, null);
    }

    // The caller holds the engine policy gate while selecting or creating protection.
    internal static async Task<(Dictionary<string, string>? Files, string? Error)> ResolveManagedPreparationProtection(
        ConfigurationStore store, string root, string organization, ulong revision, bool initializeLocal,
        string actor, Func<byte[], CancellationToken, Task<byte[]>> runner, CancellationToken stop)
    {
        if (store.Read().Revision != revision) return (null, "configuration_revision_changed");
        if (initializeLocal)
        {
            var initial = await InitializeProtection(store, root, new(organization, revision, ConfirmLocalCustody: true), actor, runner, stop);
            if (initial.AuthorityId is not { } authority) return (null, initial.Error);
            return (await ResolveEnginePolicy(root, organization, authority, runner, stop), null);
        }

        string catalog = Path.Combine(root, "authorities");
        if (!Directory.Exists(catalog)) return (null, "setup_protection_selection_required");
        StorageSecurity.Verify(catalog, false);
        var entries = Directory.EnumerateDirectories(catalog).Take(257).ToArray();
        if (entries.Length > 256) throw new InvalidDataException("authority inventory too large");
        string? selectedAuthority = null;
        foreach (string entry in entries)
        {
            string authority = Path.GetFileName(entry);
            if (Catalog(root, authority).OrganizationId != organization) continue;
            // A temporarily unavailable authority can still hold a newer revocation history.
            if (selectedAuthority is not null) return (null, "setup_protection_selection_required");
            selectedAuthority = authority;
        }
        if (selectedAuthority is null) return (null, "setup_protection_selection_required");
        var state = await InspectAuthority(root, selectedAuthority, runner, stop);
        if (!state.EnginePreparationReady) return (null, "setup_protection_selection_required");
        var trust = JsonSerializer.SerializeToElement(state.IndependentTrust);
        if (trust.TryGetProperty("indexed", out var mode) && mode.ValueKind == JsonValueKind.True)
            return (null, "setup_protection_indexed_required");
        return (ResolveEnginePolicySnapshot(state, organization, selectedAuthority), null);
    }

    internal static bool ProtectionStorageFailure(Exception error) => error is IOException or UnauthorizedAccessException or InvalidDataException or
        JsonException or KeyNotFoundException or InvalidOperationException or Win32Exception or System.Security.SecurityException or
        System.Security.Cryptography.CryptographicException or FormatException or ArgumentException or OverflowException;

    private static void MapInitialProtection(WebApplication app, ConfigurationStore store, string root, Func<string> actor,
        Func<byte[], CancellationToken, Task<byte[]>> runner)
    {
        app.MapPost("/api/v1/engine-setup/initial-protection", async (HttpContext context) =>
        {
            string who = actor();
            _ = Session(context, who);
            var input = await Read<InitialProtectionInput>(context);
            return await EngineProvisionApi.WithEnginePolicyGate(async () =>
            {
                try
                {
                    var initial = await InitializeProtection(store, root, input, who, runner, context.RequestAborted);
                    return initial.Error is { } error ? Results.Conflict(new { error }) :
                        Results.Ok(new { state = "ready_for_preparation", authorityId = initial.AuthorityId, engineApplied = false });
                }
                catch (Exception error) when (ProtectionStorageFailure(error))
                {
                    app.Logger.LogWarning("Initial VPN protection for {Organization} could not be verified ({FailureType}).",
                        input.OrganizationId, error.GetType().Name);
                    return Results.Conflict(new { error = "initial_protection_unavailable" });
                }
            }, context.RequestAborted);
        });
    }
}
