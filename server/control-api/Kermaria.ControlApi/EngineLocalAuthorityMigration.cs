using System.Globalization;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record LocalAuthorityMigrationReceipt(string Organization, string OldAuthority, ulong OldRevision,
        string OldPolicySha256, string OldCheckpointSha256, string EngineSha256, ulong ConfigurationRevision, string NewAuthority);

    // Signed package maintenance only. The authenticated Web application
    // must be stopped so it cannot concurrently save or apply different rights.
    internal static async Task MigrateLocalAuthority(string expectedPolicySha256, bool apply)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        RequireLocalSystemForPackageMaintenance();
        if (!CommercialCheckpointClient.Digest(expectedPolicySha256))
            throw new Refusal("explicit_predecessor_digest_required");
        using var management = new ServiceController("KermariaVpnServerManagement");
        if (management.Status != ServiceControllerStatus.Stopped)
            throw new Refusal("local_authority_migration_requires_management_stopped");

        string root = OfflinePackageRoot();
        var store = new ConfigurationStore(root);
        RequireEngineRestartAvailable(root, store);
        if (LoadAutomaticRenewalSettings(root) is not null || LoadAutomaticRenewalIntent(root) is not null ||
            File.Exists(Path.Combine(root, "checkpoint-custodian-client.json")))
            throw new Refusal("local_authority_migration_requires_unmanaged_legacy_custody");
        var previous = ReadOwnedEngineConfiguration(root);
        var package = ReadRestartPackage(root, previous.Ownership);
        using var config = JsonDocument.Parse(previous.Engine);
        var profile = config.RootElement;
        var authority = profile.GetProperty("production_authority");
        if (authority.TryGetProperty("publication_directory", out _) || profile.TryGetProperty("startup_checkpoint_custodian", out _))
            throw new Refusal("local_authority_migration_does_not_replace_independent_custody");
        string organization = profile.GetProperty("policy_organization").GetString()!;
        string oldAuthority = InstalledCatalogAuthority(root, organization) ?? throw new Refusal("existing_authority_unavailable");
        if (CommercialPolicyAuthoringApi.HasAutomaticRenewalIssuer(root, oldAuthority))
            throw new Refusal("existing_authority_can_use_local_renewal");
        string actor = AdministratorAccess.Load(root)?.AdministratorId ?? throw new Refusal("administrator_not_configured");
        var policyPath = profile.GetProperty("policy_document").GetString()!;
        var checkpointPath = authority.GetProperty("checkpoint").GetString()!;
        var anchorPath = authority.GetProperty("trust_anchor").GetString()!;
        byte[] policyBytes = Read(policyPath, CommercialPolicyDocumentLimit, false);
        byte[] checkpointBytes = Read(checkpointPath, 65536, false);
        byte[] anchorBytes = Read(anchorPath, 65536, false);
        var checkpoint = JsonSerializer.Deserialize<IndexedCheckpoint>(checkpointBytes, CommercialCheckpointClient.Json)
            ?? throw new Refusal("authority_migration_checkpoint_missing");
        string anchorHash = authority.GetProperty("trust_anchor_sha256").GetString()!;
        var current = CommercialPolicyAuthoringApi.ReadConfirmedPublicationHead(root, organization, oldAuthority,
            checked(checkpoint.Revision + 1));
        if (!checkpoint.Valid || checkpoint.Revision is < 1 or >= 255 ||
            current.Revision != checkpoint.Revision || current.PublicationSha256 != checkpoint.PublicationSha256 ||
            current.PolicySha256 != expectedPolicySha256 || !Equal(Hash(policyBytes), expectedPolicySha256) ||
            !Equal(Hash(anchorBytes), anchorHash) || !Equal(current.TrustSha256, anchorHash))
            throw new Refusal("authority_migration_predecessor_changed");
        await CheckEngineConfiguration(package, EngineConfig(root), "--check-authority-migration-source");
        var configuration = store.Read();
        if (!configuration.Organizations.Any(item => item.Id == organization) ||
            !configuration.Hubs.Any(item => item.OrganizationId == organization))
            throw new Refusal("authority_migration_organization_unavailable");
        if (!apply)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { status = "predecessor-verified", organization,
                previousRevision = checkpoint.Revision, previousPolicySha256 = expectedPolicySha256, applied = false }));
            return;
        }

        string migrationFile = Path.Combine(root, "local-authority-migration-" + expectedPolicySha256 + ".json");
        var receipt = new LocalAuthorityMigrationReceipt(organization, oldAuthority, checkpoint.Revision,
            expectedPolicySha256, Hash(checkpointBytes), previous.Ownership.EngineConfigSha256, configuration.Revision,
            "authority-" + Guid.NewGuid().ToString("N"));
        // An interrupted cutover requires checking its journal before another
        // attempt. Never create a second new trust chain for the same predecessor.
        Write(migrationFile, JsonSerializer.SerializeToUtf8Bytes(receipt));
        const string reason = "Approved migration of existing VPN rights to the server's local signing authority";
        var localAccounts = new LocalHubAccounts(root);
        string hubId = configuration.Hubs.First(item => item.OrganizationId == organization).Id;
        string accountRevision = localAccounts.Read(organization, hubId).Revision;
        using var accountLock = localAccounts.LockForRevision(organization, hubId, accountRevision, store);
        using var preparation = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        string newPolicySha256 = await CommercialPolicyAuthoringApi.PrepareLocalAuthorityMigration(root, store,
            organization, receipt.NewAuthority, actor, hubId, accountRevision, localAccounts, policyBytes, anchorBytes,
            RunPolicyAuthority, preparation.Token);
        if (store.Read().Revision != receipt.ConfigurationRevision || Owner(root) != previous.Ownership ||
            !Equal(Hash(Read(checkpointPath, 65536, false)), receipt.OldCheckpointSha256) ||
            !Equal(Hash(Read(policyPath, CommercialPolicyDocumentLimit, false)), receipt.OldPolicySha256) ||
            !Equal(Hash(Read(anchorPath, 65536, false)), anchorHash))
            throw new Refusal("authority_migration_predecessor_changed");
        EnsureNoPendingPolicyTransition(root);
        var input = new TransitionRequest(organization, receipt.NewAuthority, reason,
            ExpectedPolicySha256: newPolicySha256, StartWhenStopped: true);
        var plan = await PrepareTransitionPlan(input, store, root, actor, receipt.OldCheckpointSha256,
            preparation.Token, localAuthorityMigration: true);
        string operation = Path.GetFileName(plan.Directory)["transition-".Length..];
        Write(Path.Combine(plan.Directory, "authority-migration.json"), JsonSerializer.SerializeToUtf8Bytes(receipt));
        var outcome = await ApplyTransitionPlan(plan, operation, CancellationToken.None);
        if (outcome is not IValueHttpResult { Value: { } result } ||
            !JsonSerializer.SerializeToElement(result).TryGetProperty("engineVerified", out var observed) || observed.ValueKind != JsonValueKind.True)
            throw new Refusal("authority_migration_engine_not_verified");
        var scope = ReadEngineObservationScope(root);
        if (!await WaitForObservedEngine(scope, (plan.Revision.ToString(CultureInfo.InvariantCulture), plan.PolicySha256)))
            throw new Refusal("authority_migration_listeners_not_verified");
        using var delegation = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var settings = await ConfigureAutomaticRenewal(root, store, new(organization, receipt.NewAuthority, true,
            AcceptServiceRestart: true, RecoverAfterExpiry: true), actor, reason, () => { }, delegation.Token);
        if (settings is not { Enabled: true, LocalCustody: true, RecoverAfterExpiry: true })
            throw new Refusal("authority_migration_renewal_not_confirmed");
        Console.WriteLine(JsonSerializer.Serialize(new { status = "applied", operation, organization,
            policyRevision = plan.Revision, policySha256 = plan.PolicySha256, automaticRenewal = true, engineVerified = true }));
    }
}

public static partial class CommercialPolicyAuthoringApi
{
    private static Policy ReadMigrationPolicy(byte[] bytes) =>
        ReadUniqueJson(bytes).Deserialize<Policy>(PolicyJson) ?? throw new InvalidDataException("Policy unavailable");

    internal static byte[] BuildLocalAuthorityMigrationCandidate(byte[] previous, string organization,
        IReadOnlyDictionary<string, string> target)
    {
        var installed = ReadUniqueJson(previous);
        var oldAuthority = installed.GetProperty("production_authority");
        byte[] oldPolicyBytes = PublicFile(installed.GetProperty("policy_document").GetString()!, 1048576);
        byte[] oldAnchorBytes = PublicFile(oldAuthority.GetProperty("trust_anchor").GetString()!, 65536);
        var oldPolicy = ReadMigrationPolicy(oldPolicyBytes);
        var newPolicy = ReadMigrationPolicy(PublicFile(target["document"], 1048576));
        ValidateExpiredRecoveryPolicy(oldPolicy, newPolicy);
        var oldAnchor = ReadUniqueJson(oldAnchorBytes);
        var anchor = ReadUniqueJson(PublicFile(target["trustAnchor"], 65536));
        var retiredKeys = DigestList(oldAnchor.GetProperty("excluded_authority_sha256")).Append(
            Hash(PublicFile(installed.GetProperty("policy_public_key").GetString()!, 32))).ToHashSet(StringComparer.Ordinal);
        if (oldAnchor.GetProperty("authority_id").GetString() == anchor.GetProperty("authority_id").GetString() ||
            target["trustAnchorSha256"] == oldAuthority.GetProperty("trust_anchor_sha256").GetString() ||
            !retiredKeys.IsSubsetOf(DigestList(anchor.GetProperty("excluded_authority_sha256"))) ||
            !DigestList(oldAnchor.GetProperty("required_revoked_subjects")).ToHashSet(StringComparer.Ordinal)
                .IsSubsetOf(DigestList(anchor.GetProperty("required_revoked_subjects"))))
            throw new InvalidDataException("Migration trust does not retain the predecessor exclusions and revocations");
        // All executable, listener, certificate, organization and journal paths
        // come from the current engine config. Only the signed authority changes.
        return BuildPolicyTransitionCandidateCore(previous, organization, target, changeAuthority: true);
    }

    internal static async Task<string> PrepareLocalAuthorityMigration(string root, ConfigurationStore store,
        string organization, string authority, string actor, string hub, string accountRevision, LocalHubAccounts accounts,
        byte[] oldPolicyBytes, byte[] oldAnchorBytes, Func<byte[], CancellationToken, Task<byte[]>> runner, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var current = ReadMigrationPolicy(oldPolicyBytes);
        var oldAnchor = ReadUniqueJson(oldAnchorBytes);
        if (current.LabOnly || current.OrganizationId != organization || current.Revision is < 1 or >= 255 ||
            oldAnchor.GetProperty("organization_id").GetString() != organization)
            throw new InvalidDataException("Invalid migration scope");
        var before = await CaptureRenewalInputs(root, hub, accountRevision, current, store, accounts, stop);
        var revoked = DigestList(oldAnchor.GetProperty("required_revoked_subjects"))
            .Concat(current.RevokedSubjects).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        var excluded = DigestList(oldAnchor.GetProperty("excluded_authority_sha256"))
            .Append(Hash(JsonOctets(oldAnchor.GetProperty("issuer_public_key"), 32))).Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal).ToArray();
        var revocations = new RevocationReview("Local authority migration with retained VPN permissions", excluded, revoked);
        string authorityRoot = Path.Combine(root, "policy-authority");
        string binding = Hash(Encoding.UTF8.GetBytes("KERMARIA-LOCAL-AUTHORITY-MIGRATION-V1\0" + organization + "\0" +
            authority + "\0" + Hash(oldAnchorBytes) + "\0" + Hash(oldPolicyBytes)));
        using var identity = WindowsIdentity.GetCurrent();
        string custodian = identity.User?.Value ?? throw new InvalidDataException("Missing custodian identity");
        var (issuer, publicKey, _) = PrepareAuthorityStorage(authorityRoot, new AuthoritySelection(organization, authority), actor);
        var directory = AuthorityDirectory(authorityRoot, authority);
        Checkpoint? floor = null;
        string? history = null, trustPath = null, trustSha = null;
        string digest = "";
        async Task<JsonElement> Run(object request) => ReadUniqueJson(await runner(JsonSerializer.SerializeToUtf8Bytes(request, CliJson), stop));
        async Task Publish(AuthoringRequest request)
        {
            var review = await Run(Payload(request, authorityRoot, actor, false, null));
            string confirmation = review.GetProperty("confirmationSha256").GetString()!;
            if (!IsPolicyDigest(confirmation) || review.GetProperty("policySha256").GetString() != digest)
                throw new InvalidDataException("Authority signer rejected the reviewed migration");
            await Run(Payload(request, authorityRoot, actor, true, confirmation));
        }
        for (ulong revision = 1; revision <= current.Revision + 1; revision++)
        {
            ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            // The engine keeps the existing replay journal. Only the final
            // successor will be installed. Earlier staging revisions deny access.
            var policy = revision <= current.Revision
                ? CreateInitialDenyPolicy(organization, now, now + 7 * 24 * 60 * 60) with { Revision = revision, RevokedSubjects = revoked }
                : current with { Revision = revision, IssuedAt = now, ExpiresAt = now + 7 * 24 * 60 * 60 };
            digest = (await Run(new { action = "hash_policy", policy })).GetProperty("policySha256").GetString()!;
            if (!IsPolicyDigest(digest)) throw new InvalidDataException("Invalid migration policy digest");
            var approval = new Approval(3, "PRODUCTION_NEW_INSTALLATION", revision == 1 ? "CREATE_ISSUER" : "ADVANCE",
                authority, organization, actor, custodian, now, now + 120, digest, binding,
                revision == 1 ? null : Hash(PublicFile(publicKey, 32)), floor, HashRevocationReview(revocations),
                excluded, revoked, policy.ExpiresAt);
            if (revision == 1)
            {
                await Publish(new AuthoringRequest("create_issuer", new IssuerRequest(policy, approval, issuer, publicKey), null));
                approval = approval with { Operation = "GENESIS", PublicKeySha256 = Hash(PublicFile(publicKey, 32)) };
            }
            await Publish(new AuthoringRequest("publish", null,
                new PublicationRequest(policy, approval, issuer, publicKey, history, trustPath, trustSha)));
            var plan = await PlanPlacement(authorityRoot, new PlaceTrustRequest(organization, authority, revision, true, digest, trustSha),
                runner, stop);
            var selection = new TrustSelection(organization, authority, plan.TrustPath, plan.TrustSha256,
                plan.CheckpointPath, plan.CheckpointSha256, true);
            await RegisterLocalTrust(authorityRoot, selection, plan, actor, runner, stop);
            floor = ReadUniqueJson(plan.CheckpointBytes).Deserialize<Checkpoint>(CliJson)
                ?? throw new InvalidDataException("Migration publication checkpoint unavailable");
            history = plan.HistoryPath;
            trustPath = plan.TrustPath;
            trustSha = plan.TrustSha256;
        }
        var after = await CaptureRenewalInputs(root, hub, accountRevision, current, store, accounts, stop);
        if (!SameRenewalInputs(before.Inputs, after.Inputs)) throw new InvalidDataException("VPN access inputs changed during migration");
        return digest;
    }
}
