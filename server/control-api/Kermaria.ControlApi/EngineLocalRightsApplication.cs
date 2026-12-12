using System.ServiceProcess;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record InstalledLocalRightsSource(string TrustPath, string TrustSha256, string CheckpointPath,
        byte[] CheckpointBytes, IndexedCheckpoint Floor, string ProfileSha256, string PolicySha256,
        int Port, string ControlTokenFile);
    private sealed record LocalRightsTransitionReceipt(string Directory, bool RestartAuthorized, bool LiveWithdrawal);

    private static InstalledLocalRightsSource? ReadInstalledLocalRightsSource(string root, string organization, string authorityId,
        string trustSha256, Owned owner)
    {
        byte[] bytes = Read(EngineConfig(root), 65536, true);
        if (!Equal(Hash(bytes), owner.EngineConfigSha256)) throw new Refusal("live_configuration_changed");
        using var json = JsonDocument.Parse(bytes);
        var configuration = json.RootElement;
        ConfigurationStore.Unique(configuration);
        var authority = configuration.GetProperty("production_authority");
        if (configuration.GetProperty("policy_organization").GetString() != organization ||
            CatalogAuthorityForHistory(root, authority.GetProperty("history").GetString()) != authorityId ||
            authority.TryGetProperty("publication_directory", out _) || configuration.TryGetProperty("startup_checkpoint_custodian", out _))
            return null;
        if (!CommercialCheckpointClient.Digest(trustSha256) || !ProductConfiguration.Id(authorityId) ||
            authority.GetProperty("trust_anchor_sha256").GetString() != trustSha256)
            throw new Refusal("confirmed_rights_application_scope_changed");

        string trustPath = authority.GetProperty("trust_anchor").GetString() ?? "";
        string checkpointPath = authority.GetProperty("checkpoint").GetString() ?? "";
        string catalog = Path.Combine(root, "policy-authority");
        string expectedTrust = Path.Combine(catalog, "independent-anchors", authorityId, trustSha256 + ".json");
        string checkpointDirectory = Path.Combine(catalog, "independent-checkpoints", authorityId);
        // Only placements made by this API belong to its same-machine workflow.
        if (!Local(trustPath) || !Local(checkpointPath) || !Equal(trustPath, expectedTrust) ||
            !Equal(Path.GetDirectoryName(checkpointPath) ?? "", checkpointDirectory))
            return null;
        VerifyAutomaticRenewalMachineStorage(Path.GetDirectoryName(trustPath)!, trustPath);
        VerifyAutomaticRenewalMachineStorage(checkpointDirectory, checkpointPath);
        byte[] checkpointBytes = Read(checkpointPath, 65536, false);
        var checkpoint = JsonSerializer.Deserialize<IndexedCheckpoint>(checkpointBytes, CommercialCheckpointClient.Json);
        string profile = authority.GetProperty("profile_sha256").GetString() ?? "";
        if (checkpoint is not { Valid: true } || !CommercialCheckpointClient.Digest(profile) ||
            !Equal(Hash(Read(trustPath, 65536, false)), trustSha256) ||
            !Equal(Path.GetFileName(checkpointPath), $"{checkpoint.Revision:00000000000000000000}-{Hash(checkpointBytes).ToLowerInvariant()}.json"))
            throw new Refusal("confirmed_rights_checkpoint_changed");
        var admin = configuration.GetProperty("administration");
        return new(trustPath, trustSha256, checkpointPath, checkpointBytes, checkpoint, profile,
            Hash(Read(configuration.GetProperty("policy_document").GetString()!, CommercialPolicyDocumentLimit, false)).ToLowerInvariant(),
            admin.GetProperty("port").GetInt32(), admin.GetProperty("control_token_file").GetString() ?? "");
    }

    private static async Task RequireLocalRightsPredecessor(string root, string organization, string authority,
        InstalledLocalRightsSource source, IndexedCheckpoint before, string policySha256, CancellationToken stop,
        AutomaticRenewalTarget? renewal = null, bool allowExpiredRecovery = false)
    {
        var files = await CommercialPolicyAuthoringApi.ResolveEnginePolicy(Path.Combine(root, "policy-authority"), organization, authority,
            RunPolicyAuthority, stop, allowExpiredRecovery);
        if (source.Floor != before || source.PolicySha256 != policySha256 || !Equal(source.TrustPath, files["trustAnchor"]) ||
            !Equal(source.CheckpointPath, files["checkpoint"]) || source.ProfileSha256 != files["profileSha256"] ||
            !Equal(policySha256, Hash(Read(files["document"], CommercialPolicyDocumentLimit, false))))
            throw new Refusal("confirmed_rights_checkpoint_changed");
        if (renewal is not null)
            RequireTimeOnlyRenewal(Read(files["history"], 16 * 1024 * 1024, false), renewal, allowExpiredRecovery);
    }

    private static async Task<bool> ResumeLocalRightsApplication(string root, ConfigurationStore store,
        ConfirmedRightsApplication pending, Owned owner, CommercialPolicyAuthoringApi.ConfirmedPublicationHead head,
        ulong now, CancellationToken stop)
    {
        var source = ReadInstalledLocalRightsSource(root, pending.OrganizationId, pending.AuthorityId, pending.TrustSha256, owner)
            ?? throw new Refusal("confirmed_rights_application_scope_changed");
        var work = DecideRightsApplication(pending, head, now);
        MsiRightsBinding? binding = null;
        if (pending.Scope != AdmissionScope(owner.OperationId, owner.EngineConfigSha256, pending.OrganizationId))
        {
            binding = ReadMsiRightsBinding(root, pending, owner, Read(EngineConfig(root), 65536, true),
                Read(Marker(root), 8192, true), VerifyPayload().ManifestHash);
            if (binding is null)
            {
                var receipt = ReadInstalledLocalTransition(root, pending, owner, source);
                if (work != RightsApplicationWork.Apply || receipt is null || source.Floor.PublicationSha256 != head.PublicationSha256)
                    throw new Refusal("confirmed_rights_application_scope_changed");
                if (await ObserveLocalRightsTransition(root, pending, owner, source, receipt, stop) &&
                    await ObserveCompletedDirectoryRefreshBridges(root, pending, stop))
                    CompleteLocalRightsApplication(root, store, pending);
                return true;
            }
            if (work != RightsApplicationWork.Apply || binding.TargetPublicationSha256 != head.PublicationSha256)
                throw new Refusal("msi_pending_rights_publication_changed");
        }

        EnsureNoPendingPolicyTransition(root, allowIndexedPolicyChange: true);
        bool atTarget = binding?.AtTarget == true;
        bool sourceMatches = atTarget
            ? source.Floor == new IndexedCheckpoint(pending.Revision, head.PublicationSha256) &&
                source.PolicySha256 == pending.PolicySha256
            : source.Floor == pending.Before && source.PolicySha256 == pending.PreviousPolicySha256;
        if (LoadIndexedPolicyChange(root) is { Completed: false } || !sourceMatches)
            throw new Refusal("confirmed_rights_checkpoint_changed");
        switch (work)
        {
            case RightsApplicationWork.WaitForSigner:
                return true;
            case RightsApplicationWork.Conflict:
                throw new Refusal("confirmed_rights_application_publication_changed");
            case RightsApplicationWork.NotPublished:
                await RequireLocalRightsPredecessor(root, pending.OrganizationId, pending.AuthorityId, source, pending.Before,
                    pending.PreviousPolicySha256, stop, allowExpiredRecovery: pending.Renewal?.RecoverAfterExpiry == true);
                Audit(root, Guid.NewGuid().ToString("N"), "confirmed-rights-not-published", pending.Actor, pending.Reason);
                SaveRightsApplication(root, pending with { Outcome = "not_published" });
                return true;
            case RightsApplicationWork.Apply:
                if (pending.DirectoryRefresh is { } refresh)
                {
                    CommercialPolicyAuthoringApi.RequireDirectoryGroupRefreshSource(root, pending.OrganizationId, refresh, pending.Actor);
                    if (!await CommercialPolicyAuthoringApi.ObserveDirectoryRefreshBridges(root, pending.OrganizationId, pending.Before.Revision,
                        pending.PreviousPolicySha256, refresh, allowIdle: true, stop)) return true;
                }
                if (!atTarget)
                    await CommercialPolicyAuthoringApi.RegisterConfirmedLocalRights(Path.Combine(root, "policy-authority"),
                        pending.OrganizationId, pending.AuthorityId, pending.Revision, pending.PolicySha256, source.TrustPath,
                        pending.TrustSha256, source.ProfileSha256, source.CheckpointPath, source.CheckpointBytes, Dir(root),
                        pending.Actor, RunPolicyAuthority, stop, pending.RenewalTarget, pending.Renewal?.RecoverAfterExpiry == true);
                var request = new TransitionRequest(pending.OrganizationId, pending.AuthorityId, pending.Reason,
                    ExpectedPolicySha256: pending.PolicySha256,
                    StartWhenStopped: pending.StartWhenStopped || binding?.RestartPriorRunningEngine == true);
                bool ordinaryLocalRights = pending.DirectoryRefresh is null && pending.Renewal is null;
                var transition = await PrepareTransitionPlan(request, store, root, pending.Actor, pending.Scope, stop,
                    ordinaryLocalRights: ordinaryLocalRights, liveLocalWithdrawal: pending.LiveLocalWithdrawal);
                if (transition.Revision != pending.Revision || !Equal(Hash(transition.OldEngine), owner.EngineConfigSha256))
                    throw new Refusal("confirmed_rights_application_scope_changed");
                string id = Path.GetFileName(transition.Directory)["transition-".Length..];
                var result = await ApplyTransitionPlan(transition, id, stop, confirmedLocalRights: true);
                if (result is IStatusCodeHttpResult { StatusCode: >= 400 })
                    throw new Refusal("confirmed_rights_transition_failed");
                var installedOwner = Owner(root);
                var installed = ReadInstalledLocalRightsSource(root, pending.OrganizationId, pending.AuthorityId, pending.TrustSha256, installedOwner)
                    ?? throw new Refusal("confirmed_rights_application_scope_changed");
                var installedReceipt = ReadInstalledLocalTransition(root, pending, installedOwner, installed);
                if (installedReceipt is null || installed.Floor.PublicationSha256 != head.PublicationSha256)
                    throw new Refusal("confirmed_rights_application_scope_changed");
                if (await ObserveLocalRightsTransition(root, pending, installedOwner, installed, installedReceipt, stop) &&
                    await ObserveCompletedDirectoryRefreshBridges(root, pending, stop))
                    CompleteLocalRightsApplication(root, store, pending);
                return true;
            default:
                throw new Refusal("confirmed_rights_application_invalid");
        }
    }

    private static Task<bool> ObserveCompletedDirectoryRefreshBridges(string root, ConfirmedRightsApplication pending, CancellationToken stop) =>
        pending.DirectoryRefresh is { } refresh ? CommercialPolicyAuthoringApi.ObserveDirectoryRefreshBridges(root, pending.OrganizationId,
            pending.Revision, pending.PolicySha256, refresh, allowIdle: false, stop) : Task.FromResult(true);

    internal static void RequireTimeOnlyRenewal(byte[] history, AutomaticRenewalTarget renewal, bool allowExpiredRecovery)
    {
        if (!renewal.Valid || !MatchesIndexedAutomaticRenewal(history, renewal, checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()), allowExpiredRecovery))
            throw new InvalidDataException("Automatic renewal must preserve all rights");
    }

    private static void CompleteLocalRightsApplication(string root, ConfigurationStore store, ConfirmedRightsApplication application)
    {
        if (application.DirectoryRefresh is { } refresh)
            CommercialPolicyAuthoringApi.CompleteDirectoryGroupRefresh(root, store, application.OrganizationId, refresh, application.Actor, application.Reason);
        if (application.Renewal is { } renewal && application.RenewalTarget is { } target && application.RenewalPreparedAt is { } prepared)
            SaveAutomaticRenewalIntent(root, new AutomaticRenewalIntent(renewal, target, prepared, Applied: true, ObservedAt: DateTimeOffset.UtcNow));
        SaveRightsApplication(root, application with { Outcome = "applied" });
    }

    private static LocalRightsTransitionReceipt? ReadInstalledLocalTransition(string root, ConfirmedRightsApplication application,
        Owned owner, InstalledLocalRightsSource source, string? installedManifestSha256 = null)
    {
        if (source.Floor.Revision != application.Revision || source.PolicySha256 != application.PolicySha256 ||
            source.TrustSha256 != application.TrustSha256)
            return null;
        string directory = Path.Combine(Dir(root), "transition-" + owner.OperationId);
        using var receipt = JsonDocument.Parse(Read(Path.Combine(directory, "pending.json"), 8192, true));
        var intent = receipt.RootElement;
        ConfigurationStore.Unique(intent);
        byte[] previousEngine = Read(Path.Combine(directory, "engine.previous.json"), 65536, true);
        byte[] previousHost = Read(Path.Combine(directory, "host.previous.json"), 16384, true);
        byte[] previousMarker = Read(Path.Combine(directory, "ownership.previous.json"), 8192, true);
        var previous = JsonSerializer.Deserialize<Owned>(previousMarker) ?? throw new Refusal("confirmed_rights_transition_failed");
        bool matches = intent.GetProperty("schema").GetString() == "kermaria-policy-transition-intent-v1" &&
            intent.GetProperty("reviewId").GetString() == owner.OperationId && intent.GetProperty("actor").GetString() == application.Actor &&
            intent.TryGetProperty("confirmedLocalRights", out var confirmed) && confirmed.GetBoolean() &&
            intent.GetProperty("policyRevision").GetUInt64() == application.Revision &&
            intent.GetProperty("policySha256").GetString() == application.PolicySha256 &&
            intent.GetProperty("replayJournalsMustNotBeRestored").GetBoolean() &&
            Equal(intent.GetProperty("oldMarkerSha256").GetString() ?? "", Hash(previousMarker)) &&
            Equal(intent.GetProperty("oldEngineSha256").GetString() ?? "", Hash(previousEngine)) &&
            Equal(intent.GetProperty("oldHostSha256").GetString() ?? "", Hash(previousHost)) &&
            Equal(previous.EngineConfigSha256, Hash(previousEngine)) &&
            Equal(previous.HostConfigSha256, Hash(previousHost)) &&
            Equal(intent.GetProperty("newMarkerSha256").GetString() ?? "", Hash(Read(Marker(root), 8192, true))) &&
            Equal(intent.GetProperty("newEngineSha256").GetString() ?? "", owner.EngineConfigSha256) &&
            Equal(intent.GetProperty("newHostSha256").GetString() ?? "", owner.HostConfigSha256);
        if (!matches) return null;
        bool startWhenStopped = application.StartWhenStopped;
        if (AdmissionScope(previous.OperationId, previous.EngineConfigSha256, application.OrganizationId) != application.Scope)
        {
            var origin = ReadMsiRightsBinding(root, application, previous, previousEngine, previousMarker,
                installedManifestSha256 ?? VerifyPayload().ManifestHash);
            if (origin is null || origin.TargetPublicationSha256 != source.Floor.PublicationSha256) return null;
            startWhenStopped |= origin.RestartPriorRunningEngine;
        }
        bool live = intent.TryGetProperty("liveLocalWithdrawal", out var liveValue) && liveValue.GetBoolean();
        return ReadLocalRightsStartWhenStopped(intent) == startWhenStopped && (!live || application.LiveLocalWithdrawal) ?
            new(directory, intent.GetProperty("wasRunning").GetBoolean() || startWhenStopped, live) : null;
    }

    private static bool ReadLocalRightsStartWhenStopped(JsonElement intent)
    {
        bool canonical = intent.TryGetProperty("startWhenStopped", out var current);
        bool legacy = intent.TryGetProperty("StartWhenStopped", out var previous);
        if (canonical == legacy)
            throw new Refusal("confirmed_rights_transition_start_intent_invalid");
        var value = canonical ? current : previous;
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new Refusal("confirmed_rights_transition_start_intent_invalid");
        return value.GetBoolean();
    }

    private static async Task<bool> ObserveLocalRightsTransition(string root, ConfirmedRightsApplication pending,
        Owned owner, InstalledLocalRightsSource source, LocalRightsTransitionReceipt receipt, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string directory = receipt.Directory;
        string resolved = Path.Combine(directory, "resolved.json");
        string startAttempted = Path.Combine(directory, "start-attempted.json");
        EnsureNoPendingPolicyTransition(root, allowIndexedPolicyChange: true, exceptTransition: directory);
        var payload = VerifyPayload();
        if (!Equal(owner.Command, Command(payload.Host, HostConfig(root)))) throw new Refusal("service_identity_changed");
        await RequireLocalRightsPredecessor(root, pending.OrganizationId, pending.AuthorityId, source, source.Floor,
            pending.PolicySha256, stop, pending.RenewalTarget, pending.Renewal?.RecoverAfterExpiry == true);
        using var service = new ServiceController(ServiceName);
        service.Refresh();
        if (!File.Exists(resolved) && (!receipt.LiveWithdrawal || service.Status != ServiceControllerStatus.Running) &&
            (!File.Exists(startAttempted) || receipt.RestartAuthorized && service.Status == ServiceControllerStatus.Stopped))
        {
            if (service.Status != ServiceControllerStatus.Stopped)
                throw new Refusal("policy_transition_recovery_required");
            await CheckTransitionCandidate(payload, EngineConfig(root), root, auth: null);
            CheckPolicyLifetime(Read(EngineConfig(root), 65536, true));
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Stopped || Owner(root) != owner || VerifyPayload() != payload)
                throw new Refusal("confirmed_rights_application_scope_changed");
            if (!receipt.RestartAuthorized)
            {
                Write(resolved, JsonSerializer.SerializeToUtf8Bytes(new { phase = "configuration-written", at = DateTimeOffset.UtcNow,
                    policyRevision = pending.Revision, policySha256 = pending.PolicySha256, engineVerified = false }));
                return false;
            }
            stop.ThrowIfCancellationRequested();
            if (!File.Exists(startAttempted))
                Write(startAttempted, JsonSerializer.SerializeToUtf8Bytes(new { at = DateTimeOffset.UtcNow }));
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);
        }
        if (service.Status != ServiceControllerStatus.Running ||
            !await CommercialSessionsApi.ProbeAndSaveConnection(root, pending.OrganizationId, source.Port, source.ControlTokenFile,
                pending.Actor, pending.Reason, stop, pending.Revision, pending.PolicySha256))
            return false;
        if (!File.Exists(resolved))
            Write(resolved, JsonSerializer.SerializeToUtf8Bytes(new { phase = "engine-verified", at = DateTimeOffset.UtcNow,
                policyRevision = pending.Revision, policySha256 = pending.PolicySha256, engineVerified = true }));
        Audit(root, Guid.NewGuid().ToString("N"), "confirmed-rights-engine-verified", pending.Actor, pending.Reason);
        return true;
    }

    private static void RequireConfirmedLocalRightsStart(string root, Owned owner)
    {
        if (LoadRightsApplication(root) is not { Pending: true, LocalCustody: true } pending) return;
        var source = ReadInstalledLocalRightsSource(root, pending.OrganizationId, pending.AuthorityId, pending.TrustSha256, owner);
        if (source is null || ReadInstalledLocalTransition(root, pending, owner, source) is null)
            throw new Refusal("confirmed_rights_application_pending");
    }
}
