using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record ConfirmedRightsApplication(
        string Schema, string OrganizationId, string AuthorityId, string Actor, string Reason, string Scope,
        IndexedCheckpoint Before, string PreviousPolicySha256, ulong Revision, string PolicySha256, string TrustSha256,
        ulong SigningApprovalExpires, string? CustodianPin = null, string? Outcome = null, bool StartWhenStopped = false,
        AutomaticRenewalSettings? Renewal = null, DateTimeOffset? RenewalPreparedAt = null,
        CommercialPolicyAuthoringApi.DirectoryGroupRefresh? DirectoryRefresh = null, bool LiveLocalWithdrawal = false)
    {
        internal bool Pending => Outcome is null;
        internal bool LocalCustody => CustodianPin is null;
        internal AutomaticRenewalTarget? RenewalTarget => Renewal is null ? null :
            new(Before.Revision, PreviousPolicySha256, Revision, PolicySha256, TrustSha256);
        internal bool Valid => Schema == "kermaria-confirmed-rights-application-v1" &&
            ProductConfiguration.Id(OrganizationId) && ProductConfiguration.Id(AuthorityId) && ProductConfiguration.Id(Actor) &&
            !string.IsNullOrWhiteSpace(Reason) && Reason.Length <= 1024 && !Reason.Any(char.IsControl) &&
            ValidAdmissionScope(Scope) && Before is { Valid: true } && Before.Revision < ulong.MaxValue &&
            Revision == Before.Revision + 1 && CommercialCheckpointClient.Digest(PreviousPolicySha256) &&
            CommercialCheckpointClient.Digest(PolicySha256) && CommercialCheckpointClient.Digest(TrustSha256) &&
            (LocalCustody || CommercialCheckpointClient.Digest(CustodianPin)) && SigningApprovalExpires > 0 &&
            (LocalCustody || !StartWhenStopped) &&
            (Renewal is null ? RenewalPreparedAt is null :
                LocalCustody && !StartWhenStopped && RenewalPreparedAt.HasValue &&
                Renewal is { Valid: true, Enabled: true, LocalCustody: true } && Renewal.OrganizationId == OrganizationId &&
                Renewal.AuthorityId == AuthorityId && Renewal.Owner == Actor && Renewal.TrustAnchorSha256 == TrustSha256) &&
            (DirectoryRefresh is null || DirectoryRefresh.Valid && LocalCustody && !StartWhenStopped && Renewal is null) &&
            (!LiveLocalWithdrawal || LocalCustody && Renewal is null && DirectoryRefresh is null) &&
            Outcome is null or "applied" or "not_published";
    }

    private static string RightsApplicationPath(string root) => Path.Combine(root, "confirmed-rights-application.json");

    private static ConfirmedRightsApplication? LoadRightsApplication(string root)
    {
        string path = RightsApplicationPath(root);
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        VerifyAutomaticRenewalMachineStorage(root, path);
        return ReadRightsApplicationBytes(Read(path, 262144, true));
    }

    private static ConfirmedRightsApplication ReadRightsApplicationBytes(byte[] bytes) =>
        JsonSerializer.Deserialize<ConfirmedRightsApplication>(bytes, CommercialCheckpointClient.Json)
            is { Valid: true } application ? application : throw new Refusal("confirmed_rights_application_invalid");

    internal static bool IsDirectoryGroupRefreshPending(string root, string organization, string hub) =>
        LoadRightsApplication(root) is { Pending: true, DirectoryRefresh: { } refresh } pending &&
        pending.OrganizationId == organization && refresh.HubId == hub;

    private static void SaveRightsApplication(string root, ConfirmedRightsApplication next)
    {
        var previous = LoadRightsApplication(root);
        if (!OperatingSystem.IsWindows() || !RightsApplicationUpdateAllowed(previous, next))
            throw new Refusal("confirmed_rights_application_conflict");
        SaveProtectedPolicyState(root, RightsApplicationPath(root), JsonSerializer.SerializeToUtf8Bytes(next, CommercialCheckpointClient.Json));
    }

    private static bool RightsApplicationUpdateAllowed(ConfirmedRightsApplication? previous, ConfirmedRightsApplication next) =>
        next.Valid && (previous is { Pending: true } ? !next.Pending && JsonNode.DeepEquals(
            JsonSerializer.SerializeToNode(previous, CommercialCheckpointClient.Json),
            JsonSerializer.SerializeToNode(next with { Outcome = null }, CommercialCheckpointClient.Json)) : next.Pending);

    // Called under the engine policy gate and after rechecking the reviewed rights inputs.
    internal static async Task<bool> QueueConfirmedRightsApplication(string root, ConfigurationStore store,
        CommercialPolicyAuthoringApi.Approval approval, ulong revision, string previousPolicySha256, string trustSha256,
        string actor, string reason, bool startWhenStopped, CancellationToken stop, AutomaticRenewalSettings? renewal = null,
        CommercialPolicyAuthoringApi.DirectoryGroupRefresh? directoryRefresh = null, bool liveLocalWithdrawal = false)
    {
        try
        {
            var source = ReadInstalledIndexedAuthority(root, approval.OrganizationId, approval.AuthorityId);
            var owner = Owner(root);
            var local = source is null ? ReadInstalledLocalRightsSource(root, approval.OrganizationId, approval.AuthorityId, trustSha256, owner) : null;
            var custody = source is null ? null : LoadConfiguredCheckpointCustodian(root, approval.OrganizationId, approval.AuthorityId, source.Checkpoint);
            if (local is null && source?.StartupCustodian is null && custody is null) return false;
            if (!HasStandaloneRenewalAuthority(root, store) || approval.BaseCheckpoint is not { } reviewed || approval.Owner != actor)
                throw new Refusal("confirmed_rights_application_scope_changed");
            if (renewal is not null && (local is null || LoadAutomaticRenewalSettings(root) != renewal ||
                approval.Custodian != renewal.Custodian || startWhenStopped))
                throw new Refusal("automatic_renewal_scope_changed");
            if (directoryRefresh is not null && (local is null || startWhenStopped || renewal is not null))
                throw new Refusal("directory_group_refresh_scope_changed");
            EnsureNoPendingPolicyTransition(root);
            if (LoadAutomaticRenewalSettings(root) is { Enabled: true } &&
                LoadAutomaticRenewalIntent(root) is { Applied: false })
                throw new Refusal("automatic_renewal_pending");
            var before = new IndexedCheckpoint(reviewed.Revision, reviewed.PublicationSha256);
            if (local is not null)
                await RequireLocalRightsPredecessor(root, approval.OrganizationId, approval.AuthorityId, local, before,
                    previousPolicySha256, stop, allowExpiredRecovery: renewal?.RecoverAfterExpiry == true);
            else
            {
                if (source is null || custody is null || source.TrustAnchorSha256 != trustSha256)
                    throw new Refusal("confirmed_rights_application_scope_changed");
                RequireConfiguredStartupCustodian(source.StartupCustodian, custody, custody.ServerCertificateSha256);
                await RequireRightsApplicationPredecessor(source.Checkpoint, custody, before, stop);
            }
            var application = new ConfirmedRightsApplication("kermaria-confirmed-rights-application-v1",
                approval.OrganizationId, approval.AuthorityId, actor, reason,
                AdmissionScope(owner.OperationId, owner.EngineConfigSha256, approval.OrganizationId),
                before, previousPolicySha256, revision, approval.PolicySha256, trustSha256, approval.ExpiresAt,
                CustodianPin: custody?.ServerCertificateSha256, StartWhenStopped: local is not null && startWhenStopped,
                Renewal: renewal, RenewalPreparedAt: renewal is null ? null : DateTimeOffset.UtcNow, DirectoryRefresh: directoryRefresh,
                LiveLocalWithdrawal: local is not null && liveLocalWithdrawal);
            if (!application.Valid || application.SigningApprovalExpires <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                throw new Refusal("confirmed_rights_application_invalid");
            stop.ThrowIfCancellationRequested();
            SaveRightsApplication(root, application);
            return true;
        }
        catch (Exception error) when (Known(error) || error is HttpRequestException)
        {
            if (error is OperationCanceledException && stop.IsCancellationRequested) throw;
            throw new InvalidDataException("The reviewed policy cannot be queued safely", error);
        }
    }

    private static async Task RequireRightsApplicationPredecessor(string checkpointPath, CommercialCheckpointSettings custody,
        IndexedCheckpoint before, CancellationToken stop)
    {
        byte[] checkpoint = Read(checkpointPath, 65536, false);
        using var identity = CommercialHaConfiguration.OpenCertificate(custody.ClientCertificateSha256);
        using var client = new CommercialCheckpointClient(custody, identity);
        if (JsonSerializer.Deserialize<IndexedCheckpoint>(checkpoint, CommercialCheckpointClient.Json) != before ||
            await client.ReadAsync(stop) != before ||
            !CryptographicOperations.FixedTimeEquals(checkpoint, Read(checkpointPath, 65536, false)))
            throw new Refusal("checkpoint_custodian_divergence");
    }

    private enum RightsApplicationWork { WaitForSigner, Apply, NotPublished, Conflict }

    private static RightsApplicationWork DecideRightsApplication(ConfirmedRightsApplication application,
        CommercialPolicyAuthoringApi.ConfirmedPublicationHead head, ulong now)
    {
        if (head.Revision == application.Revision && head.PolicySha256 == application.PolicySha256 &&
            head.TrustSha256 == application.TrustSha256)
            return RightsApplicationWork.Apply;
        if (head.Revision != application.Before.Revision || head.PolicySha256 != application.PreviousPolicySha256 ||
            head.TrustSha256 != application.TrustSha256 || head.PublicationSha256 != application.Before.PublicationSha256)
            return RightsApplicationWork.Conflict;
        if (now < application.SigningApprovalExpires) return RightsApplicationWork.WaitForSigner;
        return head.TargetArtifactsExist ? RightsApplicationWork.Conflict : RightsApplicationWork.NotPublished;
    }

    internal static async Task<bool> ResumeConfirmedRightsApplication(string root, ConfigurationStore store, string? administrator,
        CancellationToken stop)
    {
        if (!await Gate.WaitAsync(0, stop)) return true;
        try
        {
            if (LoadRightsApplication(root) is not { Pending: true } pending) return false;
            if (MsiServerMaintenancePending()) return true;
            if (administrator != pending.Actor || !HasStandaloneRenewalAuthority(root, store))
                throw new Refusal("confirmed_rights_application_scope_changed");
            if (pending.Renewal is { } renewal && LoadAutomaticRenewalSettings(root) != renewal)
                throw new Refusal("automatic_renewal_scope_changed");
            var owner = Owner(root);
            ulong now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            var head = CommercialPolicyAuthoringApi.ReadConfirmedPublicationHead(root, pending.OrganizationId, pending.AuthorityId, pending.Revision);
            if (pending.LocalCustody)
                return await ResumeLocalRightsApplication(root, store, pending, owner, head, now, stop);
            if (pending.Scope != AdmissionScope(owner.OperationId, owner.EngineConfigSha256, pending.OrganizationId))
                throw new Refusal("confirmed_rights_application_scope_changed");
            switch (DecideRightsApplication(pending, head, now))
            {
                case RightsApplicationWork.WaitForSigner:
                    return true;
                case RightsApplicationWork.Conflict:
                    throw new Refusal("confirmed_rights_application_publication_changed");
                case RightsApplicationWork.NotPublished:
                    if (LoadIndexedPolicyChange(root) is { Completed: false })
                        throw new Refusal("confirmed_rights_application_publication_changed");
                    var source = ReadInstalledIndexedAuthority(root, pending.OrganizationId, pending.AuthorityId)
                        ?? throw new Refusal("confirmed_rights_application_scope_changed");
                    var custody = LoadConfiguredCheckpointCustodian(root, pending.OrganizationId, pending.AuthorityId, source.Checkpoint)
                        ?? throw new Refusal("confirmed_rights_application_scope_changed");
                    RequireConfiguredStartupCustodian(source.StartupCustodian, custody, pending.CustodianPin!);
                    await RequireRightsApplicationPredecessor(source.Checkpoint, custody, pending.Before, stop);
                    Audit(root, Guid.NewGuid().ToString("N"), "confirmed-rights-not-published", pending.Actor, pending.Reason);
                    SaveRightsApplication(root, pending with { Outcome = "not_published" });
                    return true;
                default:
                    var input = new IndexedStageRequest(pending.OrganizationId, pending.AuthorityId, pending.Revision,
                        pending.PolicySha256, pending.TrustSha256, pending.Reason, AcceptSessionInterruption: true);
                    var staged = await StageIndexedPolicyCore(input, store, root, pending.Actor, stop);
                    if (staged.Legacy || !staged.CustodianConfigured)
                        throw new Refusal("confirmed_rights_application_scope_changed");
                    if (staged.Observed) SaveRightsApplication(root, pending with { Outcome = "applied" });
                    return true;
            }
        }
        finally { Gate.Release(); }
    }
}
