using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

public static partial class CommercialPolicyAuthoringApi
{
    internal sealed record DirectoryGroupRefresh(string HubId, string AttachmentRevision, ulong DirectoryRevision, ManagedAttachment[] Members,
        EthernetSegment[]? PhysicalBridges = null)
    {
        internal bool Valid => Id(HubId) && ValidManagedAttachmentRevision(AttachmentRevision) && AttachmentRevision != ulong.MaxValue.ToString(CultureInfo.InvariantCulture) &&
            DirectoryRevision > 0 && Members is { Length: <= 128 } && Members.All(row => row is { Kind: "ad", GroupSid: not null }) &&
            (PhysicalBridges is null || PhysicalBridges is { Length: > 0 and <= 16 } &&
                PhysicalBridges.All(row => row is { Bridge: not null } && row.HubId == HubId) &&
                PhysicalBridges.Select(row => row.VlanId).Distinct().Count() == PhysicalBridges.Length);
    }

    private const string DirectoryRefreshReason = "Automatic refresh of authorized Active Directory group membership";

    internal static ManagedAttachments DirectoryGroupRefreshSnapshot(ManagedAttachments previous, DirectoryGroupRefresh refresh)
    {
        if (!refresh.Valid || previous.Revision != refresh.AttachmentRevision)
            throw new InvalidDataException("directory_group_refresh_scope_changed");
        var automaticGroups = previous.Attachments.Where(row => row.Kind == "ad_group" && row.AutomaticMembership)
            .Select(row => row.IdentityId).ToHashSet(StringComparer.Ordinal);
        if (automaticGroups.Count == 0) throw new InvalidDataException("directory_group_refresh_scope_changed");
        var unchanged = (previous.GroupMembers ?? []).Where(row => !automaticGroups.Contains(row.GroupSid!));
        if (!JsonNode.DeepEquals(JsonSerializer.SerializeToNode(unchanged, InputJson),
            JsonSerializer.SerializeToNode(refresh.Members.Where(row => !automaticGroups.Contains(row.GroupSid!)), InputJson)))
            throw new InvalidDataException("directory_group_refresh_contains_other_changes");
        if (!AllowsAutomaticPhysicalMembership(previous, refresh.Members, refresh.PhysicalBridges ?? []))
            throw new InvalidDataException("directory_group_bridge_authorization_changed");
        return NextManagedAttachments(previous, previous.Attachments, refresh.Members);
    }

    internal static bool AllowsAutomaticPhysicalMembership(ManagedAttachments previous, ManagedAttachment[] nextMembers,
        EthernetSegment[] bridges)
    {
        if (bridges.Length == 0) return true;
        var previousCoordinates = (previous.GroupMembers ?? []).Select(row => (row.GroupSid, row.IdentityId, row.VlanId, row.SourceMac, row.JoinedEthernet))
            .ToHashSet();
        foreach (var bridge in bridges)
        {
            var joining = nextMembers.Where(row => row.VlanId == bridge.VlanId && row.JoinedEthernet &&
                !previousCoordinates.Contains((row.GroupSid, row.IdentityId, row.VlanId, row.SourceMac, true))).ToArray();
            if (joining.Length == 0 || joining.Any(member => !(previous.AutomaticBridges ?? []).Any(scope =>
                scope.GroupSid == member.GroupSid && CommercialBridgePolicy.SameBridgeScope(scope.Segment, bridge)))) return false;
        }
        return true;
    }

    internal static Task<bool> ObserveDirectoryRefreshBridges(string root, string organization, ulong policyRevision,
        string policySha256, DirectoryGroupRefresh refresh, bool allowIdle, CancellationToken stop) =>
        ObserveManagedBridgeMemberships(root, organization, refresh.HubId, policyRevision.ToString(CultureInfo.InvariantCulture),
            policySha256, refresh.PhysicalBridges ?? [], allowIdle, stop);

    internal static bool DirectoryGroupRefreshPolicyInScope(Policy previous, Policy next, string hub,
        ManagedAttachments saved, ManagedAttachments updated)
    {
        var groups = saved.Attachments.Where(row => row.Kind == "ad_group" && row.AutomaticMembership).ToArray();
        var groupIds = groups.Select(row => row.IdentityId).ToHashSet(StringComparer.Ordinal);
        var vlans = groups.Select(row => row.VlanId).ToHashSet();
        var oldMembers = (saved.GroupMembers ?? []).Where(row => groupIds.Contains(row.GroupSid!)).ToArray();
        var newMembers = (updated.GroupMembers ?? []).Where(row => groupIds.Contains(row.GroupSid!)).ToArray();
        var ports = oldMembers.Concat(newMembers)
            .Select(row => ManagedPort(previous.OrganizationId, hub, Identity(row))).ToHashSet();
        bool MatchesMembers(Policy policy, ManagedAttachment[] members)
        {
            var scoped = policy.SubjectBindings.Where(row => row.HubId == hub && ports.Contains(row.PortId)).ToArray();
            return scoped.Length == members.Length && members.All(member => scoped.Any(row =>
                row.OrganizationId == policy.OrganizationId && row.SubjectSid == member.IdentityId && row.RequiredGroupSid == member.GroupSid &&
                row.PortId == ManagedPort(policy.OrganizationId, hub, Identity(member)) && row.VlanId == member.VlanId &&
                row.AllowedModes is ["l2"] && row.SignedCertificate is null && !row.RequireDirectoryFreshness &&
                row.SourceMac.SequenceEqual(Convert.FromHexString(member.SourceMac.Replace(":", "", StringComparison.Ordinal)).Select(value => (int)value))));
        }
        if (ports.Count == 0 || !MatchesMembers(previous, oldMembers) || !MatchesMembers(next, newMembers)) return false;
        bool TouchesPeer(PeerUnicastQuota quota) => quota.HubId == hub && (ports.Contains(quota.FromPort) || ports.Contains(quota.ToPort));
        var priorPeerQuotas = (previous.PeerUnicastQuotas ?? []).Where(TouchesPeer).ToHashSet();
        if ((next.PeerUnicastQuotas ?? []).Where(TouchesPeer).Any(quota => !priorPeerQuotas.Contains(quota))) return false;
        Policy OutsideScope(Policy policy) => policy with
        {
            SubjectBindings = policy.SubjectBindings.Where(row => row.HubId != hub || !ports.Contains(row.PortId) ||
                row.RequiredGroupSid is null || !groupIds.Contains(row.RequiredGroupSid)).OrderBy(row => row.HubId, StringComparer.Ordinal).ThenBy(row => row.PortId).ToArray(),
            Bindings = policy.Bindings.OrderBy(row => row.HubId, StringComparer.Ordinal).ThenBy(row => row.PortId).ToArray(),
            CertificateModeGrants = (policy.CertificateModeGrants ?? []).OrderBy(row => row.HubId, StringComparer.Ordinal)
                .ThenBy(row => row.CertificateSha256, StringComparer.Ordinal).ToArray(),
            Rules = policy.Rules.Where(row => row.HubId != hub || !ports.Contains(row.FromPort) && !ports.Contains(row.ToPort))
                .OrderBy(row => row.HubId, StringComparer.Ordinal).ThenBy(row => row.FromPort).ThenBy(row => row.ToPort).ToArray(),
            PeerUnicastQuotas = (policy.PeerUnicastQuotas ?? []).Where(row => row.HubId != hub || !ports.Contains(row.FromPort) && !ports.Contains(row.ToPort))
                .OrderBy(row => row.HubId, StringComparer.Ordinal).ThenBy(row => row.FromPort).ThenBy(row => row.ToPort).ToArray(),
            EthernetSegments = (policy.EthernetSegments ?? []).Where(row => row.HubId != hub || !vlans.Contains(row.VlanId) ||
                CommercialBridgePolicy.BridgeForVlan(policy.EthernetSegments ?? [], hub, row.VlanId) is not null)
                .OrderBy(row => row.HubId, StringComparer.Ordinal).ThenBy(row => row.VlanId).ToArray(),
        };
        return JsonNode.DeepEquals(JsonSerializer.SerializeToNode(OutsideScope(previous), PolicyJson),
            JsonSerializer.SerializeToNode(OutsideScope(next), PolicyJson));
    }

    internal static void RequireDirectoryGroupRefreshSource(string root, string organization, DirectoryGroupRefresh refresh, string actor)
    {
        var file = ReadManagedAttachmentFile(root, organization, refresh.HubId) ?? throw new InvalidDataException("directory_group_refresh_scope_changed");
        var directory = new DirectoryAuthenticationStore(root).Read(organization);
        if (file.Actor != actor || !directory.Enabled || directory.Revision != refresh.DirectoryRevision)
            throw new InvalidDataException("directory_group_refresh_scope_changed");
        _ = DirectoryGroupRefreshSnapshot(file.State, refresh);
    }

    internal static void CompleteDirectoryGroupRefresh(string root, ConfigurationStore store, string organization,
        DirectoryGroupRefresh refresh, string actor, string reason)
    {
        var directory = new LocalHubAccounts(root);
        var accounts = directory.Read(organization, refresh.HubId);
        using var gate = directory.LockForRevision(organization, refresh.HubId, accounts.Revision, store);
        var file = ReadManagedAttachmentFile(root, organization, refresh.HubId) ?? throw new InvalidDataException("directory_group_refresh_scope_changed");
        if (file.Actor != actor) throw new InvalidDataException("directory_group_refresh_scope_changed");
        if (file.State.Revision == (ulong.Parse(refresh.AttachmentRevision, CultureInfo.InvariantCulture) + 1).ToString(CultureInfo.InvariantCulture) &&
            JsonNode.DeepEquals(JsonSerializer.SerializeToNode(file.State.GroupMembers ?? [], InputJson), JsonSerializer.SerializeToNode(refresh.Members, InputJson))) return;
        SaveAttachments(root, organization, refresh.HubId, DirectoryGroupRefreshSnapshot(file.State, refresh), actor, reason);
    }

    internal static async Task<bool> TrySynchronizeDirectoryGroup(string root, ConfigurationStore product, string actor, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || !Id(actor) || !EngineProvisionApi.HasStandaloneRenewalAuthority(root, product)) return false;
        foreach (var hub in product.Read().Hubs)
        {
            var file = ReadManagedAttachmentFile(root, hub.OrganizationId, hub.Id);
            if (file?.Actor != actor || !file.State.Attachments.Any(row => row.Kind == "ad_group" && row.AutomaticMembership)) continue;
            bool queued = false;
            await EngineProvisionApi.WithEnginePolicyGate(async () =>
            {
                try { queued = await RefreshDirectoryGroupMembership(root, product, hub.OrganizationId, hub.Id, actor, stop); }
                catch (ManagedPolicyRefused error) { throw new InvalidDataException(error.Message, error); }
                return Results.Ok();
            }, stop);
            if (queued) return true;
        }
        return false;
    }

    private static async Task<bool> RefreshDirectoryGroupMembership(string root, ConfigurationStore product, string organization, string hub,
        string actor, CancellationToken stop)
    {
        if (EngineProvisionApi.HasPendingIndexedPolicyChange(root)) return false;
        string? authority = EngineProvisionApi.InstalledCatalogAuthority(root, organization);
        if (authority is null) return false;
        var observed = await CommercialSessionsApi.ReadLocalPolicy(root, organization, hub, stop);
        if (observed is null) return false;
        var directory = new LocalHubAccounts(root);
        var accounts = directory.Read(organization, hub);
        using var accountLock = directory.LockForRevision(organization, hub, accounts.Revision, product);
        var file = ReadManagedAttachmentFile(root, organization, hub);
        if (file?.Actor != actor || !file.State.Attachments.Any(row => row.Kind == "ad_group" && row.AutomaticMembership)) return false;
        var saved = file.State;
        var config = product.Read();
        var identityDirectory = new HubIdentityDirectory(root);
        var identities = identityDirectory.Read();
        var directorySettings = new DirectoryAuthenticationStore(root);
        var directoryAtStart = directorySettings.Read(organization);
        if (!directoryAtStart.Enabled || directoryAtStart.Revision == 0) return false;

        string authorityRoot = Path.Combine(root, "policy-authority");
        var state = await InspectAuthority(authorityRoot, authority, EngineProvisionApi.RunPolicyAuthority, stop);
        var files = ResolveEnginePolicySnapshot(state, organization, authority);
        string trustHash = files["trustAnchorSha256"];
        if (!EngineProvisionApi.AllowsDirectoryGroupRefresh(root, organization, authority, trustHash)) return false;
        byte[] document = PublicFile(files["document"], 1048576);
        var previous = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson) ?? throw new InvalidDataException("policy unavailable");
        var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
        ulong now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        if (previous.OrganizationId != organization || previous.Revision.ToString(CultureInfo.InvariantCulture) != observed.PolicyRevision ||
            Hash(document) != observed.PolicySha256 || latest.GetProperty("policySha256").GetString() != observed.PolicySha256 ||
            previous.ExpiresAt <= now + 180 || !JsonNode.DeepEquals(JsonNode.Parse(document), JsonSerializer.SerializeToNode(previous, PolicyJson)) ||
            !ManagedAttachmentsObserved(previous, hub, saved, accounts, identities, config)) return false;
        byte[] history = PublicFile(files["history"], 16 * 1024 * 1024);
        if (Hash(history) != latest.GetProperty("historySha256").GetString()) throw new InvalidDataException("authority history changed");
        var entries = ReadUniqueJson(history);
        var statement = ReadUniqueJson(JsonOctets(entries[entries.GetArrayLength() - 1].GetProperty("document"), 8 * 1024 * 1024));
        if (statement.GetProperty("owner").GetString() != actor) return false;
        string custodian = statement.GetProperty("custodian").GetString() ?? throw new InvalidDataException("authority custodian unavailable");

        var groupMembers = new Dictionary<string, (string[] Members, string? DisplayName)>(StringComparer.Ordinal);
        using var groupDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        groupDeadline.CancelAfter(TimeSpan.FromSeconds(30));
        foreach (var group in saved.Attachments.Where(row => row.Kind == "ad_group"))
        {
            string[] members = group.AutomaticMembership
                ? (await CommercialAdPolicyMembershipCore.ListEnabledGroupMembers(organization, group.IdentityId, product, root, groupDeadline.Token)).Members
                    .Select(member => member.SubjectId).ToArray()
                : (saved.GroupMembers ?? []).Where(row => row.GroupSid == group.IdentityId).Select(row => row.IdentityId).ToArray();
            groupMembers.Add(group.IdentityId, (members, group.GroupDisplayName));
        }
        var next = ResolveManagedGroupAttachments(organization, hub, saved, saved.Attachments, groupMembers);
        if (JsonNode.DeepEquals(JsonSerializer.SerializeToNode(saved.GroupMembers ?? [], InputJson),
            JsonSerializer.SerializeToNode(next.GroupMembers ?? [], InputJson))) return false;
        // All non-refreshed AD rows must already match the signed policy. Only the refreshed rows receive new membership evidence.
        var verified = next.EffectiveAttachments.Where(row => row.Kind == "ad").Select(row => (row.IdentityId, row.GroupSid)).ToHashSet();
        var plan = CompileManagedPolicy(previous, hub, next, accounts, identities, config, verified, preparePhysicalMembershipReview: true);
        if (!plan.Changes.Any || !DirectoryGroupRefreshPolicyInScope(previous, plan.Policy, hub, saved, next)) return false;
        var refresh = new DirectoryGroupRefresh(hub, saved.Revision, directoryAtStart.Revision, next.GroupMembers ?? [],
            plan.Changes.PhysicalBridgeMemberships);
        _ = DirectoryGroupRefreshSnapshot(saved, refresh);
        var policy = plan.Policy with { Revision = checked(previous.Revision + 1), IssuedAt = now };
        var trust = JsonSerializer.SerializeToElement(state.IndependentTrust);
        var checkpoint = trust.GetProperty("checkpoint").Deserialize<Checkpoint>(InputJson) ?? throw new InvalidDataException("checkpoint unavailable");
        var revocations = new RevocationReview(DirectoryRefreshReason, DigestList(trust.GetProperty("excludedAuthoritySha256")),
            DigestList(trust.GetProperty("requiredRevokedSubjects")));
        async Task<JsonElement> Run(object payload) => ReadUniqueJson(await EngineProvisionApi.RunPolicyAuthority(
            JsonSerializer.SerializeToUtf8Bytes(payload, CliJson), stop));
        string policyHash = (await Run(new { action = "hash_policy", policy })).GetProperty("policySha256").GetString() ?? "";
        if (!IsPolicyDigest(policyHash)) throw new InvalidDataException("policy hash unavailable");
        var approval = new Approval(3, "PRODUCTION_NEW_INSTALLATION", "ADVANCE", authority, organization, actor, custodian,
            now, now + 180, policyHash, files["profileSha256"], state.PublicKeySha256, checkpoint,
            HashRevocationReview(revocations), revocations.ExcludedAuthoritySha256, revocations.RequiredRevokedSubjects, policy.ExpiresAt);
        var request = new AuthoringRequest("publish", null, new PublicationRequest(policy, approval, state.IssuerPath, state.PublicKeyPath,
            files["history"], files["trustAnchor"], trustHash));
        var prepared = await Run(Payload(request, authorityRoot, actor, false, null));
        string confirmation = prepared.GetProperty("confirmationSha256").GetString() ?? "";
        if (!IsPolicyDigest(confirmation) || prepared.GetProperty("policySha256").GetString() != policyHash)
            throw new InvalidDataException("directory group refresh review changed");
        if (product.Read().Revision != config.Revision || identityDirectory.Read().Revision != identities.Revision ||
            directorySettings.Read(organization) != directoryAtStart || await CommercialSessionsApi.ReadLocalPolicy(root, organization, hub, stop) is not { } reobserved ||
            reobserved.PolicyRevision != observed.PolicyRevision || reobserved.PolicySha256 != observed.PolicySha256) return false;
        RequireDirectoryGroupRefreshSource(root, organization, refresh, actor);
        if (!await ObserveDirectoryRefreshBridges(root, organization, previous.Revision, observed.PolicySha256, refresh, allowIdle: true, stop))
            return false;
        if (!await EngineProvisionApi.QueueConfirmedRightsApplication(root, product, approval, policy.Revision,
            observed.PolicySha256, trustHash, actor, DirectoryRefreshReason, false, stop, directoryRefresh: refresh)) return false;
        if ((await Run(Payload(request, authorityRoot, actor, true, confirmation))).GetProperty("policySha256").GetString() != policyHash)
            throw new InvalidDataException("directory group refresh publication unconfirmed");
        return true;
    }
}

public static partial class EngineProvisionApi
{
    internal static bool AllowsDirectoryGroupRefresh(string root, string organization, string authority, string trustHash) =>
        ReadInstalledLocalRightsSource(root, organization, authority, trustHash, Owner(root)) is not null;

    internal static async Task<bool> CanEnableDirectoryGroupRefresh(string root, ConfigurationStore product, string organization, string actor,
        CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || !HasStandaloneRenewalAuthority(root, product)) return false;
        try
        {
            string? authority = InstalledCatalogAuthority(root, organization);
            if (authority is null || ReadAutomaticRenewalSource(root, organization, authority) is not { CustodianPin: null } source)
                return false;
            _ = await CommercialPolicyAuthoringApi.VerifyAutomaticRenewalOwner(root, organization, authority, actor, source.TrustSha256, stop);
            return true;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
        catch (Exception error) when (Known(error) || error is FormatException or HttpRequestException) { return false; }
    }
}
