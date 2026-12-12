using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static partial class CommercialPolicyAuthoringApi
{
    public sealed record ManagedAttachment(string Kind, string IdentityId, ushort VlanId, string SourceMac, string[] AllowedModes,
        string? GroupSid = null, string? CertificateDerBase64 = null, string? NeighborAddress = null, bool JoinedEthernet = false,
        [property:JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? GroupDisplayName = null,
        [property:JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool AutomaticMembership = false,
        [property:JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool AutomaticBridgeMembership = false,
        [property:JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] uint? MaxUnicastFramesPerSecond = null);
    public sealed record ManagedIdentity(string Kind, string IdentityId, string? CertificateSha256 = null);
    public sealed record ManagedAttachments(string Revision, ManagedAttachment[] Attachments, ManagedIdentity[] Retired,
        [property:JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ManagedAttachment[]? GroupMembers = null,
        [property:JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] AutomaticBridgeAuthorization[]? AutomaticBridges = null)
    {
        [JsonIgnore]
        internal IEnumerable<ManagedAttachment> EffectiveAttachments => Attachments.Where(row => row.Kind != "ad_group").Concat(GroupMembers ?? []);
    }
    public sealed record AutomaticBridgeAuthorization(string GroupSid, EthernetSegment Segment);
    sealed record SaveManagedAttachments(string ExpectedRevision, ManagedAttachment[] Attachments, bool ConfirmAutomaticMembership = false,
        string[]? ConfirmAutomaticBridgeGroups = null);
    sealed record ManagedAttachmentFile(string OrganizationId, string HubId, ManagedAttachments State, string Actor, string Reason, DateTimeOffset At);
    public sealed record ManagedPolicyChanges(int BindingsChanged, int BindingsRemoved, bool VlanSegmentsChanged, bool IpAclChanged,
        [property:JsonIgnore] EthernetSegment[]? PhysicalBridgeMemberships = null)
    {
        internal bool Any => BindingsChanged > 0 || BindingsRemoved > 0 || VlanSegmentsChanged || IpAclChanged;
    }
    public sealed record ManagedPolicyPlan(Policy Policy, ManagedPolicyChanges Changes);
    sealed record ManagedInputs(ProductConfiguration Config, ManagedAttachments Attachments, HubIdentitySnapshot Identities,
        IReadOnlySet<(string User, string? Group)> VerifiedMembers, IReadOnlySet<uint>? ReservedPorts = null);
    sealed class ManagedPolicyRefused(string code) : Exception(code);

    static bool ValidAdSid(string? value) => value is { Length: > 10 and <= 120 } && value.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
        value[9..].Split('-') is { Length: 4 } parts && parts.All(part => uint.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out uint number) &&
            number.ToString(CultureInfo.InvariantCulture) == part);

    static bool ValidManagedIdentity(ManagedIdentity identity) => identity.Kind switch
    {
        "local" => LocalHubAccounts.ValidSubjectId(identity.IdentityId) && identity.CertificateSha256 is null,
        "ad" => ValidAdSid(identity.IdentityId) && identity.CertificateSha256 is null,
        "certificate" => Id(identity.IdentityId) && IsPolicyDigest(identity.CertificateSha256),
        _ => false
    };

    static ManagedIdentity Identity(ManagedAttachment attachment)
    {
        if (attachment.Kind != "certificate") return new(attachment.Kind, attachment.IdentityId);
        if (attachment.CertificateDerBase64 is not { Length: > 0 and <= 10924 })
            throw new InvalidDataException("invalid_managed_certificate");
        try { return new(attachment.Kind, attachment.IdentityId, Hash(Convert.FromBase64String(attachment.CertificateDerBase64))); }
        catch (FormatException) { throw new InvalidDataException("invalid_managed_certificate"); }
    }

    static void ValidateManagedAttachments(ManagedAttachments snapshot, bool allowUnassignedMac = false)
    {
        if (!ulong.TryParse(snapshot.Revision, NumberStyles.None, CultureInfo.InvariantCulture, out _) ||
            snapshot.Attachments is not { Length: <= 128 } || snapshot.Retired is not { Length: <= 512 })
            throw new InvalidDataException("invalid_managed_attachments");

        var groups = new Dictionary<string, ManagedAttachment>(StringComparer.Ordinal);
        foreach (var definition in snapshot.Attachments)
        {
            if (definition is null) throw new InvalidDataException("invalid_managed_attachment");
            if (definition.Kind != "ad_group") continue;
            if (!ValidAdSid(definition.IdentityId) || !groups.TryAdd(definition.IdentityId, definition) ||
                definition.SourceMac != "" || definition.VlanId is < 1 or > 4094 || definition.AllowedModes is not ["l2"] ||
                definition.GroupSid is not null || definition.CertificateDerBase64 is not null || definition.NeighborAddress is not null ||
                definition.MaxUnicastFramesPerSecond is not null ||
                definition.GroupDisplayName is not null && !Text(definition.GroupDisplayName, 1024) ||
                definition.AutomaticBridgeMembership && (!definition.AutomaticMembership || !definition.JoinedEthernet))
                throw new InvalidDataException("invalid_managed_ad_group");
        }
        if (snapshot.EffectiveAttachments.Take(129).Count() > 128)
            throw new InvalidDataException("managed_group_member_limit");
        var approved = new HashSet<string>(StringComparer.Ordinal);
        foreach (var authorization in snapshot.AutomaticBridges ?? [])
        {
            if (authorization is not { GroupSid: { }, Segment: { Bridge: { } bridge } segment } ||
                !groups.TryGetValue(authorization.GroupSid, out var definition) || !definition.AutomaticBridgeMembership ||
                !approved.Add(authorization.GroupSid) || definition.VlanId != segment.VlanId || !Id(segment.HubId) ||
                bridge.PortId == 0 || !Guid.TryParseExact(bridge.InterfaceId, "D", out var adapter) || adapter == Guid.Empty ||
                bridge.InterfaceId != adapter.ToString("D") || bridge.Trunk is { } trunk && !CommercialBridgePolicy.ValidTrunk(trunk, segment.VlanId))
                throw new InvalidDataException("invalid_automatic_bridge_authorization");
        }
        if (!allowUnassignedMac && approved.Count != groups.Values.Count(row => row.AutomaticBridgeMembership))
            throw new InvalidDataException("invalid_automatic_bridge_authorization");
        foreach (var member in snapshot.GroupMembers ?? [])
        {
            if (member is not { Kind: "ad", GroupSid: { } group } || !groups.TryGetValue(group, out var definition) ||
                member.IdentityId == group || member.VlanId != definition.VlanId || member.JoinedEthernet != definition.JoinedEthernet ||
                member.AllowedModes is not ["l2"] || member.MaxUnicastFramesPerSecond is not null || !ValidAttachmentMac(member.SourceMac))
                throw new InvalidDataException("invalid_managed_ad_group_members");
        }

        var identities = new HashSet<ManagedIdentity>();
        foreach (var entry in snapshot.EffectiveAttachments)
        {
            if (entry is null || !ValidManagedIdentity(Identity(entry)) || !identities.Add(Identity(entry)) ||
                entry.VlanId is < 1 or > 4094 ||
                (!(allowUnassignedMac && entry.SourceMac == "") && !ValidAttachmentMac(entry.SourceMac)) ||
                entry.AllowedModes is not { Length: > 0 and <= 2 } ||
                entry.AllowedModes.Any(mode => mode is not ("l2" or "l3")) ||
                entry.AllowedModes.Distinct(StringComparer.Ordinal).Count() != entry.AllowedModes.Length ||
                entry.MaxUnicastFramesPerSecond is uint quota &&
                    (quota is < 1 or > 65536 || entry.Kind is not ("local" or "ad") || entry.AllowedModes is not ["l2"]) ||
                entry.JoinedEthernet && !entry.AllowedModes.Contains("l2") ||
                (entry.GroupSid is not null && (entry.Kind != "ad" || !ValidAdSid(entry.GroupSid))) ||
                entry.GroupDisplayName is not null || entry.AutomaticMembership || entry.AutomaticBridgeMembership ||
                (entry.Kind == "certificate" ? entry.CertificateDerBase64 is not { Length: > 0 and <= 10924 } : entry.CertificateDerBase64 is not null) ||
                entry.AllowedModes.Contains("l3") != (entry.NeighborAddress is not null))
                throw new InvalidDataException("invalid_managed_attachment");
            if (entry.NeighborAddress is not null) _ = Ip(entry.NeighborAddress);
        }
        if (snapshot.Retired.Any(entry => entry is null || !ValidManagedIdentity(entry) || !identities.Add(entry)))
            throw new InvalidDataException("invalid_managed_attachment_history");
    }

    static bool ValidAttachmentMac(string? value) => value is { Length: 17 } &&
        value.Split(':') is { Length: 6 } octets && octets.All(octet => octet.Length == 2) && Mac(string.Concat(octets));

    internal static ManagedAttachment[] AssignManagedSourceMacs(string org, string hub, ManagedAttachments previous, ManagedAttachment[] requested)
    {
        ValidateManagedAttachments(new(previous.Revision, requested, []), allowUnassignedMac: true);
        var earlier = previous.EffectiveAttachments.ToDictionary(Identity, row => row.SourceMac);
        var assigned = requested.Select(row => row.SourceMac == "" && earlier.TryGetValue(Identity(row), out string? address)
            ? row with { SourceMac = address } : row).ToArray();
        var reserved = previous.EffectiveAttachments.Concat(assigned).Where(row => row.SourceMac != "")
            .Select(row => (row.VlanId, row.SourceMac.ToLowerInvariant())).ToHashSet();

        for (int i = 0; i < assigned.Length; i++)
        {
            var row = assigned[i];
            if (row.Kind == "ad_group" || row.SourceMac != "") continue;
            var identity = Identity(row);
            for (int attempt = 0; attempt < 256; attempt++)
            {
                var mac = AutoLocalMac(org, hub, $"managed\0{identity.Kind}\0{identity.IdentityId}\0{identity.CertificateSha256}\0" +
                    attempt.ToString(CultureInfo.InvariantCulture));
                string address = string.Join(":", mac.Select(octet => octet.ToString("x2", CultureInfo.InvariantCulture)));
                if (!reserved.Add((row.VlanId, address))) continue;
                assigned[i] = row with { SourceMac = address };
                break;
            }
            if (assigned[i].SourceMac == "") throw new InvalidDataException("managed_mac_unavailable");
        }
        return assigned;
    }

    static string ManagedAttachmentPath(string root, string org, string hub) =>
        Path.Combine(root, "vpn-policy-attachments-" + Hash(Encoding.UTF8.GetBytes(org + "\0" + hub)) + ".json");

    static ManagedAttachmentFile? ReadManagedAttachmentFile(string root, string org, string hub)
    {
        if (!Id(org) || !Id(hub)) throw new InvalidDataException("invalid_managed_hub");
        string path = ManagedAttachmentPath(root, org, hub);
        if (!File.Exists(path)) return null;
        var doc = ReadUniqueJson(PublicFile(path, 2 * 1024 * 1024));
        var value = doc.Deserialize<ManagedAttachmentFile>(InputJson) ?? throw new InvalidDataException("invalid_managed_attachments");
        if (value.OrganizationId != org || value.HubId != hub) throw new InvalidDataException("invalid_managed_hub");
        ValidateManagedAttachments(value.State);
        if ((value.State.AutomaticBridges ?? []).Any(row => row.Segment.HubId != hub))
            throw new InvalidDataException("invalid_automatic_bridge_authorization");
        return value;
    }

    internal static ManagedAttachments ReadManagedAttachments(string root, string org, string hub) =>
        ReadManagedAttachmentFile(root, org, hub)?.State ?? new("0", [], []);

    internal static ManagedAttachments ResolveManagedGroupAttachments(string org, string hub, ManagedAttachments previous,
        ManagedAttachment[] requested, IReadOnlyDictionary<string, (string[] Members, string? DisplayName)> groupMembers,
        AutomaticBridgeAuthorization[]? automaticBridges = null)
    {
        ValidateManagedAttachments(new(previous.Revision, requested, []), allowUnassignedMac: true);
        var expanded = new List<ManagedAttachment>();
        var assignedUsers = requested.Where(item => item.Kind == "ad").Select(item => item.IdentityId).ToHashSet(StringComparer.Ordinal);
        foreach (var group in requested.Where(item => item.Kind == "ad_group"))
        {
            if (!groupMembers.TryGetValue(group.IdentityId, out var directoryGroup))
                throw new InvalidDataException("managed_directory_unavailable");
            foreach (string user in directoryGroup.Members)
            {
                if (!ValidAdSid(user) || user == group.IdentityId) throw new InvalidDataException("invalid_managed_ad_group_members");
                if (!assignedUsers.Add(user)) throw new InvalidDataException("managed_group_members_overlap");
                expanded.Add(new("ad", user, group.VlanId, "", ["l2"], GroupSid: group.IdentityId, JoinedEthernet: group.JoinedEthernet));
            }
        }
        if (requested.Count(item => item.Kind != "ad_group") + expanded.Count > 128)
            throw new InvalidDataException("managed_group_member_limit");
        // Allocate together so manual addresses and every generated address are reserved once.
        var allocatorInput = requested.Where(row => row.Kind != "ad_group").Concat(expanded).ToArray();
        var allocated = AssignManagedSourceMacs(org, hub, previous, allocatorInput);
        int definedCount = allocatorInput.Length - expanded.Count;
        int index = 0;
        var definitions = requested.Select(row => row.Kind == "ad_group"
            ? row with { GroupDisplayName = groupMembers[row.IdentityId].DisplayName } : allocated[index++]).ToArray();
        return NextManagedAttachments(previous, definitions, expanded.Count == 0 ? [] : allocated[definedCount..], automaticBridges);
    }

    static ManagedAttachments NextManagedAttachments(ManagedAttachments previous, ManagedAttachment[] definitions, ManagedAttachment[] members,
        AutomaticBridgeAuthorization[]? automaticBridges = null)
    {
        var currentKeys = definitions.Where(row => row.Kind != "ad_group").Concat(members).Select(Identity).ToHashSet();
        var retired = previous.Retired.Concat(previous.EffectiveAttachments.Select(Identity))
            .Where(key => !currentKeys.Contains(key)).Distinct().ToArray();
        ulong revision = checked(ulong.Parse(previous.Revision, CultureInfo.InvariantCulture) + 1);
        var scopes = automaticBridges ?? previous.AutomaticBridges ?? [];
        var next = new ManagedAttachments(revision.ToString(CultureInfo.InvariantCulture), definitions, retired, members.Length == 0 ? null : members,
            scopes.Length == 0 ? null : scopes);
        ValidateManagedAttachments(next);
        return next;
    }

    internal static bool RequiresAutomaticMembershipConsent(ManagedAttachments previous, ManagedAttachment[] requested) =>
        requested.Any(row => row.Kind == "ad_group" && row.AutomaticMembership && !previous.Attachments.Any(old =>
            old.Kind == "ad_group" && old.IdentityId == row.IdentityId && old.AutomaticMembership &&
            old.VlanId == row.VlanId && old.JoinedEthernet == row.JoinedEthernet));

    internal static AutomaticBridgeAuthorization[] RetainAutomaticBridgeAuthorizations(ManagedAttachments previous,
        ManagedAttachment[] requested, string[] reconfirmed) => (previous.AutomaticBridges ?? []).Where(scope =>
        !reconfirmed.Contains(scope.GroupSid, StringComparer.Ordinal) && requested.Any(row => row.Kind == "ad_group" &&
            row.IdentityId == scope.GroupSid && row.AutomaticBridgeMembership && row.VlanId == scope.Segment.VlanId)).ToArray();

    static void SaveAttachments(string root, string org, string hub, ManagedAttachments next, string actor, string reason)
    {
        string target = ManagedAttachmentPath(root, org, hub);
        string temp = target + "." + Guid.NewGuid().ToString("N") + ".pending";
        try
        {
            using (var output = DirectoryAuthenticationStore.PrivateFile(temp))
            {
                JsonSerializer.Serialize(output, new ManagedAttachmentFile(org, hub, next, actor, reason, DateTimeOffset.UtcNow), InputJson);
                output.Flush(true);
            }
            File.Move(temp, target, overwrite: true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    internal static uint ManagedPort(string org, string hub, ManagedIdentity identity)
    {
        byte[] material = Encoding.UTF8.GetBytes("KERMARIA-MANAGED-PORT-V1\0" + org + "\0" + hub + "\0" + identity.Kind + "\0" +
            identity.IdentityId + "\0" + identity.CertificateSha256);
        return BinaryPrimitives.ReadUInt32BigEndian(System.Security.Cryptography.SHA256.HashData(material)) | 0x8000_0000u;
    }

    static int[] CertificateBytes(ManagedAttachment attachment)
    {
        var (certificate, der) = ChooseCertificate(null, attachment.CertificateDerBase64, true);
        if (certificate is null || certificate.CertificateAuthority || der.Length > 8192)
            throw new InvalidDataException("invalid_managed_certificate");
        return der.Select(octet => (int)octet).ToArray();
    }

    static async Task<ManagedInputs> CaptureManagedInputs(string root, string org, string hub,
        ConfigurationStore product, CancellationToken stop, IReadOnlySet<string>? localSubjects = null)
    {
        var config = product.Read();
        var attachments = ReadManagedAttachments(root, org, hub);
        var identities = new HubIdentityDirectory(root).Read();
        var members = new HashSet<(string User, string? Group)>();
        if (localSubjects is not null)
            return new(config, new ManagedAttachments(attachments.Revision,
                attachments.Attachments.Where(row => row.Kind == "local" && localSubjects.Contains(row.IdentityId)).ToArray(),
                attachments.Retired.Where(row => row.Kind == "local" && localSubjects.Contains(row.IdentityId)).ToArray()),
                identities, members, ManagedPorts(org, hub, attachments).Keys.ToHashSet());
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            foreach (var group in attachments.Attachments.Where(row => row.Kind == "ad_group"))
            {
                try
                {
                    var enabled = await CommercialAdPolicyMembershipCore.ListEnabledGroupMembers(org, group.IdentityId, product, root, deadline.Token);
                    var present = enabled.Members.Select(member => member.SubjectId).ToHashSet(StringComparer.Ordinal);
                    foreach (var member in (attachments.GroupMembers ?? []).Where(row => row.GroupSid == group.IdentityId && present.Contains(row.IdentityId)))
                        members.Add((member.IdentityId, group.IdentityId));
                }
                catch (InvalidDataException error) { throw new ManagedPolicyRefused(error.Message); }
            }
            foreach (var batch in attachments.Attachments.Where(item => item.Kind == "ad").Chunk(8))
            {
                var verdicts = await Task.WhenAll(batch.Select(item => CommercialAdPolicyMembership.ResolveAsync(
                    org, item.IdentityId, item.GroupSid, product, root, deadline.Token)));
                for (int i = 0; i < batch.Length; i++)
                {
                    if (verdicts[i] == CommercialAdPolicyMembershipCore.Decision.Unavailable)
                        throw new ManagedPolicyRefused("managed_directory_unavailable");
                    if (verdicts[i] == CommercialAdPolicyMembershipCore.Decision.Allowed) members.Add((batch[i].IdentityId, batch[i].GroupSid));
                }
            }
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested)
        { throw new ManagedPolicyRefused("managed_directory_unavailable"); }
        return new(config, attachments, identities, members);
    }

    internal static bool ManagedAttachmentsObserved(Policy policy, string hub, ManagedAttachments desired,
        LocalHubAccountsView accounts, HubIdentitySnapshot identities, ProductConfiguration configuration)
    {
        // Check which configured directory attachments exist in the policy the engine loaded.
        // This observes the policy, without inferring current LDAP membership or login success.
        var presentDirectoryAccounts = new HashSet<(string User, string? Group)>();
        foreach (var item in desired.EffectiveAttachments.Where(item => item.Kind == "ad"))
        {
            uint port = ManagedPort(policy.OrganizationId, hub, Identity(item));
            if (!policy.SubjectBindings.Any(binding => binding.HubId == hub && binding.PortId == port &&
                binding.SubjectSid == item.IdentityId && binding.RequiredGroupSid == item.GroupSid))
                return false;
            presentDirectoryAccounts.Add((item.IdentityId, item.GroupSid));
        }
        var plan = CompileManagedPolicy(policy, hub, desired, accounts, identities, configuration, presentDirectoryAccounts,
            preparePhysicalMembershipReview: true);
        return plan.Changes is { BindingsChanged: 0, BindingsRemoved: 0, VlanSegmentsChanged: false } &&
            plan.Policy.Rules.ToHashSet().SetEquals(policy.Rules);
    }

    static void MapManagedAttachments(WebApplication app, ConfigurationStore product, string root, Func<string> actor,
        Func<byte[], CancellationToken, Task<byte[]>> runAuthority)
    {
        const string route = "/api/v1/policy-authoring/managed-attachments/{org}/{hub}";
        bool Exists(string org, string hub) => Id(org) && Id(hub) &&
            product.Read().Hubs.Any(item => item.OrganizationId == org && item.Id == hub);
        IResult Response(ManagedAttachments state) => Results.Ok(new { state.Revision, state.Attachments,
            groupMemberCounts = state.Attachments.Where(row => row.Kind == "ad_group").ToDictionary(row => row.IdentityId,
                row => (state.GroupMembers ?? []).Count(member => member.GroupSid == row.IdentityId), StringComparer.Ordinal) });

        app.MapGet(route, (string org, string hub, HttpContext context) =>
        {
            _ = Session(context, actor());
            if (!Exists(org, hub)) return Results.NotFound();
            var state = ReadManagedAttachments(root, org, hub);
            return Response(state);
        });

        app.MapGet(route + "/directory-groups/{groupSid}/members", async (string org, string hub, string groupSid, HttpContext context) =>
        {
            _ = Session(context, actor());
            if (!Exists(org, hub) || !ValidAdSid(groupSid)) return Results.NotFound();
            string revision = context.Request.Query["revision"].ToString();
            if (!ValidManagedAttachmentRevision(revision)) return Results.BadRequest(new { error = "managed_attachment_revision_required" });
            try
            {
                var desired = ReadManagedAttachments(root, org, hub);
                if (desired.Revision != revision) return Results.Conflict(new { error = "managed_attachments_changed" });
                if (!desired.Attachments.Any(row => row.Kind == "ad_group" && row.IdentityId == groupSid)) return Results.NotFound();
                var directory = await CommercialAdPolicyMembershipCore.ListEnabledGroupMembers(org, groupSid, product, root, context.RequestAborted);
                var members = SavedActiveGroupMembers(desired, groupSid, directory.Members);
                if (ReadManagedAttachments(root, org, hub).Revision != revision || !Exists(org, hub))
                    return Results.Conflict(new { error = "managed_attachments_changed" });
                return Results.Ok(new { organizationId = org, hubId = hub, groupSid, revision, members });
            }
            catch (Exception error) when (ProtectionStorageFailure(error))
            { return Results.Conflict(new { error = "managed_directory_unavailable" }); }
        });

        app.MapGet(route + "/application", async (string org, string hub, HttpContext context) =>
        {
            _ = Session(context, actor());
            var configuration = product.Read();
            if (!Id(org) || !Id(hub) || !configuration.Hubs.Any(item => item.OrganizationId == org && item.Id == hub))
                return Results.NotFound();
            string? desiredRevision = null;
            bool automaticBridgeAuthorizationRequired = false;
            IResult Result(string state, string reason) => Results.Ok(new { organizationId = org, hubId = hub, desiredRevision,
                state, reason, automaticBridgeAuthorizationRequired });
            try
            {
                var desired = ReadManagedAttachments(root, org, hub);
                desiredRevision = desired.Revision;
                if (desiredRevision == "0") return Result("not_configured", "no_managed_attachments");
                if (EngineProvisionApi.IsDirectoryGroupRefreshPending(root, org, hub))
                    return Result("pending", "directory_group_refresh_in_progress");
                var stop = context.RequestAborted;
                var observation = await CommercialSessionsApi.ObserveLocalPolicy(root, org, hub, stop);
                if (observation.Policy is not { } loaded) return Result(observation.Status, "engine_policy_unavailable");
                string authority = EngineProvisionApi.InstalledCatalogAuthority(root, org) ??
                    throw new InvalidDataException("Installed authority required");
                var files = await ResolveEnginePolicy(Path.Combine(root, "policy-authority"), org, authority, runAuthority, stop);
                byte[] document = PublicFile(files["document"], 1048576);
                if (Hash(document) != loaded.PolicySha256) return Result("pending", "publication_not_observed");
                var policy = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson) ?? throw new InvalidDataException("Policy required");
                if (policy.OrganizationId != org || policy.Revision.ToString(CultureInfo.InvariantCulture) != loaded.PolicyRevision ||
                    policy.ExpiresAt <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()) throw new InvalidDataException("Observed policy invalid");
                automaticBridgeAuthorizationRequired = (desired.AutomaticBridges ?? []).Any(scope =>
                    !CommercialBridgePolicy.SameBridgeScope(scope.Segment,
                        CommercialBridgePolicy.BridgeForVlan(policy.EthernetSegments ?? [], hub, scope.Segment.VlanId)));

                var directory = new LocalHubAccounts(root);
                var accounts = directory.Read(org, hub);
                var identities = new HubIdentityDirectory(root);
                var identitySnapshot = identities.Read();
                bool applied = ManagedAttachmentsObserved(policy, hub, desired, accounts, identitySnapshot, configuration);
                if (ReadManagedAttachments(root, org, hub).Revision != desiredRevision || product.Read().Revision != configuration.Revision ||
                    directory.Read(org, hub).Revision != accounts.Revision || identities.Read().Revision != identitySnapshot.Revision)
                    return Result("pending", "configuration_changed_during_observation");
                if (applied)
                {
                    var ports = desired.EffectiveAttachments.Where(row => row.JoinedEthernet).Select(Identity)
                        .Select(identity => ManagedPort(org, hub, identity)).ToHashSet();
                    var vlanIds = policy.SubjectBindings.Where(row => row.HubId == hub && ports.Contains(row.PortId) && row.AllowedModes.Contains("l2"))
                        .Select(row => row.VlanId).Concat(policy.Bindings.Where(row => row.HubId == hub && ports.Contains(row.PortId) &&
                            (policy.CertificateModeGrants ?? []).Any(grant => grant.HubId == hub && grant.AllowedModes.Contains("l2") &&
                                grant.CertificateSha256 == Hash(row.CertificateDer.Select(value => checked((byte)value)).ToArray())))
                            .Select(row => row.VlanId)).ToHashSet();
                    var physical = vlanIds.Select(vlan => CommercialBridgePolicy.BridgeForVlan(policy.EthernetSegments ?? [], hub, vlan))
                        .OfType<EthernetSegment>().ToArray();
                    if (!await ObserveManagedBridgeMemberships(root, org, hub, loaded.PolicyRevision, loaded.PolicySha256,
                        physical, allowIdle: false, stop)) return Result("pending", "managed_bridge_not_open");
                }
                return applied ? Result("applied", "engine_attachments_match") : Result("pending", "engine_attachments_differ");
            }
            catch (Exception error) when (error is ManagedPolicyRefused || ProtectionStorageFailure(error))
            { return Result("error", "verification_unavailable"); }
        });

        app.MapPut(route, async (string org, string hub, HttpContext context) =>
        {
            string who = actor();
            _ = Session(context, who);
            if (!Exists(org, hub)) return Results.NotFound();
            var input = await Read<SaveManagedAttachments>(context);
            string reason = CommercialAuditReason.Read(context);
            var directory = new LocalHubAccounts(root);
            try
            {
                var accounts = directory.Read(org, hub);
                using var gate = directory.LockForRevision(org, hub, accounts.Revision, product);
                var previous = ReadManagedAttachments(root, org, hub);
                if (previous.Revision != input.ExpectedRevision)
                    return Results.Conflict(new { error = "managed_attachments_changed" });
                ValidateManagedAttachments(new(previous.Revision, input.Attachments, []), allowUnassignedMac: true);
                if (EngineProvisionApi.IsDirectoryGroupRefreshPending(root, org, hub))
                    return Results.Conflict(new { error = "managed_group_refresh_pending" });
                bool groupConsentRequired = RequiresAutomaticMembershipConsent(previous, input.Attachments);
                if (groupConsentRequired && !input.ConfirmAutomaticMembership)
                    return Results.BadRequest(new { error = "managed_group_refresh_consent_required" });
                string[] bridgeConfirmations = input.ConfirmAutomaticBridgeGroups ?? [];
                if (bridgeConfirmations.Length > 128 || bridgeConfirmations.Distinct(StringComparer.Ordinal).Count() != bridgeConfirmations.Length ||
                    bridgeConfirmations.Any(id => !input.Attachments.Any(row => row.Kind == "ad_group" && row.AutomaticBridgeMembership && row.IdentityId == id)))
                    return Results.BadRequest(new { error = "managed_automatic_bridge_consent_required" });
                var automaticBridges = RetainAutomaticBridgeAuthorizations(previous, input.Attachments, bridgeConfirmations);
                var selectedBridges = input.Attachments.Where(row => row.Kind == "ad_group" &&
                    bridgeConfirmations.Contains(row.IdentityId, StringComparer.Ordinal)).ToArray();
                if (automaticBridges.Length + selectedBridges.Length != input.Attachments.Count(row => row.AutomaticBridgeMembership))
                    return Results.BadRequest(new { error = "managed_automatic_bridge_consent_required" });
                if (groupConsentRequired || selectedBridges.Length != 0)
                {
                    if (!await EngineProvisionApi.CanEnableDirectoryGroupRefresh(root, product, org, who, context.RequestAborted))
                        return Results.Conflict(new { error = "managed_group_refresh_unavailable" });
                    if (selectedBridges.Length != 0)
                    {
                        var confirmed = await ReadAutomaticBridgeAuthorizations(root, org, hub, selectedBridges, runAuthority, context.RequestAborted);
                        if (confirmed is null) return Results.Conflict(new { error = "managed_bridge_observation_unavailable" });
                        automaticBridges = [.. automaticBridges, .. confirmed];
                    }
                }
                var groups = new Dictionary<string, (string[] Members, string? DisplayName)>(StringComparer.Ordinal);
                using var groupDeadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                groupDeadline.CancelAfter(TimeSpan.FromSeconds(30));
                var requestedGroups = input.Attachments.Where(row => row.Kind == "ad_group").ToArray();
                var directorySettings = requestedGroups.Length == 0 ? null : new DirectoryAuthenticationStore(root);
                var directoryAtStart = directorySettings?.Read(org);
                foreach (var group in requestedGroups)
                {
                    var directoryGroup = await CommercialAdPolicyMembershipCore.ListEnabledGroupMembers(org, group.IdentityId,
                        product, root, groupDeadline.Token);
                    groups.Add(group.IdentityId, (directoryGroup.Members.Select(member => member.SubjectId).ToArray(), directoryGroup.DisplayName));
                }
                if (directorySettings?.Read(org) != directoryAtStart)
                    return Results.Conflict(new { error = "managed_directory_unavailable" });
                var next = ResolveManagedGroupAttachments(org, hub, previous, input.Attachments, groups, automaticBridges);
                var identities = new HubIdentityDirectory(root).Read();
                foreach (var item in next.EffectiveAttachments)
                {
                    if (item.Kind == "local" && !accounts.Accounts.Any(user => user.SubjectId == item.IdentityId))
                        return Results.BadRequest(new { error = "managed_local_identity_unavailable" });
                    if (item.Kind != "certificate") continue;
                    int[] certificate = CertificateBytes(item);
                    string fingerprint = Hash(certificate.Select(value => (byte)value).ToArray());
                    if (!identities.Users.Any(user => user.OrganizationId == org && user.HubId == hub && user.Id == item.IdentityId &&
                        string.Equals(user.CertificateSha256, fingerprint, StringComparison.OrdinalIgnoreCase)))
                        return Results.BadRequest(new { error = "managed_certificate_identity_mismatch" });
                }
                SaveAttachments(root, org, hub, next, who, reason);
                return Response(next);
            }
            catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
            { return Results.Conflict(new { error = "managed_directory_unavailable" }); }
            catch (InvalidDataException error) { return Results.BadRequest(new { error = error.Message }); }
            catch (Exception error) when (error is IOException or InvalidOperationException)
            { return Results.Conflict(new { error = "managed_attachments_unavailable" }); }
        });
    }

    static bool ValidManagedAttachmentRevision(string? revision) => ulong.TryParse(revision, NumberStyles.None, CultureInfo.InvariantCulture,
        out ulong number) && number > 0 && number.ToString(CultureInfo.InvariantCulture) == revision;

    private sealed record SavedGroupMember(string SubjectId, string Principal, string DisplayName, string SourceMac);

    private static SavedGroupMember[] SavedActiveGroupMembers(ManagedAttachments desired, string groupSid,
        CommercialAdPolicyMembershipCore.EnabledGroupMember[] directory)
    {
        var saved = (desired.GroupMembers ?? []).Where(row => row.GroupSid == groupSid)
            .ToDictionary(row => row.IdentityId, StringComparer.Ordinal);
        return directory.Where(member => saved.ContainsKey(member.SubjectId))
            .Select(member => new SavedGroupMember(member.SubjectId, member.Principal, member.DisplayName, saved[member.SubjectId].SourceMac))
            .OrderBy(member => member.DisplayName, StringComparer.OrdinalIgnoreCase).ThenBy(member => member.Principal, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    static IReadOnlyDictionary<uint, ManagedIdentity> ManagedPorts(string org, string hub, ManagedAttachments desired)
    {
        var ports = new Dictionary<uint, ManagedIdentity>();
        foreach (var identity in desired.EffectiveAttachments.Select(Identity).Concat(desired.Retired))
            if (!ports.TryAdd(ManagedPort(org, hub, identity), identity))
                throw new ManagedPolicyRefused("managed_port_collision");
        return ports;
    }

    // Projects a candidate only. The host verifies the source revisions,
    // independent trust, signature and checkpoint before applying this result.
    public static ManagedPolicyPlan CompileManagedPolicy(Policy previous, string hub, ManagedAttachments desired,
        LocalHubAccountsView accounts, HubIdentitySnapshot identities, ProductConfiguration config,
        IReadOnlySet<(string User, string? Group)> verifiedMembers, bool preparePhysicalMembershipReview = false,
        bool applyIpAcl = true)
    {
        ValidateManagedAttachments(desired);
        string org = previous.OrganizationId;
        if (!config.Hubs.Any(item => item.OrganizationId == org && item.Id == hub))
            throw new ManagedPolicyRefused("managed_hub_unavailable");
        var ports = ManagedPorts(org, hub, desired);
        var certificates = previous.Bindings.ToList();
        var subjects = previous.SubjectBindings.ToList();
        var modes = (previous.CertificateModeGrants ?? []).ToList();
        var segments = (previous.EthernetSegments ?? []).ToList();
        var routes = previous.Router?.Interfaces.ToArray() ?? [];
        var rules = previous.Rules.ToList();
        var priorCertificates = new Dictionary<uint, Binding>();
        var priorSubjects = new Dictionary<uint, SubjectBinding>();
        var priorModes = new Dictionary<uint, string[]>();
        var physicalMemberships = new Dictionary<ushort, EthernetSegment>();
        int changed = 0, removed = 0;
        bool vlanChanged = false;

        foreach (var (port, identity) in ports)
        {
            var subject = subjects.SingleOrDefault(item => item.HubId == hub && item.PortId == port);
            var cert = certificates.SingleOrDefault(item => item.HubId == hub && item.PortId == port);
            if (routes.Any(item => item.HubId == hub && item.PortId == port) ||
                segments.Any(item => item.HubId == hub && item.Bridge?.PortId == port) ||
                subject is not null && (identity.Kind == "certificate" || subject.OrganizationId != org || subject.SubjectSid != identity.IdentityId) ||
                cert is not null && (identity.Kind != "certificate" || cert.OrganizationId != org ||
                    Hash(cert.CertificateDer.Select(value => (byte)value).ToArray()) != identity.CertificateSha256))
                throw new ManagedPolicyRefused("managed_port_collision");

            if (subject is not null)
            {
                priorSubjects.Add(port, subject);
                subjects.Remove(subject);
            }
            if (cert is not null)
            {
                priorCertificates.Add(port, cert);
                priorModes.Add(port, modes.SingleOrDefault(item => item.HubId == hub && item.CertificateSha256 == identity.CertificateSha256)?.AllowedModes ?? []);
                certificates.Remove(cert);
                modes.RemoveAll(item => item.HubId == hub && item.CertificateSha256 == identity.CertificateSha256);
            }
        }

        var active = new HashSet<uint>();
        var resetPorts = new HashSet<uint>();
        foreach (var item in desired.EffectiveAttachments)
        {
            var identity = Identity(item);
            uint port = ManagedPort(org, hub, identity);
            string[] enabled = item.AllowedModes;
            if (identity.Kind == "local")
            {
                var account = accounts.Accounts.SingleOrDefault(account => account.SubjectId == identity.IdentityId);
                enabled = account is { Enabled: true } ? item.AllowedModes.Where(mode =>
                    account.Effective.Any(grant => grant.Mode == mode && grant.Allowed)).ToArray() : [];
            }
            else if (identity.Kind == "ad" && !verifiedMembers.Contains((identity.IdentityId, item.GroupSid))) enabled = [];
            else if (identity.Kind == "certificate")
            {
                var user = identities.Users.SingleOrDefault(user => user.OrganizationId == org && user.HubId == hub && user.Id == identity.IdentityId);
                if (user is not { Enabled: true } || !string.Equals(user.CertificateSha256, identity.CertificateSha256, StringComparison.OrdinalIgnoreCase) ||
                    user.GroupIds.Any(groupId => !identities.Groups.Any(group => group.OrganizationId == org && group.HubId == hub && group.Id == groupId && group.Enabled)))
                    enabled = [];
            }
            string? revoked = identity.Kind == "local" ? LocalSubjectDigest(org, identity.IdentityId) :
                identity.Kind == "certificate" ? identity.CertificateSha256 :
                SignedSubjectDigest(org, identity.IdentityId, "KERMARIA-AD-SUBJECT-V1\0"u8);
            if (enabled.Length == 0 || previous.RevokedSubjects.Contains(revoked, StringComparer.Ordinal)) continue;

            var sourceMac = Convert.FromHexString(item.SourceMac.Replace(":", "", StringComparison.Ordinal)).Select(value => (int)value).ToArray();
            if (subjects.Any(candidate => candidate.HubId == hub && candidate.SubjectSid == identity.IdentityId) ||
                identity.CertificateSha256 is not null && certificates.Any(candidate => candidate.HubId == hub &&
                    Hash(candidate.CertificateDer.Select(value => (byte)value).ToArray()) == identity.CertificateSha256))
                throw new ManagedPolicyRefused("managed_identity_has_existing_binding");
            if (subjects.Any(candidate => candidate.HubId == hub && candidate.VlanId == item.VlanId && candidate.SourceMac.SequenceEqual(sourceMac)) ||
                certificates.Any(candidate => candidate.HubId == hub && candidate.VlanId == item.VlanId && candidate.SourceMac.SequenceEqual(sourceMac)) ||
                routes.Any(candidate => candidate.HubId == hub && candidate.VlanId == item.VlanId && candidate.Mac.SequenceEqual(sourceMac)))
                throw new ManagedPolicyRefused("managed_mac_in_use");

            var oldSubject = priorSubjects.GetValueOrDefault(port);
            var oldCertificate = priorCertificates.GetValueOrDefault(port);
            ushort? oldVlan = oldSubject?.VlanId ?? oldCertificate?.VlanId;
            int[]? oldMac = oldSubject?.SourceMac ?? oldCertificate?.SourceMac;
            string[] oldModes = oldSubject?.AllowedModes ?? priorModes.GetValueOrDefault(port) ?? [];
            bool coordinatesChanged = oldVlan != item.VlanId || oldMac is null || !oldMac.SequenceEqual(sourceMac);
            var signedCertificate = identity.Kind == "local"
                ? accounts.Accounts.Single(account => account.SubjectId == identity.IdentityId).SignedCertificate : null;
            bool requireDirectoryFreshness = identity.Kind == "ad" && item.GroupSid is null;
            bool authenticationChanged = oldSubject?.RequiredGroupSid != item.GroupSid || oldSubject?.SignedCertificate != signedCertificate ||
                (oldSubject?.RequireDirectoryFreshness ?? false) != requireDirectoryFreshness;
            if (enabled.Contains("l2") && (coordinatesChanged || !oldModes.Contains("l2") || authenticationChanged) &&
                CommercialBridgePolicy.BridgeForVlan(segments, hub, item.VlanId) is { } physical)
            {
                if (!preparePhysicalMembershipReview || !item.JoinedEthernet)
                    throw new ManagedPolicyRefused("managed_physical_bridge_requires_explicit_policy");
                physicalMemberships.TryAdd(physical.VlanId, physical);
            }
            bool neighborChanged = false;
            if (enabled.Contains("l3"))
            {
                int position = Array.FindIndex(routes, itemRoute => itemRoute.HubId == hub && itemRoute.VlanId == item.VlanId);
                if (position < 0) throw new ManagedPolicyRefused("managed_router_required");
                var target = routes[position];
                var old = target.Neighbors.SingleOrDefault(neighbor => neighbor.Mac.SequenceEqual(sourceMac));
                neighborChanged = old?.Address != item.NeighborAddress;
                if (neighborChanged && old is not null && oldMac is not null && oldMac.SequenceEqual(sourceMac) && oldVlan == item.VlanId)
                    target = target with { Neighbors = target.Neighbors.Where(neighbor => !neighbor.Mac.SequenceEqual(sourceMac)).ToArray() };
                routes[position] = AddLocalNeighbor(target, item.NeighborAddress, sourceMac);
            }

            if (coordinatesChanged || neighborChanged || !oldModes.SequenceEqual(enabled) || authenticationChanged)
            {
                changed++;
                // Dropping L3 while retaining the same L2 endpoint does not
                // revoke its existing Ethernet rules to the router or peers.
                bool l3OnlyWithdrawal = !coordinatesChanged && !neighborChanged && !authenticationChanged &&
                    oldModes.Contains("l2") && oldModes.Contains("l3") && enabled.Length == 1 && enabled[0] == "l2";
                if (!l3OnlyWithdrawal) resetPorts.Add(port);
            }
            else if (oldSubject?.MaxUnicastFramesPerSecond != item.MaxUnicastFramesPerSecond) changed++;
            if (identity.Kind == "certificate")
            {
                int[] der = CertificateBytes(item);
                certificates.Add(new(der, org, hub, port, item.VlanId, sourceMac, oldCertificate?.MaxUnicastFramesPerSecond));
                modes.Add(new(hub, identity.CertificateSha256!, enabled));
            }
            else subjects.Add(new(org, identity.IdentityId, hub, port, item.VlanId, sourceMac, enabled, item.GroupSid,
                signedCertificate, requireDirectoryFreshness, item.MaxUnicastFramesPerSecond));
            active.Add(port);
        }

        foreach (uint port in priorSubjects.Keys.Concat(priorCertificates.Keys))
        {
            var priorSubject = priorSubjects.GetValueOrDefault(port);
            var priorCertificate = priorCertificates.GetValueOrDefault(port);
            var previousMac = priorSubject?.SourceMac ?? priorCertificate!.SourceMac;
            ushort previousVlan = priorSubject?.VlanId ?? priorCertificate!.VlanId;
            if (!active.Contains(port)) { removed++; resetPorts.Add(port); }
            // A remaining L2 binding can still route Ethernet frames through
            // this neighbor. Its provenance is not tracked, so preserve it.
            if (subjects.Any(item => item.HubId == hub && item.VlanId == previousVlan && item.SourceMac.SequenceEqual(previousMac)) ||
                certificates.Any(item => item.HubId == hub && item.VlanId == previousVlan && item.SourceMac.SequenceEqual(previousMac))) continue;
            for (int i = 0; i < routes.Length; i++)
                if (routes[i].HubId == hub && routes[i].VlanId == previousVlan)
                    routes[i] = routes[i] with { Neighbors = routes[i].Neighbors.Where(neighbor => !neighbor.Mac.SequenceEqual(previousMac)).ToArray() };
        }
        rules.RemoveAll(rule => rule.HubId == hub && (resetPorts.Contains(rule.FromPort) || resetPorts.Contains(rule.ToPort)));
        foreach (var subject in subjects.Where(item => item.HubId == hub && active.Contains(item.PortId) && item.AllowedModes.Contains("l3")))
            AddRouterRules(subject.PortId, subject.VlanId);
        foreach (var cert in certificates.Where(item => item.HubId == hub && active.Contains(item.PortId) &&
            modes.Any(grant => grant.HubId == hub && grant.CertificateSha256 == ports[item.PortId].CertificateSha256 && grant.AllowedModes.Contains("l3"))))
            AddRouterRules(cert.PortId, cert.VlanId);

        void AddRouterRules(uint port, ushort vlan)
        {
            uint router = routes.Single(item => item.HubId == hub && item.VlanId == vlan).PortId;
            foreach (Rule rule in new[] { new Rule(org, hub, port, router), new Rule(org, hub, router, port) })
                if (!rules.Contains(rule)) rules.Add(rule);
        }

        var ethernet = desired.EffectiveAttachments.Where(item => active.Contains(ManagedPort(org, hub, Identity(item)))).ToArray();
        int cleared = segments.RemoveAll(segment =>
        {
            if (segment.HubId != hub || CommercialBridgePolicy.BridgeForVlan(previous.EthernetSegments ?? [], hub, segment.VlanId) is not null ||
                ethernet.Any(item => item.VlanId == segment.VlanId && item.JoinedEthernet))
                return false;
            var oldPorts = previous.SubjectBindings.Where(item => item.HubId == hub && item.VlanId == segment.VlanId).Select(item => item.PortId)
                .Concat(previous.Bindings.Where(item => item.HubId == hub && item.VlanId == segment.VlanId).Select(item => item.PortId)).ToArray();
            return oldPorts.Length != 0 && oldPorts.All(ports.ContainsKey);
        });
        vlanChanged |= cleared != 0;
        foreach (var vlan in ethernet.Where(item => item.JoinedEthernet).Select(item => item.VlanId).Distinct())
        {
            if (segments.Any(segment => segment.HubId == hub && segment.VlanId == vlan)) continue;
            if (previous.SubjectBindings.Any(item => item.HubId == hub && item.VlanId == vlan && !ports.ContainsKey(item.PortId)) ||
                previous.Bindings.Any(item => item.HubId == hub && item.VlanId == vlan && !ports.ContainsKey(item.PortId)))
                throw new ManagedPolicyRefused("managed_vlan_has_existing_ports");
            segments.Add(new(hub, vlan, null));
            vlanChanged = true;
        }
        foreach (var item in ethernet)
        {
            uint port = ManagedPort(org, hub, Identity(item));
            bool l2 = subjects.Any(binding => binding.HubId == hub && binding.PortId == port && binding.AllowedModes.Contains("l2")) ||
                modes.Any(grant => grant.HubId == hub && grant.CertificateSha256 == ports[port].CertificateSha256 && grant.AllowedModes.Contains("l2"));
            if (l2 && item.JoinedEthernet != segments.Any(segment => segment.HubId == hub && segment.VlanId == item.VlanId))
                throw new ManagedPolicyRefused("managed_vlan_join_requires_explicit_selection");
        }

        var oldAcl = previous.IpAccessRules ?? [];
        var scopedAcl = applyIpAcl ? CompileHubIpAcl(previous, hub, config) : [];
        bool aclChanged = applyIpAcl && !oldAcl.Where(rule => rule.HubId == hub).SequenceEqual(scopedAcl);
        var acl = applyIpAcl ? oldAcl.Where(rule => rule.HubId != hub).Concat(scopedAcl).ToArray() : oldAcl;
        var peerQuotas = RetainPeerQuotas(previous, hub, subjects, certificates, modes, rules, segments);
        return new(previous with
        {
            SubjectBindings = subjects.ToArray(), Bindings = certificates.ToArray(), Rules = rules.ToArray(),
            CertificateModeGrants = modes.Count == 0 ? previous.CertificateModeGrants is null ? null : [] : modes.ToArray(),
            EthernetSegments = segments.Count == 0 && previous.EthernetSegments is null ? null : segments.ToArray(),
            Router = RetainPasswordNetworks(previous.Router is null ? null : previous.Router with { Interfaces = routes }, subjects),
            IpAccessRules = acl.Length == 0 ? previous.IpAccessRules : acl,
            PeerUnicastQuotas = peerQuotas,
        }, new(changed, removed, vlanChanged, aclChanged, physicalMemberships.Count == 0 ? null :
            physicalMemberships.Values.OrderBy(row => row.VlanId).ToArray()));
    }

    internal static PeerUnicastQuota[]? RetainPeerQuotas(Policy previous, string hub, IReadOnlyList<SubjectBinding> subjects,
        IReadOnlyList<Binding> certificates, IReadOnlyList<CertificateModeGrant> modes, IReadOnlyList<Rule> rules,
        IReadOnlyList<EthernetSegment> segments)
    {
        (ushort Vlan, bool LegacyQuota)? L2Port(uint port)
        {
            var subject = subjects.SingleOrDefault(item => item.HubId == hub && item.PortId == port && item.AllowedModes.Contains("l2", StringComparer.Ordinal));
            if (subject is not null) return (subject.VlanId, false);
            var cert = certificates.SingleOrDefault(item => item.HubId == hub && item.PortId == port);
            if (cert is null) return null;
            string hash = Hash(cert.CertificateDer.Select(value => checked((byte)value)).ToArray());
            return modes.Any(item => item.HubId == hub && item.CertificateSha256 == hash && item.AllowedModes.Contains("l2", StringComparer.Ordinal))
                ? (cert.VlanId, cert.MaxUnicastFramesPerSecond is not null) : null;
        }
        bool RetainPeerQuota(PeerUnicastQuota quota)
        {
            if (quota.HubId != hub) return true;
            var from = L2Port(quota.FromPort); var to = L2Port(quota.ToPort);
            if (from is null || to is null || from.Value.Vlan != to.Value.Vlan || from.Value.LegacyQuota) return false;
            return quota.Authorization == "rule"
                ? rules.Any(rule => rule.OrganizationId == previous.OrganizationId && rule.HubId == hub && rule.FromPort == quota.FromPort && rule.ToPort == quota.ToPort)
                : quota.Authorization == "segment" && segments.Any(segment => segment.HubId == hub && segment.VlanId == from.Value.Vlan);
        }
        var peerQuotas = previous.PeerUnicastQuotas?.Where(RetainPeerQuota).ToArray();
        return peerQuotas is { Length: 0 } ? null : peerQuotas;
    }

    static IpAccessRule[] CompileHubIpAcl(Policy previous, string hub, ProductConfiguration config)
    {
        var scope = config.Acl.Where(rule => rule.HubId == hub && rule.OrganizationId == previous.OrganizationId).ToArray();
        if (scope.Any(rule => rule.Port is not null && rule.Protocol is not ("tcp" or "udp") ||
            IPNetwork.Parse(rule.Source).BaseAddress.AddressFamily != IPNetwork.Parse(rule.Destination).BaseAddress.AddressFamily))
            throw new ManagedPolicyRefused("managed_ip_acl_incompatible");
        var scoped = scope.Select(rule => new IpAccessRule(hub, rule.Action, rule.Protocol, IPNetwork.Parse(rule.Source).ToString(),
            IPNetwork.Parse(rule.Destination).ToString(), rule.Port)).Distinct().ToArray();
        if (scoped.Length == 0 && previous.IpAccessRules?.Any(rule => rule.HubId == hub) == true)
            return [new(hub, "deny", "any", "0.0.0.0/0", "0.0.0.0/0", null), new(hub, "deny", "any", "::/0", "::/0", null)];
        return scoped;
    }
}
