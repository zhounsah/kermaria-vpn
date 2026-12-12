using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static partial class CommercialPolicyAuthoringApi
{
    sealed record LocalRightsSelection(string OrganizationId, string HubId, string AccountRevision,
        string AuthorityId, string BasePolicySha256, string Custodian, string RevocationScope, NewLocalBinding[]? NewBindings = null,
        bool Renew = false, ulong? AclConfigurationRevision = null, CommercialBridgePolicy.Request? Bridge = null,
        string? ManagedAttachmentRevision = null, string? RevokeLocalSubjectId = null, GroupRightsSelection? Group = null,
        PeerQuotaSelection? PeerQuota = null);
    sealed record LocalRightsCurrentSelection(string OrganizationId, string HubId, string AccountRevision, bool Renew = false,
        ulong? AclConfigurationRevision = null, CommercialBridgePolicy.Request? Bridge = null, string? ExpectedPolicySha256 = null,
        string? ManagedAttachmentRevision = null, string? RevokeLocalSubjectId = null, GroupRightsSelection? Group = null,
        PeerQuotaSelection? PeerQuota = null);
    internal sealed record PeerQuotaSelection(
        [property:JsonNumberHandling(JsonNumberHandling.Strict)] uint FromPort,
        [property:JsonNumberHandling(JsonNumberHandling.Strict)] uint ToPort,
        [property:JsonNumberHandling(JsonNumberHandling.Strict)] uint? MaxFramesPerSecond, string Authorization);
    sealed record GroupRightsSelection(string GroupId, GroupAccountDelta[] Accounts);
    sealed record GroupAccountDelta(string SubjectId, string[] PreviousModes, string[] NextModes);
    sealed record LocalRightsConfirmation(string ConfirmationSha256, bool ApplyToEngine = false, bool StartWhenStopped = false,
        bool AcceptPhysicalBridgeMembership = false);
    sealed record LocalRightsReview(string Actor, DateTimeOffset Expires, string ConfirmationSha256,
        string SignerConfirmation, LocalRightsSelection Selection, AuthoringRequest Request, string? ObservedRevision, ManagedInputs? Managed,
        AutoLocalNetwork? Network, RenewalInputs? Renewal, EthernetSegment[] PhysicalBridgeMemberships, bool LiveLocalWithdrawal);
    sealed record RenewalInputs(ulong ConfigurationRevision, ulong IdentityRevision, RenewalHub[] Hubs);
    sealed record RenewalHub(string HubId, string AttachmentRevision, AutoLocalNetwork Network,
        IReadOnlySet<(string User, string? Group)> VerifiedMembers);
    sealed record AutoLocalNetwork(string Revision, ushort? VlanId, string? DefaultGroupId = null, bool ApplyNewAccounts = false, bool CreateSegment = false);
    // Undefined means an old client omitted the property; JSON null explicitly clears the group.
    sealed record SaveAutoLocalNetwork(string ExpectedRevision, ushort? VlanId, JsonElement DefaultGroupId = default,
        JsonElement ApplyNewAccounts = default, JsonElement CreateSegment = default);
    sealed record AutoLocalNetworkFile(string OrganizationId, string HubId, AutoLocalNetwork State, string Actor, string Reason, DateTimeOffset At);
    internal sealed record LocalBindingChange(string SubjectId, string? Username, uint PortId, string[] PreviousModes, string[] NextModes);
    internal sealed record LocalBindingBlocker(string SubjectId, string Username, string[] Modes, string Reason);
    internal sealed record NewLocalBinding(string SubjectId, uint PortId, ushort VlanId, string SourceMac, bool JoinEthernetSegment,
        uint? RouterPortId, string? NeighborAddress, uint[] FromPorts, uint[] ToPorts);
    internal sealed record AddedLocalBinding(string SubjectId, uint PortId, ushort VlanId, string SourceMac, bool JoinsEthernetSegment,
        uint? RouterPortId, string? NeighborAddress);
    internal sealed record LocalBindingPlan(Policy Policy, LocalBindingChange[] Changes, LocalBindingBlocker[] Blockers,
        Rule[] RemovedRules, AddedLocalBinding[] AddedBindings, Rule[] AddedRules, ushort? CreatedLocalVlan = null, ushort? RetiredLocalVlan = null);
    sealed class LocalBindingRefused(string code) : Exception(code);

    static readonly ConcurrentDictionary<string, LocalRightsReview> PendingLocalRights = new();

    static bool IsPolicyDigest(string? value) => value is { Length: 64 } && value.All(ch => char.IsAsciiDigit(ch) || ch is >= 'a' and <= 'f');

    // This path changes only accounting annotations on a verified predecessor.
    internal static Policy PreparePeerQuota(Policy previous, string hub, PeerQuotaSelection request)
    {
        Policy OnlyQuota(Policy candidate)
        {
            var before = JsonSerializer.SerializeToNode(previous, PolicyJson)!.AsObject();
            var after = JsonSerializer.SerializeToNode(candidate, PolicyJson)!.AsObject();
            before.Remove("peer_unicast_quotas"); after.Remove("peer_unicast_quotas");
            if (!JsonNode.DeepEquals(before, after)) throw new InvalidDataException("peer_quota_contains_other_changes");
            return candidate;
        }
        if (request.FromPort == 0 || request.ToPort == 0 || request.FromPort == request.ToPort ||
            request.Authorization is not ("rule" or "segment") || request.MaxFramesPerSecond is 0 or > 65536)
            throw new InvalidDataException("invalid_peer_quota");
        var old = previous.PeerUnicastQuotas ?? [];
        var existing = old.SingleOrDefault(item => item.HubId == hub && item.FromPort == request.FromPort && item.ToPort == request.ToPort);
        if (request.MaxFramesPerSecond is null)
        {
            if (existing is null || existing.Authorization != request.Authorization) throw new InvalidDataException("peer_quota_not_found");
            var retained = old.Where(item => item != existing).ToArray();
            return OnlyQuota(previous with { PeerUnicastQuotas = retained.Length == 0 ? null : retained });
        }
        (ushort Vlan, bool LegacyQuota)? Find(uint port)
        {
            var subject = previous.SubjectBindings.SingleOrDefault(item => item.OrganizationId == previous.OrganizationId &&
                item.HubId == hub && item.PortId == port && item.AllowedModes.Contains("l2", StringComparer.Ordinal));
            if (subject is not null) return (subject.VlanId, false);
            var certificate = previous.Bindings.SingleOrDefault(item => item.OrganizationId == previous.OrganizationId && item.HubId == hub && item.PortId == port);
            if (certificate is null) return null;
            string hash = Hash(certificate.CertificateDer.Select(value => checked((byte)value)).ToArray());
            return previous.CertificateModeGrants?.Any(item => item.HubId == hub && item.CertificateSha256 == hash &&
                item.AllowedModes.Contains("l2", StringComparer.Ordinal)) == true
                ? (certificate.VlanId, certificate.MaxUnicastFramesPerSecond is not null) : null;
        }
        var from = Find(request.FromPort); var to = Find(request.ToPort);
        if (from is null || to is null || from.Value.Vlan != to.Value.Vlan || from.Value.LegacyQuota)
            throw new InvalidDataException("peer_quota_requires_l2_clients");
        bool authorized = request.Authorization == "rule"
            ? previous.Rules.Any(rule => rule.OrganizationId == previous.OrganizationId && rule.HubId == hub &&
                rule.FromPort == request.FromPort && rule.ToPort == request.ToPort)
            : (previous.EthernetSegments ?? []).Any(segment => segment.HubId == hub && segment.VlanId == from.Value.Vlan);
        if (!authorized) throw new InvalidDataException("peer_quota_requires_existing_authorization");
        var candidate = new PeerUnicastQuota(hub, request.FromPort, request.ToPort, request.MaxFramesPerSecond.Value, request.Authorization);
        if (candidate == existing) throw new InvalidDataException("peer_quota_unchanged");
        if (existing is null && old.Length >= 4096) throw new InvalidDataException("peer_quota_limit");
        return OnlyQuota(previous with { PeerUnicastQuotas = existing is null ? [.. old, candidate] : old.Select(item => item == existing ? candidate : item).ToArray() });
    }

    // Renewal preserves every policy right and keeps the signer's seven-day limit.
    internal static Policy RenewUnchangedPolicy(Policy previous, ulong now, bool allowExpiredRecovery = false)
    {
        const ulong lifetime = 7 * 24 * 60 * 60;
        if (previous.Revision == ulong.MaxValue || previous.IssuedAt > now ||
            (!allowExpiredRecovery && previous.ExpiresAt <= now) || now > ulong.MaxValue - lifetime || now + lifetime <= previous.ExpiresAt)
            throw new InvalidDataException("policy_renewal_unavailable");
        return previous with { Revision = previous.Revision + 1, IssuedAt = now, ExpiresAt = now + lifetime };
    }

    internal static bool HasRenewableHubScope(Policy policy, IReadOnlySet<string> hubs) =>
        policy.Bindings.All(binding => binding.OrganizationId == policy.OrganizationId && hubs.Contains(binding.HubId)) &&
        policy.SubjectBindings.All(binding => binding.OrganizationId == policy.OrganizationId && hubs.Contains(binding.HubId)) &&
        policy.Rules.All(rule => rule.OrganizationId == policy.OrganizationId && hubs.Contains(rule.HubId)) &&
        policy.CertificateModeGrants?.Any(grant => !hubs.Contains(grant.HubId)) != true &&
        policy.EthernetSegments?.Any(segment => !hubs.Contains(segment.HubId)) != true &&
        policy.IpAccessRules?.Any(rule => !hubs.Contains(rule.HubId)) != true &&
        policy.LocalAccountFreshness?.Any(window => !hubs.Contains(window.HubId)) != true &&
        policy.Router?.Interfaces.Any(item => !hubs.Contains(item.HubId)) != true &&
        policy.Router?.ClientNetworks?.Any(item => !hubs.Contains(item.HubId)) != true &&
        policy.Router?.SubjectNetworks?.Any(item => !hubs.Contains(item.HubId)) != true &&
        policy.IpsecTunnels is not { Length: > 0 };

    // An observation confirms only the exact verified publication, not the
    // current state of every saved hub configuration.
    internal static string PolicyApplicationState(ulong? publishedRevision, string? publishedHash, ulong? expiresAt,
        bool trustVerified, string? observedRevision, string? observedHash, ulong now)
    {
        if (publishedRevision is null) return "not_configured";
        if (!trustVerified || publishedRevision == 0 || !IsPolicyDigest(publishedHash) || expiresAt is null || expiresAt <= now ||
            !ulong.TryParse(observedRevision, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out ulong observed) ||
            observed == 0 || observed.ToString(System.Globalization.CultureInfo.InvariantCulture) != observedRevision || !IsPolicyDigest(observedHash))
            return "error";
        if (observed == publishedRevision && observedHash == publishedHash) return "applied";
        return observed < publishedRevision ? "pending" : "error";
    }

    static string HashRevocationReview(RevocationReview review)
    {
        if (!Text(review.Scope, 512) || review.ExcludedAuthoritySha256 is not { Length: <= 256 } ||
            review.RequiredRevokedSubjects is not { Length: <= 256 } ||
            review.ExcludedAuthoritySha256.Any(value => !IsPolicyDigest(value)) || review.RequiredRevokedSubjects.Any(value => !IsPolicyDigest(value)) ||
            review.ExcludedAuthoritySha256.Distinct(StringComparer.Ordinal).Count() != review.ExcludedAuthoritySha256.Length ||
            review.RequiredRevokedSubjects.Distinct(StringComparer.Ordinal).Count() != review.RequiredRevokedSubjects.Length)
            throw new InvalidDataException("invalid revocation review");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(review, CliJson);
        return Hash(Encoding.ASCII.GetBytes("KERMARIA-REVOCATION-REVIEW-V1\0").Concat(bytes).ToArray());
    }

    static string LocalSubjectDigest(string organization, string subject) =>
        SignedSubjectDigest(organization, subject, "KERMARIA-LOCAL-SUBJECT-V1\0"u8);

    static string SignedSubjectDigest(string organization, string subject, ReadOnlySpan<byte> domain)
    {
        // Wire representation shared with kvp_policy::subject_hash.
        Span<byte> identity = stackalloc byte[domain.Length + 4 + organization.Length + subject.Length];
        domain.CopyTo(identity);
        Span<byte> organizationField = identity[domain.Length..];
        BinaryPrimitives.WriteUInt16BigEndian(organizationField, (ushort)organization.Length);
        Encoding.ASCII.GetBytes(organization, organizationField[2..]);
        Span<byte> subjectField = organizationField[(2 + organization.Length)..];
        BinaryPrimitives.WriteUInt16BigEndian(subjectField, (ushort)subject.Length);
        Encoding.ASCII.GetBytes(subject, subjectField[2..]);
        return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(identity));
    }

    // Call only with a verified policy and the selected hub's persisted snapshot.
    internal static LocalBindingPlan PlanLocalBindings(Policy previous, string hub, LocalHubAccountsView desired,
        IReadOnlySet<uint>? managedPorts = null, IReadOnlySet<string>? localSubjects = null)
    {
        var accounts = desired.Accounts.ToDictionary(account => account.SubjectId, StringComparer.Ordinal);
        var modes = accounts.Values.ToDictionary(account => account.SubjectId,
            account => account.Enabled ? account.Effective.Where(entry => entry.Allowed).Select(entry => entry.Mode).ToArray() : [],
            StringComparer.Ordinal);
        var revoked = previous.RevokedSubjects.ToHashSet(StringComparer.Ordinal);
        var known = new HashSet<string>(StringComparer.Ordinal);
        var retiredPorts = new HashSet<uint>();
        var retiredL2Ports = new HashSet<uint>();
        var retiredL3Bindings = new List<SubjectBinding>();
        var bindings = new List<SubjectBinding>();
        var changes = new List<LocalBindingChange>();
        var blockers = new List<LocalBindingBlocker>();

        foreach (var binding in previous.SubjectBindings)
        {
            if (binding.OrganizationId != previous.OrganizationId || binding.HubId != hub || !LocalHubAccounts.ValidSubjectId(binding.SubjectSid) ||
                (localSubjects is not null && !localSubjects.Contains(binding.SubjectSid)))
            {
                bindings.Add(binding);
                continue;
            }

            known.Add(binding.SubjectSid);
            if (managedPorts?.Contains(binding.PortId) == true)
            {
                bindings.Add(binding);
                continue;
            }
            var account = accounts.GetValueOrDefault(binding.SubjectSid);
            string[] wanted = modes.GetValueOrDefault(binding.SubjectSid) ?? [];
            if (wanted.Length > 0 && revoked.Contains(LocalSubjectDigest(previous.OrganizationId, binding.SubjectSid)))
            {
                blockers.Add(new(binding.SubjectSid, account!.Username, wanted, "subject_revoked"));
                bindings.Add(binding);
                continue;
            }
            if (wanted.Length == binding.AllowedModes.Length && wanted.All(binding.AllowedModes.Contains) &&
                binding.SignedCertificate == account?.SignedCertificate)
            {
                bindings.Add(binding);
                continue;
            }
            if (wanted.Contains("l2") && (!binding.AllowedModes.Contains("l2") || binding.SignedCertificate != account?.SignedCertificate) &&
                CommercialBridgePolicy.BridgeForVlan(previous.EthernetSegments ?? [], hub, binding.VlanId)?.Bridge?.Trunk is not null)
                throw new LocalBindingRefused("local_binding_trunk_requires_managed_membership");

            changes.Add(new(binding.SubjectSid, account?.Username, binding.PortId, binding.AllowedModes, wanted));
            if (binding.AllowedModes.Contains("l2") && !wanted.Contains("l2")) retiredL2Ports.Add(binding.PortId);
            if (wanted.Length == 0)
            {
                retiredPorts.Add(binding.PortId);
                if (binding.AllowedModes.Contains("l3")) retiredL3Bindings.Add(binding);
            }
            else bindings.Add(binding with
            {
                AllowedModes = wanted, SignedCertificate = account?.SignedCertificate,
                MaxUnicastFramesPerSecond = wanted is ["l2"] ? binding.MaxUnicastFramesPerSecond : null
            });
        }

        foreach (var account in accounts.Values)
        {
            string[] wanted = modes[account.SubjectId];
            if (wanted.Length == 0 || known.Contains(account.SubjectId)) continue;
            string reason = revoked.Contains(LocalSubjectDigest(previous.OrganizationId, account.SubjectId)) ? "subject_revoked" : "binding_missing";
            blockers.Add(new(account.SubjectId, account.Username, wanted, reason));
        }

        bool RetiresRule(Rule rule) => rule.OrganizationId == previous.OrganizationId && rule.HubId == hub &&
            (retiredPorts.Contains(rule.FromPort) || retiredPorts.Contains(rule.ToPort));
        var removedRules = previous.Rules.Where(RetiresRule).ToArray();
        var router = previous.Router;
        if (router is not null && retiredL3Bindings.Count != 0)
            router = router with { Interfaces = router.Interfaces.Select(item => item with
            {
                Neighbors = item.Neighbors.Where(neighbor => !retiredL3Bindings.Any(retired =>
                    item.HubId == hub && item.VlanId == retired.VlanId && neighbor.Mac.SequenceEqual(retired.SourceMac) &&
                    !bindings.Any(remaining => remaining.HubId == hub && remaining.VlanId == retired.VlanId && remaining.SourceMac.SequenceEqual(retired.SourceMac)) &&
                    !previous.Bindings.Any(remaining => remaining.HubId == hub && remaining.VlanId == retired.VlanId && remaining.SourceMac.SequenceEqual(retired.SourceMac))))
                    .ToArray()
            }).ToArray() };
        var peerQuotas = previous.PeerUnicastQuotas?.Where(quota => quota.HubId != hub ||
            !retiredL2Ports.Contains(quota.FromPort) && !retiredL2Ports.Contains(quota.ToPort)).ToArray();
        return new(previous with { SubjectBindings = [.. bindings], Rules = previous.Rules.Where(rule => !RetiresRule(rule)).ToArray(), Router = RetainPasswordNetworks(router, bindings),
                PeerUnicastQuotas = peerQuotas is { Length: 0 } ? null : peerQuotas },
            [.. changes], [.. blockers], removedRules, [], []);
    }

    // Compile a withdrawal from the loaded policy. No unrelated desired grants,
    // attachments or IP ACLs participate in this single-account change.
    internal static LocalBindingPlan PlanLocalRevocation(Policy previous, string hub, LocalHubAccountsView desired, string subject)
    {
        if (!LocalHubAccounts.ValidSubjectId(subject)) throw new LocalBindingRefused("invalid_local_revocation");
        var account = desired.Accounts.SingleOrDefault(item => item.SubjectId == subject);
        if (account is { Enabled: true }) throw new LocalBindingRefused("local_revocation_account_enabled");
        var binding = previous.SubjectBindings.SingleOrDefault(item => item.OrganizationId == previous.OrganizationId &&
            item.HubId == hub && item.SubjectSid == subject);
        if (binding is null) return new(previous, [], [], [], [], []);

        var remaining = previous.SubjectBindings.Where(item => item != binding).ToArray();
        bool MatchesRule(Rule rule) => rule.OrganizationId == previous.OrganizationId && rule.HubId == hub &&
            (rule.FromPort == binding.PortId || rule.ToPort == binding.PortId);
        bool SharesVlan(string hubId, ushort vlan) => hubId == hub && vlan == binding.VlanId;
        var retiredSegment = (previous.EthernetSegments ?? []).SingleOrDefault(item => SharesVlan(item.HubId, item.VlanId));
        if (retiredSegment is not null && (CommercialBridgePolicy.BridgeForVlan(previous.EthernetSegments!, hub, binding.VlanId) is not null ||
            previous.Bindings.Any(item => SharesVlan(item.HubId, item.VlanId)) || remaining.Any(item => SharesVlan(item.HubId, item.VlanId))))
            retiredSegment = null;

        var router = previous.Router;
        if (router is not null && binding.AllowedModes.Contains("l3") &&
            !previous.Bindings.Any(item => SharesVlan(item.HubId, item.VlanId) && item.SourceMac.SequenceEqual(binding.SourceMac)) &&
            !remaining.Any(item => SharesVlan(item.HubId, item.VlanId) && item.SourceMac.SequenceEqual(binding.SourceMac)))
        {
            router = router with { Interfaces = router.Interfaces.Select(item => SharesVlan(item.HubId, item.VlanId)
                ? item with { Neighbors = item.Neighbors.Where(neighbor => !neighbor.Mac.SequenceEqual(binding.SourceMac)).ToArray() }
                : item).ToArray() };
        }

        return new(previous with
        {
            SubjectBindings = remaining,
            Rules = previous.Rules.Where(rule => !MatchesRule(rule)).ToArray(),
            PeerUnicastQuotas = previous.PeerUnicastQuotas?.Where(quota => quota.HubId != hub ||
                quota.FromPort != binding.PortId && quota.ToPort != binding.PortId).ToArray() is { Length: > 0 } retainedQuotas ? retainedQuotas : null,
            EthernetSegments = retiredSegment is null ? previous.EthernetSegments :
                previous.EthernetSegments!.Where(item => item != retiredSegment).ToArray(),
            Router = RetainPasswordNetworks(router, remaining)
        }, [new(subject, account?.Username, binding.PortId, binding.AllowedModes, [])], [],
            previous.Rules.Where(MatchesRule).ToArray(), [], [], RetiredLocalVlan: retiredSegment?.VlanId);
    }

    internal static Router? RetainPasswordNetworks(Router? router, IReadOnlyCollection<SubjectBinding> subjects)
    {
        if (router?.SubjectNetworks is not { Length: > 0 } networks) return router;
        var retained = networks.Where(network => subjects.Any(subject => subject.HubId == network.HubId &&
            subject.PortId == network.PortId && subject.SubjectSid == network.SubjectSid &&
            subject.SignedCertificate is null && subject.AllowedModes.Contains("l3", StringComparer.Ordinal))).ToArray();
        return retained.Length == networks.Length ? router : router with { SubjectNetworks = retained.Length == 0 ? null : retained };
    }

    // The administrator supplies network coordinates and ACL directions. The
    // eligible subjects and modes come exclusively from the saved account view.
    internal static LocalBindingPlan AddLocalBindings(Policy previous, string hub, LocalBindingPlan plan, NewLocalBinding[] requested)
    {
        if (requested.Length == 0) return plan;
        if (requested.Length > 128 || plan.Policy.Bindings.Length + plan.Policy.SubjectBindings.Length + requested.Length > 256)
            throw new LocalBindingRefused("local_binding_limit");

        static string MacHex(int[] bytes) => Convert.ToHexString(bytes.Select(value => (byte)value).ToArray());
        var eligible = plan.Blockers.Where(item => item.Reason == "binding_missing").ToDictionary(item => item.SubjectId, StringComparer.Ordinal);
        var existingInterfaces = previous.Router?.Interfaces.Where(item => item.HubId == hub).ToArray() ?? [];
        var reserved = previous.Bindings.Where(item => item.HubId == hub).Select(item => (item.PortId, item.VlanId, item.SourceMac))
            .Concat(previous.SubjectBindings.Where(item => item.HubId == hub).Select(item => (item.PortId, item.VlanId, item.SourceMac)))
            .Concat(existingInterfaces.Select(item => (item.PortId, item.VlanId, SourceMac: item.Mac))).ToArray();
        var segments = (previous.EthernetSegments ?? []).Where(item => item.HubId == hub).ToDictionary(item => item.VlanId);
        var reservedPorts = reserved.Select(item => item.PortId).Concat(segments.Values.Where(item => item.Bridge is not null)
            .Select(item => item.Bridge!.PortId)).Concat(plan.AddedBindings.Select(item => item.PortId)).ToHashSet();
        var reservedMacs = reserved.Select(item => (item.VlanId, MacHex(item.SourceMac)))
            .Concat(plan.AddedBindings.Select(item => (item.VlanId, item.SourceMac.Replace(":", "").ToUpperInvariant()))).ToHashSet();
        var peers = plan.Policy.Bindings.Where(item => item.HubId == hub).Select(item => (item.PortId, item.VlanId))
            .Concat(plan.Policy.SubjectBindings.Where(item => item.HubId == hub).Select(item => (item.PortId, item.VlanId)))
            .Concat(existingInterfaces.Select(item => (item.PortId, item.VlanId))).ToDictionary(item => item.PortId, item => item.VlanId);
        var routerPorts = existingInterfaces.Select(item => item.PortId).ToHashSet();
        var routerInterfaces = plan.Policy.Router?.Interfaces.ToArray() ?? [];
        var addedBindings = new List<AddedLocalBinding>();
        var addedRules = new List<Rule>();
        var subjects = plan.Policy.SubjectBindings.ToList();
        var changes = plan.Changes.ToList();

        foreach (var input in requested)
        {
            if (input is null || !LocalHubAccounts.ValidSubjectId(input.SubjectId) || !eligible.Remove(input.SubjectId, out var account))
                throw new LocalBindingRefused("local_binding_subject_unavailable");
            if (input.PortId == 0 || input.VlanId is < 1 or > 4094 || input.SourceMac is not { Length: 17 } ||
                input.SourceMac.Split(':') is not { Length: 6 } octets || octets.Any(value => value.Length != 2) || !Mac(string.Concat(octets)))
                throw new LocalBindingRefused("local_binding_coordinates_invalid");
            string mac = string.Concat(octets).ToUpperInvariant();
            if (!reservedPorts.Add(input.PortId) || !reservedMacs.Add((input.VlanId, mac)))
                throw new LocalBindingRefused("local_binding_port_or_mac_in_use");
            int[] bytes = Convert.FromHexString(mac).Select(value => (int)value).ToArray();
            bool switched = segments.ContainsKey(input.VlanId);
            bool joinsSegment = switched && account.Modes.Contains("l2");
            if (input.JoinEthernetSegment != joinsSegment)
                throw new LocalBindingRefused("local_binding_segment_confirmation_required");
            if (joinsSegment && CommercialBridgePolicy.BridgeForVlan(segments.Values, hub, input.VlanId)?.Bridge?.Trunk is not null)
                throw new LocalBindingRefused("local_binding_trunk_requires_managed_membership");

            bool ValidPeers(uint[]? ports) => ports is { Length: <= 288 } && ports.Distinct().Count() == ports.Length &&
                ports.All(port => peers.TryGetValue(port, out ushort vlan) && vlan == input.VlanId && (!switched || routerPorts.Contains(port)));
            if (!ValidPeers(input.FromPorts) || !ValidPeers(input.ToPorts))
                throw new LocalBindingRefused("local_binding_rule_peer_invalid");

            if (account.Modes.Contains("l3"))
            {
                int ingress = Array.FindIndex(routerInterfaces, item => item.HubId == hub && item.VlanId == input.VlanId);
                if (ingress < 0 || input.RouterPortId != routerInterfaces[ingress].PortId ||
                    !input.FromPorts.Contains(routerInterfaces[ingress].PortId) || !input.ToPorts.Contains(routerInterfaces[ingress].PortId))
                    throw new LocalBindingRefused("local_binding_router_rules_required");
                routerInterfaces[ingress] = AddLocalNeighbor(routerInterfaces[ingress], input.NeighborAddress, bytes);
            }
            else if (input.RouterPortId is not null || input.NeighborAddress is not null)
                throw new LocalBindingRefused("local_binding_router_requires_l3");
            else if (routerInterfaces.Any(item => item.HubId == hub && item.VlanId == input.VlanId &&
                item.Neighbors.Any(neighbor => neighbor.Mac.SequenceEqual(bytes))))
                throw new LocalBindingRefused("local_binding_neighbor_in_use");

            subjects.Add(new(previous.OrganizationId, input.SubjectId, hub, input.PortId, input.VlanId, bytes, account.Modes));
            changes.Add(new(input.SubjectId, account.Username, input.PortId, [], account.Modes));
            addedBindings.Add(new(input.SubjectId, input.PortId, input.VlanId, input.SourceMac.ToLowerInvariant(), joinsSegment,
                input.RouterPortId, input.NeighborAddress));
            addedRules.AddRange(input.FromPorts.Select(from => new Rule(previous.OrganizationId, hub, from, input.PortId)));
            addedRules.AddRange(input.ToPorts.Select(to => new Rule(previous.OrganizationId, hub, input.PortId, to)));
        }

        if (plan.Policy.Rules.Length + addedRules.Count > 4096) throw new LocalBindingRefused("local_binding_rule_limit");
        var router = plan.Policy.Router is null ? null : plan.Policy.Router with { Interfaces = routerInterfaces };
        var addedSubjects = addedBindings.Select(item => item.SubjectId).ToHashSet(StringComparer.Ordinal);
        return plan with
        {
            Policy = plan.Policy with { SubjectBindings = [.. subjects], Rules = [.. plan.Policy.Rules, .. addedRules], Router = router },
            Changes = [.. changes], Blockers = plan.Blockers.Where(item => !addedSubjects.Contains(item.SubjectId)).ToArray(),
            AddedBindings = [.. plan.AddedBindings, .. addedBindings], AddedRules = [.. plan.AddedRules, .. addedRules]
        };
    }

    static RouterInterface AddLocalNeighbor(RouterInterface ingress, string? address, int[] mac)
    {
        IPAddress neighbor;
        try { neighbor = Ip(address ?? ""); }
        catch (InvalidDataException) { throw new LocalBindingRefused("local_binding_neighbor_invalid"); }
        if (!IPNetwork.TryParse($"{ingress.Network}/{ingress.Prefix}", out var subnet) || !subnet.Contains(neighbor) || ingress.Address == address)
            throw new LocalBindingRefused("local_binding_neighbor_invalid");
        if (ingress.Prefix <= 30)
        {
            uint ip = BinaryPrimitives.ReadUInt32BigEndian(neighbor.GetAddressBytes());
            uint network = BinaryPrimitives.ReadUInt32BigEndian(subnet.BaseAddress.GetAddressBytes());
            if (ip == network || ip == (network | (uint.MaxValue >> ingress.Prefix)))
                throw new LocalBindingRefused("local_binding_neighbor_invalid");
        }

        var existing = ingress.Neighbors.Where(item => item.Address == address || item.Mac.SequenceEqual(mac)).ToArray();
        if (existing.Length == 1 && existing[0].Address == address && existing[0].Mac.SequenceEqual(mac)) return ingress;
        if (existing.Length > 0 || ingress.Neighbors.Length >= 128)
            throw new LocalBindingRefused("local_binding_neighbor_in_use");
        return ingress with { Neighbors = [.. ingress.Neighbors, new(address!, mac)] };
    }

    static string AutoNetworkPath(string root, string org, string hub) =>
        Path.Combine(root, "vpn-local-network-" + Hash(Encoding.UTF8.GetBytes(org + "\0" + hub)) + ".json");

    static AutoLocalNetwork ReadAutoNetwork(string root, string org, string hub)
    {
        string path = AutoNetworkPath(root, org, hub);
        if (!File.Exists(path)) return new("0", null);
        var file = ReadUniqueJson(PublicFile(path, 16384)).Deserialize<AutoLocalNetworkFile>(InputJson)
            ?? throw new InvalidDataException("local_network_invalid");
        if (file.OrganizationId != org || file.HubId != hub || file.State is null ||
            !ulong.TryParse(file.State.Revision, out _) || file.State.VlanId is < 1 or > 4094 ||
            !ValidAutoNetworkGroupId(file.State.DefaultGroupId) ||
            (file.State.ApplyNewAccounts || file.State.CreateSegment) && file.State.VlanId is null)
            throw new InvalidDataException("local_network_invalid");
        return file.State;
    }

    static bool ValidAutoNetworkGroupId(string? id) => id is null || id.Length is > 0 and <= 64 &&
        id.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    static bool EligibleAutoNetworkGroup(LocalHubAccountsView accounts, string? id) => id is not null &&
        accounts.Groups.Any(group => group.Id == id && group.AllowModes.Contains("l2", StringComparer.Ordinal) &&
            !group.DenyModes.Contains("l2", StringComparer.Ordinal));

    static AutoLocalNetwork NextAutoNetwork(AutoLocalNetwork old, SaveAutoLocalNetwork input, LocalHubAccountsView accounts)
    {
        string? group = input.DefaultGroupId.ValueKind switch
        {
            JsonValueKind.Undefined => old.DefaultGroupId,
            JsonValueKind.Null => null,
            JsonValueKind.String => input.DefaultGroupId.GetString(),
            _ => throw new InvalidDataException("local_network_group_invalid")
        };
        static bool ReadFlag(JsonElement value, bool prior, string error) => value.ValueKind switch
        {
            JsonValueKind.Undefined => prior,
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => throw new InvalidDataException(error)
        };
        bool apply = ReadFlag(input.ApplyNewAccounts, old.ApplyNewAccounts, "local_network_apply_invalid");
        bool create = ReadFlag(input.CreateSegment, old.CreateSegment, "local_network_create_segment_invalid");
        if (!ValidAutoNetworkGroupId(group) || group is not null && !EligibleAutoNetworkGroup(accounts, group))
            throw new InvalidDataException("local_network_group_invalid");
        if ((apply || create) && input.VlanId is null)
            throw new InvalidDataException("local_network_vlan_required");
        return new(checked(ulong.Parse(old.Revision, System.Globalization.CultureInfo.InvariantCulture) + 1)
            .ToString(System.Globalization.CultureInfo.InvariantCulture), input.VlanId, group, apply, create);
    }

    static int[] AutoLocalMac(string org, string hub, string subject)
    {
        byte[] digest = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(
            "KERMARIA-AUTO-LOCAL-MAC-V1\0" + org + "\0" + hub + "\0" + subject));
        digest[0] = (byte)((digest[0] & 0xfc) | 0x02);
        return digest.Take(6).Select(value => (int)value).ToArray();
    }

    internal static LocalBindingPlan AutoLocalBindings(Policy previous, string hub, LocalBindingPlan plan, ushort vlan,
        IReadOnlySet<uint>? managedPorts, bool createSegment = false)
    {
        var segments = plan.Policy.EthernetSegments ?? [];
        var segment = segments.SingleOrDefault(item => item.HubId == hub && item.VlanId == vlan);
        var candidates = plan.Blockers.Where(item => item.Reason == "binding_missing" &&
            item.Modes.Length == 1 && item.Modes[0] == "l2" &&
            managedPorts?.Contains(ManagedPort(previous.OrganizationId, hub, new ManagedIdentity("local", item.SubjectId))) != true)
            .OrderBy(item => item.SubjectId, StringComparer.Ordinal).ToArray();
        if (candidates.Length == 0)
        {
            // An isolated VLAN created for these accounts can be retired with its last member.
            if (createSegment && segment is not null && CommercialBridgePolicy.BridgeForVlan(segments, hub, vlan) is null &&
                !plan.Policy.Bindings.Any(item => item.HubId == hub && item.VlanId == vlan) &&
                !plan.Policy.SubjectBindings.Any(item => item.HubId == hub && item.VlanId == vlan) &&
                previous.Router?.Interfaces.Any(item => item.HubId == hub && item.VlanId == vlan) != true &&
                previous.SubjectBindings.Any(item => item.HubId == hub && item.VlanId == vlan) &&
                previous.SubjectBindings.Where(item => item.HubId == hub && item.VlanId == vlan).All(item =>
                    LocalHubAccounts.ValidSubjectId(item.SubjectSid) &&
                    plan.Changes.Any(change => change.PortId == item.PortId && change.NextModes.Length == 0) &&
                    item.PortId == ManagedPort(previous.OrganizationId, hub, new ManagedIdentity("local", item.SubjectSid)) &&
                    item.SourceMac.SequenceEqual(AutoLocalMac(previous.OrganizationId, hub, item.SubjectSid))))
                return plan with { Policy = plan.Policy with { EthernetSegments = segments.Where(item => item != segment).ToArray() },
                    RetiredLocalVlan = vlan };
            if (segment is null && !createSegment) throw new LocalBindingRefused("local_network_signed_segment_unavailable");
            return plan;
        }
        if (segment is null)
        {
            if (!createSegment) throw new LocalBindingRefused("local_network_signed_segment_unavailable");
            // Turning a used VLAN into a switched segment would silently broaden connectivity.
            if (segments.Length >= 256 || previous.Bindings.Any(item => item.HubId == hub && item.VlanId == vlan) ||
                previous.SubjectBindings.Any(item => item.HubId == hub && item.VlanId == vlan) ||
                plan.Policy.SubjectBindings.Any(item => item.HubId == hub && item.VlanId == vlan) ||
                previous.Router?.Interfaces.Any(item => item.HubId == hub && item.VlanId == vlan) == true)
                throw new LocalBindingRefused("local_network_vlan_in_use");
            var withSegment = new EthernetSegment(hub, vlan, null);
            previous = previous with { EthernetSegments = [.. segments, withSegment] };
            plan = plan with { Policy = plan.Policy with { EthernetSegments = previous.EthernetSegments }, CreatedLocalVlan = vlan };
        }
        var requests = candidates.Select(item =>
        {
            string mac = string.Join(":", AutoLocalMac(previous.OrganizationId, hub, item.SubjectId).Select(value => value.ToString("x2")));
            uint port = ManagedPort(previous.OrganizationId, hub, new ManagedIdentity("local", item.SubjectId));
            return new NewLocalBinding(item.SubjectId, port, vlan, mac, true, null, null, [], []);
        }).ToArray();
        return AddLocalBindings(previous, hub, plan, requests);
    }

    // Existing generated coordinates must not be silently moved or promoted to L3.
    // Disabled accounts may still pass through the normal removal path.
    internal static void CheckAutoLocalBindings(Policy previous, string hub, LocalHubAccountsView desired, ushort? vlan,
        IReadOnlySet<string>? localSubjects = null)
    {
        foreach (var binding in previous.SubjectBindings.Where(item => item.OrganizationId == previous.OrganizationId && item.HubId == hub &&
            LocalHubAccounts.ValidSubjectId(item.SubjectSid) && (localSubjects is null || localSubjects.Contains(item.SubjectSid))))
        {
            if (binding.PortId != ManagedPort(previous.OrganizationId, hub, new ManagedIdentity("local", binding.SubjectSid)) ||
                !binding.SourceMac.SequenceEqual(AutoLocalMac(previous.OrganizationId, hub, binding.SubjectSid))) continue;
            var account = desired.Accounts.SingleOrDefault(item => item.SubjectId == binding.SubjectSid);
            var modes = account is { Enabled: true } ? account.Effective.Where(item => item.Allowed).Select(item => item.Mode).ToArray() : [];
            if (modes.Length != 0 && (vlan != binding.VlanId || modes.Length != 1 || modes[0] != "l2"))
                throw new LocalBindingRefused("local_network_existing_binding_requires_review");
        }
    }

    static (LocalBindingPlan Plan, ManagedPolicyChanges? Changes) CompileLocalRights(Policy previous, string hub,
        LocalHubAccountsView accounts, ManagedInputs? managed, AutoLocalNetwork? network, NewLocalBinding[] newBindings,
        bool preparePhysicalMembershipReview = false, IReadOnlySet<string>? localSubjects = null)
    {
        if (localSubjects is not null)
            accounts = accounts with { Accounts = accounts.Accounts.Where(account => localSubjects.Contains(account.SubjectId)).ToArray() };
        var managedPorts = managed?.ReservedPorts ??
            (managed is null ? null : ManagedPorts(previous.OrganizationId, hub, managed.Attachments).Keys.ToHashSet());
        if (network is not null) CheckAutoLocalBindings(previous, hub, accounts, network.VlanId, localSubjects);
        var plan = PlanLocalBindings(previous, hub, accounts, managedPorts, localSubjects);
        plan = AddLocalBindings(previous, hub, plan, newBindings);
        if (network?.VlanId is ushort vlan && (localSubjects is null || plan.Blockers.Length != 0 ||
            previous.EthernetSegments?.Any(segment => segment.HubId == hub && segment.VlanId == vlan) == true))
            plan = AutoLocalBindings(previous, hub, plan, vlan, managedPorts, network.CreateSegment);
        if (plan.AddedBindings.Length > 0)
        {
            var added = plan.AddedBindings.Select(binding => binding.SubjectId).ToHashSet(StringComparer.Ordinal);
            var identity = accounts.Accounts.Where(account => added.Contains(account.SubjectId) && account.SignedCertificate is not null)
                .ToDictionary(account => account.SubjectId, account => account.SignedCertificate, StringComparer.Ordinal);
            if (identity.Count > 0)
                plan = plan with
                {
                    Policy = plan.Policy with
                    {
                        SubjectBindings = plan.Policy.SubjectBindings.Select(binding =>
                            binding.HubId == hub && binding.OrganizationId == previous.OrganizationId &&
                            identity.TryGetValue(binding.SubjectSid, out var signedCertificate)
                                ? binding with { SignedCertificate = signedCertificate }
                                : binding).ToArray()
                    }
                };
        }
        if (managed is null) return (plan, null);

        var compiled = CompileManagedPolicy(plan.Policy, hub, managed.Attachments, accounts, managed.Identities,
            managed.Config, managed.VerifiedMembers, preparePhysicalMembershipReview, applyIpAcl: localSubjects is null);
        var managedIds = managed.Attachments.Attachments.Where(item => item.Kind == "local")
            .Select(item => item.IdentityId).ToHashSet(StringComparer.Ordinal);
        return (plan with
        {
            Policy = compiled.Policy,
            RetiredLocalVlan = plan.RetiredLocalVlan is ushort retired &&
                (compiled.Policy.EthernetSegments ?? []).Any(item => item.HubId == hub && item.VlanId == retired)
                ? null : plan.RetiredLocalVlan,
            Blockers = plan.Blockers.Where(item => item.Reason != "binding_missing" || !managedIds.Contains(item.SubjectId)).ToArray()
        }, compiled.Changes);
    }

    static bool ValidGroupRights(GroupRightsSelection group)
    {
        static bool Modes(string[]? values) => values is { Length: <= 2 } && values.Distinct().Count() == values.Length &&
            values.All(mode => mode is "l2" or "l3");
        return Id(group.GroupId) && group.Accounts is { Length: > 0 and <= 128 } &&
            group.Accounts.All(row => row is not null && LocalHubAccounts.ValidSubjectId(row.SubjectId) &&
                Modes(row.PreviousModes) && Modes(row.NextModes) && !SameLocalModes(row.PreviousModes, row.NextModes)) &&
            group.Accounts.Select(row => row.SubjectId).Distinct().Count() == group.Accounts.Length;
    }

    static bool SameLocalModes(string[] left, string[] right) => left.Length == right.Length && left.All(right.Contains);

    static HashSet<string> GroupRightsSubjects(Policy previous, string hub, LocalHubAccountsView desired, GroupRightsSelection group)
    {
        if (!desired.Groups.Any(item => item.Id == group.GroupId)) throw new LocalBindingRefused("local_group_membership_changed");
        var pending = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in group.Accounts)
        {
            var account = desired.Accounts.SingleOrDefault(item => item.SubjectId == row.SubjectId);
            if (account is not { Enabled: true } || !account.GroupIds.Contains(group.GroupId) ||
                !SameLocalModes(row.NextModes, account.Effective.Where(entry => entry.Allowed).Select(entry => entry.Mode).ToArray()))
                throw new LocalBindingRefused("local_group_membership_changed");
            var loaded = GroupSubjectBinding(previous, hub, row.SubjectId)?.AllowedModes ?? [];
            if (SameLocalModes(loaded, row.NextModes)) continue;
            if (!SameLocalModes(loaded, row.PreviousModes)) throw new LocalBindingRefused("local_group_live_rights_changed");
            pending.Add(row.SubjectId);
        }
        return pending;
    }

    static SubjectBinding? GroupSubjectBinding(Policy policy, string hub, string subject) =>
        policy.SubjectBindings.SingleOrDefault(item => item.OrganizationId == policy.OrganizationId && item.HubId == hub &&
            item.SubjectSid == subject);

    static LocalBindingPlan CheckGroupRightsCandidate(Policy previous, string hub, LocalHubAccountsView desired,
        GroupRightsSelection group, IReadOnlySet<string> pending, LocalBindingPlan plan)
    {
        var changes = new List<LocalBindingChange>();
        foreach (var row in group.Accounts.Where(row => pending.Contains(row.SubjectId)))
        {
            var loaded = GroupSubjectBinding(previous, hub, row.SubjectId);
            var next = GroupSubjectBinding(plan.Policy, hub, row.SubjectId);
            if (!SameLocalModes(row.NextModes, next?.AllowedModes ?? []))
                throw new LocalBindingRefused("local_group_network_required");
            if (loaded is not null && next is not null &&
                (loaded.PortId != next.PortId || loaded.VlanId != next.VlanId || !loaded.SourceMac.SequenceEqual(next.SourceMac) ||
                loaded.SignedCertificate != next.SignedCertificate || loaded.RequiredGroupSid != next.RequiredGroupSid ||
                loaded.RequireDirectoryFreshness != next.RequireDirectoryFreshness ||
                GroupNeighborChanged(previous, plan.Policy, loaded, next)))
                throw new LocalBindingRefused("local_group_contains_attachment_change");
            changes.Add(new(row.SubjectId, desired.Accounts.Single(item => item.SubjectId == row.SubjectId).Username,
                next?.PortId ?? loaded!.PortId, row.PreviousModes, row.NextModes));
        }

        // An unbridged segment without any remaining grant cannot be signed.
        var segments = plan.Policy.EthernetSegments;
        if (segments is not null)
            segments = segments.Where(segment => segment.HubId != hub || CommercialBridgePolicy.BridgeForVlan(segments, hub, segment.VlanId) is not null ||
                plan.Policy.SubjectBindings.Any(item => item.HubId == hub && item.VlanId == segment.VlanId) ||
                plan.Policy.Bindings.Any(item => item.HubId == hub && item.VlanId == segment.VlanId)).ToArray();
        return plan with
        {
            Policy = plan.Policy with { EthernetSegments = segments },
            Changes = [.. changes],
            RemovedRules = previous.Rules.Except(plan.Policy.Rules).ToArray(),
            AddedRules = plan.Policy.Rules.Except(previous.Rules).ToArray()
        };
    }

    static bool GroupNeighborChanged(Policy before, Policy after, SubjectBinding loaded, SubjectBinding next)
    {
        if (!loaded.AllowedModes.Contains("l3") || !next.AllowedModes.Contains("l3")) return false;
        string? Address(Policy policy) => policy.Router?.Interfaces.SingleOrDefault(item => item.HubId == loaded.HubId && item.VlanId == loaded.VlanId)?
            .Neighbors.SingleOrDefault(item => item.Mac.SequenceEqual(loaded.SourceMac))?.Address;
        return Address(before) != Address(after);
    }

    static bool RenewalHubUnchanged(LocalBindingPlan plan, ManagedPolicyChanges? changes) =>
        plan.Changes.Length == 0 && plan.Blockers.Length == 0 && plan.AddedBindings.Length == 0 &&
        plan.AddedRules.Length == 0 && plan.RemovedRules.Length == 0 && changes?.Any == false;

    static async Task<(RenewalInputs Inputs, LocalBindingPlan Plan, ManagedPolicyChanges Changes)> CaptureRenewalInputs(
        string root, string selectedHub, string accountRevision, Policy previous, ConfigurationStore product,
        LocalHubAccounts directory, CancellationToken stop)
    {
        var config = product.Read();
        var hubs = config.Hubs.Where(item => item.OrganizationId == previous.OrganizationId)
            .Select(item => item.Id).Order(StringComparer.Ordinal).ToArray();
        if (!hubs.Contains(selectedHub, StringComparer.Ordinal) ||
            !HasRenewableHubScope(previous, hubs.ToHashSet(StringComparer.Ordinal)))
            throw new ManagedPolicyRefused("policy_renewal_requires_all_hubs_reviewed");

        ulong identityRevision = new HubIdentityDirectory(root).Read().Revision;
        var snapshots = new List<RenewalHub>(hubs.Length);
        LocalBindingPlan? selectedPlan = null;
        ManagedPolicyChanges? selectedChanges = null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            foreach (string hub in hubs)
            {
                deadline.Token.ThrowIfCancellationRequested();
                var accounts = directory.Read(previous.OrganizationId, hub);
                var managed = await CaptureManagedInputs(root, previous.OrganizationId, hub, product, deadline.Token);
                if (accounts.Revision != accountRevision || managed.Config.Revision != config.Revision ||
                    managed.Identities.Revision != identityRevision)
                    throw new ManagedPolicyRefused("local_rights_revision_changed");
                var network = ReadAutoNetwork(root, previous.OrganizationId, hub);
                var (plan, changes) = CompileLocalRights(previous, hub, accounts, managed, network, []);
                if (!RenewalHubUnchanged(plan, changes))
                    throw new ManagedPolicyRefused("policy_renewal_pending_access_changes");
                snapshots.Add(new(hub, managed.Attachments.Revision, network, managed.VerifiedMembers));
                if (hub == selectedHub) { selectedPlan = plan; selectedChanges = changes; }
            }
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested)
        { throw new ManagedPolicyRefused("policy_renewal_snapshot_unavailable"); }

        if (product.Read().Revision != config.Revision ||
            directory.Read(previous.OrganizationId, selectedHub).Revision != accountRevision ||
            new HubIdentityDirectory(root).Read().Revision != identityRevision ||
            snapshots.Any(item => ReadManagedAttachments(root, previous.OrganizationId, item.HubId).Revision != item.AttachmentRevision ||
                ReadAutoNetwork(root, previous.OrganizationId, item.HubId) != item.Network))
            throw new ManagedPolicyRefused("local_rights_revision_changed");
        return (new(config.Revision, identityRevision, snapshots.ToArray()), selectedPlan!, selectedChanges!);
    }

    static bool SameRenewalInputs(RenewalInputs expected, RenewalInputs current) =>
        expected.ConfigurationRevision == current.ConfigurationRevision && expected.IdentityRevision == current.IdentityRevision &&
        expected.Hubs.Length == current.Hubs.Length && expected.Hubs.Zip(current.Hubs).All(pair =>
            pair.First.HubId == pair.Second.HubId && pair.First.AttachmentRevision == pair.Second.AttachmentRevision &&
            pair.First.Network == pair.Second.Network && pair.First.VerifiedMembers.SetEquals(pair.Second.VerifiedMembers));

    internal sealed record AutomaticRenewalResult(string Status, ulong PreviousRevision, string PreviousPolicySha256,
        AutomaticRenewalTarget? Target);

    static void CheckAutomaticRenewalDelegation(AutomaticRenewalSettings expected, AutomaticRenewalSettings actual)
    {
        if (!expected.Valid || !expected.Enabled || expected != actual)
            throw new InvalidDataException("automatic_renewal_delegation_mismatch");
    }

    // Keep the delegation open through signing so it cannot be replaced concurrently.
    static (FileStream Handle, AutomaticRenewalSettings Delegation) OpenAutomaticRenewalDelegation(string root)
    {
        string path = Path.Combine(root, "automatic-renewal.json");
        EngineProvisionApi.VerifyAutomaticRenewalMachineStorage(root, path);
        var handle = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            EngineProvisionApi.VerifyAutomaticRenewalMachineStorage(root, path);
            if (handle.Length is < 2 or > 8192) throw new InvalidDataException("automatic_renewal_delegation_invalid");
            byte[] bytes = new byte[checked((int)handle.Length)];
            handle.ReadExactly(bytes);
            var delegation = ReadUniqueJson(bytes).Deserialize<AutomaticRenewalSettings>(CommercialCheckpointClient.Json)
                ?? throw new InvalidDataException("automatic_renewal_delegation_invalid");
            if (!delegation.Valid || !delegation.Enabled) throw new InvalidDataException("automatic_renewal_delegation_invalid");
            return (handle, delegation);
        }
        catch { handle.Dispose(); throw; }
    }

    internal static async Task<AutomaticRenewalResult> SignAutomaticRenewal(
        string root, ConfigurationStore product, AutomaticRenewalSettings expected,
        Func<byte[], CancellationToken, Task<byte[]>> runAuthority,
        Func<AutomaticRenewalTarget, Approval, CancellationToken, Task> beforePublish, CancellationToken cancellationToken)
    {
        if (expected is not { Valid: true, Enabled: true })
            throw new InvalidDataException("automatic_renewal_request_invalid");
        string organizationId = expected.OrganizationId, authorityId = expected.AuthorityId, owner = expected.Owner,
            custodian = expected.Custodian, trustSha256 = expected.TrustAnchorSha256;
        uint renewalLeadSeconds = expected.RenewBeforeSeconds;
        ArgumentNullException.ThrowIfNull(runAuthority);
        ArgumentNullException.ThrowIfNull(beforePublish);
        var (delegationHandle, delegation) = OpenAutomaticRenewalDelegation(root);
        using (delegationHandle)
        {
            CheckAutomaticRenewalDelegation(expected, delegation);
            if (!EngineProvisionApi.HasStandaloneRenewalAuthority(root, product))
                throw new InvalidDataException("automatic_renewal_ha_unsupported");

            AutomaticRenewalResult? result = null;
            await EngineProvisionApi.WithEnginePolicyGate(async () =>
            {
                if (EngineProvisionApi.HasPendingIndexedPolicyChange(root))
                    throw new InvalidOperationException("indexed_policy_change_pending");
                string authorityRoot = Path.Combine(root, "policy-authority");
                var directory = new LocalHubAccounts(root);
                var hubs = product.Read().Hubs.Where(h => h.OrganizationId == organizationId)
                    .Select(h => h.Id).Order(StringComparer.Ordinal).ToArray();
                if (hubs.Length == 0) throw new InvalidDataException("automatic_renewal_hub_required");
                string hub = hubs[0];
                string revision = directory.Read(organizationId, hub).Revision;
                using var accountLock = directory.LockForRevision(organizationId, hub, revision, product);
                if (EngineProvisionApi.InstalledCatalogAuthority(root, organizationId) != authorityId)
                    throw new InvalidDataException("automatic_renewal_authority_changed");
                var observed = await ObserveRenewalPredecessor(root, organizationId, hub, expected.RecoverAfterExpiry, cancellationToken);
                var state = await InspectAuthority(authorityRoot, authorityId, runAuthority, cancellationToken);
                var files = ResolveEnginePolicySnapshot(state, organizationId, authorityId, expected.RecoverAfterExpiry);
                var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
                byte[] document = PublicFile(files["document"], 1048576);
                string priorHash = Hash(document);
                var previous = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson) ?? throw new InvalidDataException("policy required");
                ulong now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
                bool recoverExpired = previous.ExpiresAt <= now && expected.RecoverAfterExpiry;
                if (files["trustAnchorSha256"] != trustSha256 || previous.OrganizationId != organizationId ||
                    previous.Revision != latest.GetProperty("revision").GetUInt64() ||
                    previous.ExpiresAt != latest.GetProperty("expiresAt").GetUInt64() ||
                    (!recoverExpired && previous.ExpiresAt <= now + 180) ||
                    priorHash != latest.GetProperty("policySha256").GetString() || priorHash != observed.PolicySha256 ||
                    observed.Revision != previous.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture) ||
                    !JsonNode.DeepEquals(JsonNode.Parse(document), JsonSerializer.SerializeToNode(previous, PolicyJson)))
                    throw new InvalidDataException("automatic_renewal_current_policy_unverified");
                byte[] history = PublicFile(files["history"], 16 * 1024 * 1024);
                if (Hash(history) != latest.GetProperty("historySha256").GetString())
                    throw new InvalidDataException("automatic_renewal_history_changed");
                var entries = ReadUniqueJson(history);
                var statement = ReadUniqueJson(JsonOctets(entries[entries.GetArrayLength() - 1].GetProperty("document"), 8 * 1024 * 1024));
                if (statement.GetProperty("owner").GetString() != owner || statement.GetProperty("custodian").GetString() != custodian)
                    throw new InvalidDataException("automatic_renewal_delegation_mismatch");
                if (!recoverExpired && previous.ExpiresAt - now > renewalLeadSeconds)
                {
                    result = new("not_due", previous.Revision, priorHash, null);
                    return Results.Ok();
                }
                var snapshot = await CaptureRenewalInputs(root, hub, revision, previous, product, directory, cancellationToken);
                var policy = RenewUnchangedPolicy(previous, now, recoverExpired);
                if (recoverExpired) ValidateExpiredRecoveryPolicy(previous, policy);
                var trust = JsonSerializer.SerializeToElement(state.IndependentTrust);
                var checkpoint = trust.GetProperty("checkpoint").Deserialize<Checkpoint>(InputJson) ?? throw new InvalidDataException("checkpoint required");
                var revocations = new RevocationReview("Automatic time-only renewal", DigestList(trust.GetProperty("excludedAuthoritySha256")),
                    DigestList(trust.GetProperty("requiredRevokedSubjects")));
                async Task<byte[]> Run(object payload) => await runAuthority(JsonSerializer.SerializeToUtf8Bytes(payload, CliJson), cancellationToken);
                var hashed = ReadUniqueJson(await Run(new { action = "hash_policy", policy }));
                string policyHash = hashed.GetProperty("policySha256").GetString() ?? "";
                if (!IsPolicyDigest(policyHash)) throw new InvalidDataException("automatic_renewal_hash_invalid");
                var approval = new Approval(3, "PRODUCTION_NEW_INSTALLATION", recoverExpired ? "RECOVER_EXPIRED" : "ADVANCE", authorityId, organizationId,
                    owner, custodian, now, Math.Min(policy.ExpiresAt, now + (expected.LocalCustody ? 180UL : 14400UL)),
                    policyHash, files["profileSha256"], state.PublicKeySha256,
                    checkpoint, HashRevocationReview(revocations), revocations.ExcludedAuthoritySha256, revocations.RequiredRevokedSubjects, policy.ExpiresAt);
                var request = new AuthoringRequest("publish", null, new PublicationRequest(policy, approval, state.IssuerPath, state.PublicKeyPath,
                    files["history"], files["trustAnchor"], trustSha256));
                var prepared = ReadUniqueJson(await Run(Payload(request, authorityRoot, owner, false, null)));
                string confirmation = prepared.GetProperty("confirmationSha256").GetString() ?? "";
                if (!IsPolicyDigest(confirmation) || prepared.GetProperty("policySha256").GetString() != policyHash)
                    throw new InvalidDataException("automatic_renewal_signer_review_changed");
                var target = new AutomaticRenewalTarget(previous.Revision, priorHash, policy.Revision, policyHash, trustSha256);
                var current = await CaptureRenewalInputs(root, hub, revision, previous, product, directory, cancellationToken);
                if (!SameRenewalInputs(snapshot.Inputs, current.Inputs)) throw new InvalidDataException("policy_renewal_inputs_changed");
                if (!EngineProvisionApi.HasStandaloneRenewalAuthority(root, product))
                    throw new InvalidDataException("automatic_renewal_ha_unsupported");
                var reobserved = await ObserveRenewalPredecessor(root, organizationId, hub, recoverExpired, cancellationToken);
                if (reobserved != observed ||
                    EngineProvisionApi.InstalledCatalogAuthority(root, organizationId) != authorityId)
                    throw new InvalidDataException("automatic_renewal_current_policy_changed");
                var currentState = await InspectAuthority(authorityRoot, authorityId, runAuthority, cancellationToken);
                var currentFiles = ResolveEnginePolicySnapshot(currentState, organizationId, authorityId, recoverExpired);
                var currentHead = JsonSerializer.SerializeToElement(currentState.LatestPublication);
                if (currentFiles["trustAnchorSha256"] != trustSha256 || currentHead.GetProperty("revision").GetUInt64() != previous.Revision ||
                    currentHead.GetProperty("policySha256").GetString() != priorHash || currentHead.GetProperty("historySha256").GetString() != Hash(history))
                    throw new InvalidDataException("automatic_renewal_current_policy_changed");
                await beforePublish(target, approval, cancellationToken);
                var published = ReadUniqueJson(await Run(Payload(request, authorityRoot, owner, true, confirmation)));
                if (published.GetProperty("policySha256").GetString() != policyHash)
                    throw new InvalidDataException("automatic_renewal_publication_unconfirmed");
                result = new("signed", previous.Revision, priorHash, target);
                return Results.Ok();
            }, cancellationToken);
            return result ?? throw new InvalidOperationException("operation_in_progress");
        }
    }

    internal static async Task<AutomaticRenewalTarget?> TrySignAutomaticRenewal(string root, ConfigurationStore product,
        AutomaticRenewalSettings settings, Func<AutomaticRenewalTarget, Approval, CancellationToken, Task> beforePublish, CancellationToken stop)
    {
        var result = await SignAutomaticRenewal(root, product, settings, EngineProvisionApi.RunPolicyAuthority, beforePublish, stop);
        return result.Target;
    }

    public static void MapLocalRights(WebApplication app, ConfigurationStore product, string root, Func<string> actor,
        Func<byte[], CancellationToken, Task<byte[]>> runAuthority)
    {
        const string route = "/api/v1/policy-authoring/local-rights";
        string authorityRoot = Path.Combine(root, "policy-authority");
        var directory = new LocalHubAccounts(root);
        MapManagedAttachments(app, product, root, actor, runAuthority);
        MapBridgeOptions(app, product, root, actor, runAuthority);
        Task<byte[]> Run(object payload, CancellationToken stop) => runAuthority(JsonSerializer.SerializeToUtf8Bytes(payload, CliJson), stop);

        app.MapGet("/api/v1/hubs/{org}/{hub}/traffic-rules/application", async (string org, string hub, HttpContext context) =>
        {
            var configuration = product.Read();
            if (!Id(org) || !Id(hub) || !configuration.Hubs.Any(item => item.OrganizationId == org && item.Id == hub))
                return Results.NotFound();
            IResult Result(string state, string reason) => Results.Ok(new
            {
                state, reason, desiredRevision = configuration.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture)
            });
            var stop = context.RequestAborted;
            try
            {
                var observation = await CommercialSessionsApi.ObserveLocalPolicy(root, org, hub, stop);
                if (observation.Policy is not { } loaded)
                    return Result(observation.Status, "engine_policy_unavailable");
                string authority = EngineProvisionApi.InstalledCatalogAuthority(root, org) ??
                    throw new InvalidDataException("Installed authority required");
                var files = await ResolveEnginePolicy(authorityRoot, org, authority, runAuthority, stop);
                byte[] document = PublicFile(files["document"], 1048576);
                if (Hash(document) != loaded.PolicySha256)
                    return Result("pending", "publication_not_observed");
                var policy = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson) ??
                    throw new InvalidDataException("Policy required");
                if (policy.OrganizationId != org || policy.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture) != loaded.PolicyRevision ||
                    policy.ExpiresAt <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                    throw new InvalidDataException("Observed policy invalid");
                var desired = CompileHubIpAcl(policy, hub, configuration);
                if (product.Read().Revision != configuration.Revision)
                    return Result("pending", "configuration_changed_during_observation");
                return (policy.IpAccessRules ?? []).Where(rule => rule.HubId == hub).SequenceEqual(desired)
                    ? Result("applied", "engine_rules_match") : Result("pending", "engine_rules_differ");
            }
            catch (ManagedPolicyRefused) { return Result("error", "invalid_traffic_rules"); }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or
                KeyNotFoundException or FormatException or InvalidOperationException or ArgumentException or OverflowException)
            { return Result("error", "verification_unavailable"); }
        });

        const string networkRoute = "/api/v1/policy-authoring/local-network/{org}/{hub}";
        app.MapGet(networkRoute, (string org, string hub, HttpContext context) =>
        {
            _ = Session(context, actor());
            if (!Id(org) || !Id(hub) || !product.Read().Hubs.Any(item => item.OrganizationId == org && item.Id == hub)) return Results.NotFound();
            try
            {
                var state = ReadAutoNetwork(root, org, hub);
                var accounts = directory.Read(org, hub);
                bool eligible = EligibleAutoNetworkGroup(accounts, state.DefaultGroupId);
                return Results.Ok(new { state.Revision, state.VlanId, state.DefaultGroupId, state.ApplyNewAccounts, state.CreateSegment,
                    defaultGroupEligible = eligible, canApplyNewAccounts = state.ApplyNewAccounts && state.VlanId is not null &&
                        (state.DefaultGroupId is null || eligible),
                    accountRevision = accounts.Revision });
            }
            catch (Exception error) when (error is IOException or InvalidDataException or JsonException or UnauthorizedAccessException)
            { return Results.Conflict(new { error = "local_network_unavailable" }); }
        });
        app.MapPut(networkRoute, async (string org, string hub, HttpContext context) =>
        {
            string who = actor(); _ = Session(context, who);
            if (!Id(org) || !Id(hub) || !product.Read().Hubs.Any(item => item.OrganizationId == org && item.Id == hub)) return Results.NotFound();
            var input = await Read<SaveAutoLocalNetwork>(context);
            string reason = CommercialAuditReason.Read(context);
            if (input.VlanId is < 1 or > 4094) return Results.BadRequest(new { error = "local_network_invalid" });
            try
            {
                var accounts = directory.Read(org, hub);
                using var gate = directory.LockForRevision(org, hub, accounts.Revision, product);
                var old = ReadAutoNetwork(root, org, hub);
                if (old.Revision != input.ExpectedRevision) return Results.Conflict(new { error = "local_network_changed" });
                AutoLocalNetwork next;
                try { next = NextAutoNetwork(old, input, accounts); }
                catch (InvalidDataException error) { return Results.BadRequest(new { error = error.Message }); }
                string target = AutoNetworkPath(root, org, hub), temp = target + "." + Guid.NewGuid().ToString("N") + ".pending";
                try
                {
                    using (var output = DirectoryAuthenticationStore.PrivateFile(temp))
                    {
                        JsonSerializer.Serialize(output, new AutoLocalNetworkFile(org, hub, next, who, reason, DateTimeOffset.UtcNow), InputJson);
                        output.Flush(true);
                    }
                    File.Move(temp, target, overwrite: true);
                }
                finally { if (File.Exists(temp)) File.Delete(temp); }
                return Results.Ok(next);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException or OverflowException or JsonException)
            { return Results.Conflict(new { error = "local_network_unavailable" }); }
        });

        app.MapGet("/api/v1/policy-authoring/authorities/{authorityId}/engine-policy", async (string authorityId, HttpContext context) =>
        {
            _ = Session(context, actor());
            if (!Id(authorityId)) return Results.BadRequest(new { error = "invalid_authority" });
            AuthorityCatalog catalog;
            try { catalog = Catalog(authorityRoot, authorityId); }
            catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException)
            { return Results.NotFound(); }
            if (EngineProvisionApi.InstalledCatalogAuthority(root, catalog.OrganizationId) != authorityId)
                return Results.Ok(new { organizationId = catalog.OrganizationId, authorityId, observationAvailable = false, applicationState = "not_configured" });
            var observation = await CommercialSessionsApi.ReadLocalPolicy(root, catalog.OrganizationId, null, context.RequestAborted);
            if (observation is null && await EngineProvisionApi.ObserveInstalledPolicyExpiry(
                    root, catalog.OrganizationId, context.RequestAborted) is { } expired)
                return Results.Ok(new { organizationId = catalog.OrganizationId, authorityId, observationAvailable = true,
                    policyRevision = expired.PolicyRevision, policySha256 = expired.PolicySha256,
                    observedAt = DateTimeOffset.UtcNow, applicationState = "expired", engineState = expired.EngineState });
            ulong? revision = null, expiresAt = null;
            string? hash = null;
            bool verified = false;
            try
            {
                var state = await InspectAuthority(authorityRoot, authorityId, runAuthority, context.RequestAborted);
                if (state.LatestPublication is not null)
                {
                    var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
                    revision = latest.GetProperty("revision").GetUInt64();
                    expiresAt = latest.GetProperty("expiresAt").GetUInt64();
                    hash = latest.GetProperty("policySha256").GetString();
                    _ = ResolveEnginePolicySnapshot(state, catalog.OrganizationId, authorityId);
                    verified = true;
                }
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or
                KeyNotFoundException or FormatException or InvalidOperationException or OverflowException)
            { return Results.Ok(new { organizationId = catalog.OrganizationId, authorityId, observationAvailable = observation is not null,
                policyRevision = observation?.PolicyRevision, policySha256 = observation?.PolicySha256,
                observedAt = observation is null ? (DateTimeOffset?)null : DateTimeOffset.UtcNow, applicationState = "error" }); }
            string applicationState = PolicyApplicationState(revision, hash, expiresAt, verified, observation?.PolicyRevision,
                observation?.PolicySha256, (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            return Results.Ok(new { organizationId = catalog.OrganizationId, authorityId, observationAvailable = observation is not null,
                policyRevision = observation?.PolicyRevision, policySha256 = observation?.PolicySha256,
                observedAt = observation is null ? (DateTimeOffset?)null : DateTimeOffset.UtcNow, applicationState });
        });

        async Task<IResult> Prepare(HttpContext context, string who, string session, LocalRightsSelection selection,
            AuthorityState? observedAuthority = null, string? observedRevision = null)
        {
            if (!Id(selection.OrganizationId) || !Id(selection.HubId) || !Id(selection.AuthorityId) ||
                !IsPolicyDigest(selection.BasePolicySha256) || !Text(selection.Custodian, 256) || !Text(selection.RevocationScope, 512))
                return Results.BadRequest(new { error = "invalid_local_rights_selection" });
            if (selection.PeerQuota is not null && (observedRevision is null || selection.Renew || selection.Bridge is not null ||
                selection.AclConfigurationRevision is not null || selection.ManagedAttachmentRevision is not null ||
                selection.RevokeLocalSubjectId is not null || selection.Group is not null || selection.NewBindings is { Length: > 0 }))
                return Results.BadRequest(new { error = "peer_quota_requires_exact_current_policy" });
            if (selection.Renew && observedRevision is null)
                return Results.BadRequest(new { error = "policy_renewal_requires_current_engine" });
            if (selection.RevokeLocalSubjectId is { } revokedSubject &&
                (!LocalHubAccounts.ValidSubjectId(revokedSubject) || observedRevision is null || selection.Renew || selection.Group is not null ||
                selection.AclConfigurationRevision is not null || selection.Bridge is not null ||
                selection.ManagedAttachmentRevision is not null || selection.NewBindings is { Length: > 0 }))
                return Results.BadRequest(new { error = "invalid_local_revocation" });
            if (selection.Group is { } groupSelection &&
                (!ValidGroupRights(groupSelection) || observedRevision is null || selection.Renew ||
                selection.AclConfigurationRevision is not null || selection.Bridge is not null ||
                selection.ManagedAttachmentRevision is not null || selection.NewBindings is { Length: > 0 }))
                return Results.BadRequest(new { error = "invalid_local_group_rights" });
            if (selection.AclConfigurationRevision is not null && (observedRevision is null || selection.Renew))
                return Results.BadRequest(new { error = "acl_application_requires_current_engine" });
            if (selection.ManagedAttachmentRevision is not null && (observedRevision is null || selection.Renew ||
                selection.AclConfigurationRevision is not null || selection.Bridge is not null || selection.NewBindings is { Length: > 0 }))
                return Results.BadRequest(new { error = "managed_application_requires_exact_current_hub" });
            if (selection.Bridge is { } bridgeRequest && (observedRevision is null || selection.Renew ||
                selection.AclConfigurationRevision is not null || selection.NewBindings is { Length: > 0 } ||
                bridgeRequest.HubId != selection.HubId))
                return Results.BadRequest(new { error = "bridge_requires_exact_current_hub" });
            PendingLocalRights.TryRemove(session, out _);
            var organizationHubs = product.Read().Hubs.Where(hub => hub.OrganizationId == selection.OrganizationId).ToArray();
            if (!organizationHubs.Any(hub => hub.Id == selection.HubId))
                return Results.NotFound();
            var desired = directory.Read(selection.OrganizationId, selection.HubId);
            if (desired.Revision != selection.AccountRevision)
                return Results.Conflict(new { error = "local_rights_revision_changed" });
            if (selection.RevokeLocalSubjectId is { } target && desired.Accounts.Any(account => account.SubjectId == target && account.Enabled))
                return Results.Conflict(new { error = "local_revocation_account_enabled" });

            var stop = context.RequestAborted;
            var state = observedAuthority ?? await InspectAuthority(authorityRoot, selection.AuthorityId, runAuthority, stop);
            Dictionary<string, string> files;
            try { files = ResolveEnginePolicySnapshot(state, selection.OrganizationId, selection.AuthorityId); }
            catch (InvalidDataException) { return Results.Conflict(new { error = "local_rights_trust_unavailable" }); }

            var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
            byte[] document = PublicFile(files["document"], 1048576);
            if (latest.GetProperty("policySha256").GetString() != selection.BasePolicySha256 || Hash(document) != selection.BasePolicySha256)
                return Results.Conflict(new { error = "local_rights_policy_changed" });
            var previous = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson) ?? throw new InvalidDataException("policy required");
            if (selection.Renew && !JsonNode.DeepEquals(JsonNode.Parse(document), JsonSerializer.SerializeToNode(previous, PolicyJson)))
                return Results.Conflict(new { error = "policy_renewal_unrecognized_fields" });
            if ((selection.RevokeLocalSubjectId is not null || selection.Group is not null || selection.PeerQuota is not null) &&
                !JsonNode.DeepEquals(JsonNode.Parse(document), JsonSerializer.SerializeToNode(previous, PolicyJson)))
                return Results.Conflict(new { error = "local_rights_unrecognized_policy_fields" });
            ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (previous.OrganizationId != selection.OrganizationId || previous.Revision != latest.GetProperty("revision").GetUInt64() ||
                previous.ExpiresAt <= now + 180 || previous.ExpiresAt != latest.GetProperty("expiresAt").GetUInt64())
                return Results.Conflict(new { error = "local_rights_policy_unavailable" });

            ManagedInputs? managed = null;
            ManagedPolicyChanges? managedChanges;
            AutoLocalNetwork? network = null;
            RenewalInputs? renewal = null;
            LocalBindingPlan plan;
            try
            {
                if (selection.PeerQuota is { } quota)
                {
                    plan = new(PreparePeerQuota(previous, selection.HubId, quota), [], [], [], [], []);
                    managedChanges = null;
                }
                else if (selection.Renew)
                {
                    var reviewed = await CaptureRenewalInputs(root, selection.HubId, selection.AccountRevision,
                        previous, product, directory, stop);
                    (renewal, plan, managedChanges) = reviewed;
                }
                else if (selection.RevokeLocalSubjectId is { } subject)
                {
                    plan = PlanLocalRevocation(previous, selection.HubId, desired, subject);
                    managedChanges = null;
                }
                else if (selection.Group is { } group)
                {
                    var subjects = GroupRightsSubjects(previous, selection.HubId, desired, group);
                    if (subjects.Count == 0)
                    {
                        plan = new(previous, [], [], [], [], []);
                        managedChanges = null;
                    }
                    else
                    {
                        managed = await CaptureManagedInputs(root, selection.OrganizationId, selection.HubId, product, stop, subjects);
                        network = ReadAutoNetwork(root, selection.OrganizationId, selection.HubId);
                        (plan, managedChanges) = CompileLocalRights(previous, selection.HubId, desired, managed, network, [],
                            preparePhysicalMembershipReview: true, localSubjects: subjects);
                        plan = CheckGroupRightsCandidate(previous, selection.HubId, desired, group, subjects, plan);
                    }
                }
                else if (selection.Bridge is { Remove: true })
                {
                    // Disconnect the observed physical link without pulling in unrelated desired access changes.
                    plan = new(previous, [], [], [], [], []);
                    managedChanges = null;
                }
                else
                {
                    if (observedRevision is not null)
                    {
                        managed = await CaptureManagedInputs(root, selection.OrganizationId, selection.HubId, product, stop);
                        network = ReadAutoNetwork(root, selection.OrganizationId, selection.HubId);
                    }
                    (plan, managedChanges) = CompileLocalRights(previous, selection.HubId, desired, managed, network,
                        selection.NewBindings ?? [], preparePhysicalMembershipReview: selection.ManagedAttachmentRevision is not null);
                }
            }
            catch (LocalBindingRefused error) { return Results.BadRequest(new { error = error.Message }); }
            catch (ManagedPolicyRefused error) { return Results.Conflict(new { error = error.Message }); }
            catch (InvalidDataException error) { return Results.BadRequest(new { error = error.Message }); }
            catch (Exception error) when (error is IOException or JsonException or UnauthorizedAccessException)
            { return Results.Conflict(new { error = selection.Renew ? "policy_renewal_snapshot_unavailable" : "local_network_unavailable" }); }

            if (selection.AclConfigurationRevision is ulong aclRevision)
            {
                if (managed?.Config.Revision != aclRevision)
                    return Results.Conflict(new { error = "acl_configuration_changed" });
                if (managedChanges is not { BindingsChanged: 0, BindingsRemoved: 0, VlanSegmentsChanged: false } ||
                    plan.Changes.Length != 0 || plan.AddedBindings.Length != 0 || plan.AddedRules.Length != 0 ||
                    plan.RemovedRules.Length != 0 || plan.Blockers.Length != 0)
                    return Results.Conflict(new { error = "acl_application_contains_other_changes" });
            }
            if (selection.ManagedAttachmentRevision is { } attachmentRevision)
            {
                if (managed?.Attachments.Revision != attachmentRevision)
                    return Results.Conflict(new { error = "managed_attachments_changed" });
                if (managedChanges is not { IpAclChanged: false } || plan.Changes.Length != 0 || plan.AddedBindings.Length != 0 ||
                    plan.AddedRules.Length != 0 || plan.RemovedRules.Length != 0 || plan.Blockers.Length != 0 ||
                    plan.CreatedLocalVlan is not null || plan.RetiredLocalVlan is not null)
                    return Results.Conflict(new { error = "managed_application_contains_other_changes" });
            }
            if (selection.Bridge is { } bridge)
            {
                if (!bridge.Remove && !RenewalHubUnchanged(plan, managedChanges))
                    return Results.Conflict(new { error = "bridge_application_contains_other_changes" });
                if (!bridge.Remove && !CommercialBridgePolicy.InterfacePresent(bridge.InterfaceId))
                    return Results.Conflict(new { error = "bridge_interface_unavailable" });
                try { plan = plan with { Policy = CommercialBridgePolicy.Prepare(previous, bridge) }; }
                catch (InvalidDataException error) { return Results.BadRequest(new { error = error.Message }); }
                selection = selection with { RevocationScope = (bridge.Remove ? "Disconnect physical bridge in hub " :
                    bridge.ExistingPortId is not null ? "Reconfigure physical bridge in hub " : "Create physical bridge in hub ") + selection.HubId };
            }
            var physicalMemberships = managedChanges?.PhysicalBridgeMemberships ?? [];
            ushort[] physicalAccessVlans = physicalMemberships.Select(segment => segment.VlanId).ToArray();
            if (selection.Group is not null)
            {
                var groupAccess = plan.Changes
                    .Where(change => !change.PreviousModes.Contains("l2") && change.NextModes.Contains("l2"))
                    .Select(change => GroupSubjectBinding(plan.Policy, selection.HubId, change.SubjectId)!)
                    .Select(binding => (binding.VlanId,
                        Bridge: CommercialBridgePolicy.BridgeForVlan(previous.EthernetSegments ?? [], selection.HubId, binding.VlanId)))
                    .Where(access => access.Bridge is not null).ToArray();
                physicalMemberships = physicalMemberships.Concat(groupAccess.Select(access => access.Bridge!))
                    .DistinctBy(segment => segment.VlanId).OrderBy(segment => segment.VlanId).ToArray();
                physicalAccessVlans = groupAccess.Select(access => access.VlanId).Distinct().Order().ToArray();
            }
            if (physicalMemberships.Length != 0)
            {
                if (observedRevision is null || !await ObserveManagedBridgeMemberships(root, selection.OrganizationId, selection.HubId,
                    observedRevision, selection.BasePolicySha256, physicalMemberships, allowIdle: true, stop))
                    return Results.Conflict(new { error = "managed_bridge_observation_unavailable" });
                selection = selection with { RevocationScope = selection.RevocationScope + " on existing bridged VLANs " +
                    string.Join(", ", physicalMemberships.Select(row => row.VlanId)) };
            }
            if (!selection.Renew && selection.Bridge is null && selection.PeerQuota is null && plan.Changes.Length == 0 && managedChanges?.Any != true)
                return Results.Ok(new { selection.HubId, selection.AccountRevision, baseRevision = previous.Revision, plan.Changes, plan.Blockers,
                    plan.RemovedRules, plan.AddedBindings, plan.AddedRules, managedChanges, selection.ManagedAttachmentRevision, review = (object?)null });

            Policy policy;
            try { policy = selection.Renew ? RenewUnchangedPolicy(previous, now) : plan.Policy with { Revision = checked(previous.Revision + 1), IssuedAt = now }; }
            catch (InvalidDataException) { return Results.Conflict(new { error = "policy_renewal_unavailable" }); }
            var trust = JsonSerializer.SerializeToElement(state.IndependentTrust);
            var checkpoint = trust.GetProperty("checkpoint").Deserialize<Checkpoint>(InputJson) ?? throw new InvalidDataException("checkpoint required");
            var revocations = new RevocationReview(selection.RevocationScope, DigestList(trust.GetProperty("excludedAuthoritySha256")),
                DigestList(trust.GetProperty("requiredRevokedSubjects")));
            string revocationHash = HashRevocationReview(revocations);
            byte[] hashResult = await Run(new { action = "hash_policy", policy }, stop);
            string? policySha256 = ReadUniqueJson(hashResult).GetProperty("policySha256").GetString();
            if (!IsPolicyDigest(policySha256)) throw new InvalidDataException("signer returned an invalid policy hash");
            var approval = new Approval(3, "PRODUCTION_NEW_INSTALLATION", "ADVANCE", state.AuthorityId, state.OrganizationId,
                who, selection.Custodian, now, Math.Min(policy.ExpiresAt, now + 180), policySha256!, files["profileSha256"], state.PublicKeySha256,
                checkpoint, revocationHash, revocations.ExcludedAuthoritySha256, revocations.RequiredRevokedSubjects, policy.ExpiresAt);
            var request = new AuthoringRequest("publish", null, new PublicationRequest(policy, approval, state.IssuerPath, state.PublicKeyPath,
                files["history"], files["trustAnchor"], files["trustAnchorSha256"]));

            byte[] prepareResult;
            try { prepareResult = await Run(Payload(request, authorityRoot, who, false, null), stop); }
            catch (InvalidDataException) { return Results.Conflict(new { error = "local_rights_candidate_refused" }); }
            var result = ReadUniqueJson(prepareResult);
            string? signerConfirmation = result.GetProperty("confirmationSha256").GetString();
            if (!IsPolicyDigest(signerConfirmation) || result.GetProperty("policySha256").GetString() != policySha256)
                throw new InvalidDataException("signer review changed");

            var expires = DateTimeOffset.UtcNow.AddMinutes(2);
            foreach (var pair in PendingLocalRights)
                if (pair.Value.Expires <= DateTimeOffset.UtcNow) PendingLocalRights.TryRemove(pair);
            if (PendingLocalRights.Count >= 128) return Results.StatusCode(429);
            string confirmation = FreshReview("KERMARIA-LOCAL-RIGHTS-REVIEW-V1", signerConfirmation!);
            bool liveLocalWithdrawal = selection.RevokeLocalSubjectId is not null && plan.RetiredLocalVlan is null &&
                plan.Changes is [{ PreviousModes: ["l2"], NextModes: [] } change] &&
                previous.SubjectBindings.Any(binding => binding.HubId == selection.HubId &&
                    binding.SubjectSid == change.SubjectId && binding.SignedCertificate is null) &&
                plan.AddedBindings.Length == 0 && plan.AddedRules.Length == 0;
            PendingLocalRights[session] = new(who, expires, confirmation, signerConfirmation!, selection, request, observedRevision,
                managed, network, renewal, physicalMemberships, liveLocalWithdrawal);
            return Results.Ok(new { selection.HubId, selection.AccountRevision, baseRevision = previous.Revision, plan.Changes, plan.Blockers,
                plan.RemovedRules, plan.AddedBindings, plan.AddedRules, managedChanges, selection.ManagedAttachmentRevision, plan.CreatedLocalVlan, plan.RetiredLocalVlan,
                bridgeChanged = selection.Bridge is not null,
                peerQuotaChanged = selection.PeerQuota is not null, peerQuota = selection.PeerQuota,
                physicalBridgeVlans = physicalAccessVlans.Length == 0 ? null : physicalAccessVlans,
                renewalReviewedHubs = renewal?.Hubs.Length,
                review = new { revision = policy.Revision, policy.ExpiresAt, policySha256, confirmationSha256 = confirmation,
                    state.AuthorityId, trustSha256 = files["trustAnchorSha256"] } });
        }
        app.MapPost(route + "/prepare", async (HttpContext context) =>
        {
            string who = actor(), session = Session(context, who);
            return await Prepare(context, who, session, await Read<LocalRightsSelection>(context));
        });
        app.MapPost(route + "/prepare-current", async (HttpContext context) =>
        {
            string who = actor(), session = Session(context, who);
            var input = await Read<LocalRightsCurrentSelection>(context);
            if (input.PeerQuota is not null && (input.Renew || input.Bridge is not null || input.AclConfigurationRevision is not null ||
                input.ManagedAttachmentRevision is not null || input.RevokeLocalSubjectId is not null || input.Group is not null ||
                !IsPolicyDigest(input.ExpectedPolicySha256)))
                return Results.BadRequest(new { error = "peer_quota_requires_exact_current_policy" });
            if (input.RevokeLocalSubjectId is { } subject &&
                (!LocalHubAccounts.ValidSubjectId(subject) || input.Renew || input.AclConfigurationRevision is not null ||
                input.Bridge is not null || input.ManagedAttachmentRevision is not null || input.Group is not null))
                return Results.BadRequest(new { error = "invalid_local_revocation" });
            if (input.Group is { } group && (!ValidGroupRights(group) || input.Renew || input.AclConfigurationRevision is not null ||
                input.Bridge is not null || input.ManagedAttachmentRevision is not null))
                return Results.BadRequest(new { error = "invalid_local_group_rights" });
            if (!Id(input.OrganizationId) || !Id(input.HubId) || (input.Renew && input.AclConfigurationRevision is not null) ||
                input.ManagedAttachmentRevision is { } managedRevision &&
                    (!ValidManagedAttachmentRevision(managedRevision) || input.Renew || input.AclConfigurationRevision is not null || input.Bridge is not null) ||
                ((input.Bridge is not null || input.ExpectedPolicySha256 is not null) && !IsPolicyDigest(input.ExpectedPolicySha256)))
                return Results.BadRequest(new { error = "invalid_local_rights_selection" });
            PendingLocalRights.TryRemove(session, out _);
            if (!product.Read().Hubs.Any(hub => hub.Id == input.HubId && hub.OrganizationId == input.OrganizationId))
                return Results.NotFound();
            if (input.ManagedAttachmentRevision is { } revision)
            {
                try
                {
                    if (ReadManagedAttachments(root, input.OrganizationId, input.HubId).Revision != revision)
                        return Results.Conflict(new { error = "managed_attachments_changed" });
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
                { return Results.Conflict(new { error = "managed_attachments_unavailable" }); }
            }
            var stop = context.RequestAborted;
            var observed = await CommercialSessionsApi.ReadLocalPolicy(root, input.OrganizationId, input.HubId, stop);
            if (observed is null) return Results.Conflict(new { error = "local_rights_engine_unavailable" });
            if (input.ExpectedPolicySha256 is not null && input.ExpectedPolicySha256 != observed.PolicySha256)
                return Results.Conflict(new { error = "local_rights_policy_changed" });
            string? authorityId = EngineProvisionApi.InstalledCatalogAuthority(root, input.OrganizationId);
            if (authorityId is null) return Results.Conflict(new { error = "local_rights_authority_unavailable" });
            AuthorityState state;
            string custodian;
            try
            {
                state = await InspectAuthority(authorityRoot, authorityId, runAuthority, stop);
                var pinned = ResolveEnginePolicySnapshot(state, input.OrganizationId, authorityId);
                var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
                if (latest.GetProperty("policySha256").GetString() != observed.PolicySha256 ||
                    latest.GetProperty("revision").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture) != observed.PolicyRevision)
                    return Results.Conflict(new { error = "local_rights_policy_changed" });
                byte[] history = PublicFile(pinned["history"], 16 * 1024 * 1024);
                if (Hash(history) != latest.GetProperty("historySha256").GetString())
                    throw new InvalidDataException("verified policy history changed");
                var entries = ReadUniqueJson(history);
                var statement = ReadUniqueJson(JsonOctets(entries[entries.GetArrayLength() - 1].GetProperty("document"), 8 * 1024 * 1024));
                if (statement.GetProperty("owner").GetString() != who)
                    return Results.Conflict(new { error = "local_rights_authority_owner_required" });
                custodian = statement.GetProperty("custodian").GetString() ?? throw new InvalidDataException("verified custodian missing");
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or
                KeyNotFoundException or FormatException or InvalidOperationException)
            { return Results.Conflict(new { error = "local_rights_authority_unavailable" }); }
            string scope = (input.Group is not null ? "Apply local group rights in hub " : input.RevokeLocalSubjectId is not null
                ? "Withdraw one local account from hub " : "Saved access configuration for hub ") + input.HubId;
            return await Prepare(context, who, session, new(input.OrganizationId, input.HubId, input.AccountRevision,
                authorityId, observed.PolicySha256, custodian, scope,
                Renew: input.Renew, AclConfigurationRevision: input.AclConfigurationRevision, Bridge: input.Bridge,
                ManagedAttachmentRevision: input.ManagedAttachmentRevision, RevokeLocalSubjectId: input.RevokeLocalSubjectId,
                Group: input.Group, PeerQuota: input.PeerQuota), state, observed.PolicyRevision);
        });

        app.MapPost(route + "/confirm", async (HttpContext context) =>
        {
            string who = actor(), session = Session(context, who);
            var input = await Read<LocalRightsConfirmation>(context);
            if (input.StartWhenStopped && !input.ApplyToEngine)
                return Results.BadRequest(new { error = "local_rights_application_consent_required" });
            if (!PendingLocalRights.TryGetValue(session, out var pending) || pending.Actor != who ||
                pending.Expires <= DateTimeOffset.UtcNow || input.ConfirmationSha256 != pending.ConfirmationSha256)
                return Results.Conflict(new { error = "review_expired_or_changed" });
            if ((pending.PhysicalBridgeMemberships.Length != 0) != input.AcceptPhysicalBridgeMembership ||
                input.AcceptPhysicalBridgeMembership && !input.ApplyToEngine)
                return Results.BadRequest(new { error = "managed_bridge_membership_consent_required" });
            if (!PendingLocalRights.TryRemove(new KeyValuePair<string, LocalRightsReview>(session, pending)))
                return Results.Conflict(new { error = "review_expired_or_changed" });

            CommercialAutomaticRenewalService? worker = null;
            bool queued = false;
            async Task<IResult> Publish()
            {
                if (EngineProvisionApi.HasPendingIndexedPolicyChange(root))
                    return Results.Conflict(new { error = "indexed_policy_change_pending" });
                var selection = pending.Selection;
                if (pending.ObservedRevision is not null)
                {
                    var observed = await CommercialSessionsApi.ReadLocalPolicy(root, selection.OrganizationId, selection.HubId, context.RequestAborted);
                    if (observed is null || observed.PolicyRevision != pending.ObservedRevision ||
                        observed.PolicySha256 != selection.BasePolicySha256 ||
                        EngineProvisionApi.InstalledCatalogAuthority(root, selection.OrganizationId) != selection.AuthorityId)
                        return Results.Conflict(new { error = "local_rights_policy_changed" });
                }
                IDisposable gate;
                try { gate = directory.LockForRevision(selection.OrganizationId, selection.HubId, selection.AccountRevision, product); }
                catch (Exception error) when (error is IOException or InvalidOperationException)
                { return Results.Conflict(new { error = "local_rights_revision_changed" }); }
                using (gate)
                {
                    if (pending.Renewal is { } renewal)
                    {
                        try
                        {
                            // Only the dates and revision differ from the observed policy.
                            var proposed = pending.Request.Publication?.Policy ?? throw new InvalidDataException();
                            var checkedInputs = await CaptureRenewalInputs(root, selection.HubId, selection.AccountRevision,
                                proposed, product, directory, context.RequestAborted);
                            if (!SameRenewalInputs(renewal, checkedInputs.Inputs))
                                return Results.Conflict(new { error = "policy_renewal_inputs_changed" });
                        }
                        catch (ManagedPolicyRefused error) { return Results.Conflict(new { error = error.Message }); }
                        catch (LocalBindingRefused error) { return Results.Conflict(new { error = error.Message }); }
                        catch (Exception error) when (error is IOException or InvalidDataException or JsonException or UnauthorizedAccessException)
                        { return Results.Conflict(new { error = "policy_renewal_snapshot_unavailable" }); }
                    }
                    if (pending.Network is { } network)
                    {
                        try
                        {
                            if (ReadAutoNetwork(root, selection.OrganizationId, selection.HubId) != network)
                                return Results.Conflict(new { error = "local_network_changed" });
                        }
                        catch (Exception error) when (error is IOException or InvalidDataException or JsonException or UnauthorizedAccessException)
                        { return Results.Conflict(new { error = "local_network_unavailable" }); }
                    }
                    if (pending.Managed is { } previous)
                    {
                        try
                        {
                            var localSubjects = selection.Group?.Accounts.Select(item => item.SubjectId).ToHashSet(StringComparer.Ordinal);
                            var current = await CaptureManagedInputs(root, selection.OrganizationId, selection.HubId, product, context.RequestAborted, localSubjects);
                            if (current.Config.Revision != previous.Config.Revision || current.Attachments.Revision != previous.Attachments.Revision ||
                                current.Identities.Revision != previous.Identities.Revision || !current.VerifiedMembers.SetEquals(previous.VerifiedMembers))
                                return Results.Conflict(new { error = "managed_policy_inputs_changed" });
                        }
                        catch (ManagedPolicyRefused error) { return Results.Conflict(new { error = error.Message }); }
                    }
                    if (selection.Bridge is { Remove: false } bridge && !CommercialBridgePolicy.InterfacePresent(bridge.InterfaceId))
                        return Results.Conflict(new { error = "bridge_interface_unavailable" });
                    if (pending.PhysicalBridgeMemberships.Length != 0 && (pending.ObservedRevision is not { } revision ||
                        !await ObserveManagedBridgeMemberships(root, selection.OrganizationId, selection.HubId, revision,
                            selection.BasePolicySha256, pending.PhysicalBridgeMemberships, allowIdle: true, context.RequestAborted)))
                        return Results.Conflict(new { error = "managed_bridge_observation_unavailable" });
                    var payload = Payload(pending.Request, authorityRoot, who, true, pending.SignerConfirmation);
                    if (input.ApplyToEngine)
                    {
                        if (pending.ObservedRevision is null || pending.Request.Publication is not { } reviewed ||
                            reviewed.TrustAnchorSha256 is not { } trust)
                            return Results.Conflict(new { error = "local_rights_application_requires_current_engine" });
                        worker = context.RequestServices.GetService<CommercialAutomaticRenewalService>();
                        if (worker is null || !HasAutomaticRenewalIssuer(root, selection.AuthorityId))
                            return Results.Conflict(new { error = "confirmed_rights_application_unavailable" });
                        try
                        {
                            queued = await EngineProvisionApi.QueueConfirmedRightsApplication(root, product, reviewed.Approval,
                                reviewed.Policy.Revision, selection.BasePolicySha256, trust, who, selection.RevocationScope,
                                input.StartWhenStopped, context.RequestAborted, liveLocalWithdrawal: pending.LiveLocalWithdrawal);
                        }
                        catch (InvalidDataException) { return Results.Conflict(new { error = "confirmed_rights_application_unavailable" }); }
                        if (!queued)
                            return Results.Conflict(new { error = "confirmed_rights_application_unavailable" });
                    }
                    if (!input.ApplyToEngine)
                        return Results.Bytes(await Run(payload, context.RequestAborted), "application/json");

                    // The administrator's acceptance is durable. Its lifetime is
                    // now independent of the connection that submitted it.
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(app.Lifetime.ApplicationStopping);
                    deadline.CancelAfter(TimeSpan.FromSeconds(45));
                    try
                    {
                        byte[] publication = await Run(payload, deadline.Token);
                        var result = JsonNode.Parse(publication)?.AsObject() ?? throw new InvalidDataException("Publication response unavailable");
                        if (result["policySha256"]?.GetValue<string>() != pending.Request.Publication!.Approval.PolicySha256)
                            throw new InvalidDataException("Publication response changed");
                        result["serverApplication"] = "pending";
                        return Results.Json(result, statusCode: 202);
                    }
                    catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                        InvalidOperationException or JsonException or OperationCanceledException)
                    {
                        return Results.Json(new { error = "confirmed_rights_publication_unconfirmed", serverApplication = "pending" }, statusCode: 409);
                    }
                }
            }
            try { return await EngineProvisionApi.WithEnginePolicyGate(Publish, context.RequestAborted); }
            finally { if (queued) worker!.RequestRun(); }
        });
    }
}

public static partial class EngineProvisionApi
{
    internal static void VerifyAutomaticRenewalMachineStorage(string root, string path)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(root) || !Path.IsPathFullyQualified(path) ||
            root.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetDirectoryName(Path.GetFullPath(path))?.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("automatic_renewal_protected_storage_required");
        StorageSecurity.Verify(root, false);
        StorageSecurity.Verify(path, true);
        static bool MachineOwner(FileSystemSecurity security) =>
            security.AreAccessRulesProtected && security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier sid &&
            (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || sid.IsWellKnown(WellKnownSidType.LocalSystemSid));
        if (!MachineOwner(new DirectoryInfo(root).GetAccessControl()) || !MachineOwner(new FileInfo(path).GetAccessControl()))
            throw new InvalidDataException("automatic_renewal_protected_storage_required");
    }
}
