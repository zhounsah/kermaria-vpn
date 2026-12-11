using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.Configuration;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

internal static class ManagedPolicyCompilationTests
{
    internal static void Run(Action<bool> check)
    {
        var applicationState = typeof(PolicyAuthoring).GetMethod("PolicyApplicationState",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic) ?? throw new InvalidOperationException();
        string State(ulong? revision, string? published, ulong? expiry, bool trusted, string? observed, string? actual) =>
            (string)applicationState.Invoke(null, [revision, published, expiry, trusted, observed, actual, 100UL])!;
        string firstHash = new('a', 64), otherHash = new('b', 64);
        var settingsType = typeof(PolicyAuthoring).Assembly.GetType("AutomaticRenewalSettings") ?? throw new InvalidOperationException();
        var checkDelegation = typeof(PolicyAuthoring).GetMethod("CheckAutomaticRenewalDelegation",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic) ?? throw new InvalidOperationException();
        object Settings(string organization = "org", string authority = "authority", string owner = "owner", string custodian = "custodian",
            string? anchor = null, string? checkpoint = null, bool enabled = true, uint lead = 3600) =>
            Activator.CreateInstance(settingsType, "kermaria-automatic-renewal-v1", enabled, organization, authority, owner, custodian,
                anchor ?? firstHash, checkpoint ?? firstHash, lead, false, false)!;
        var authorized = Settings();
        checkDelegation.Invoke(null, [authorized, Settings()]);
        check(true);
        foreach (var changed in new[] { Settings(organization: "other"), Settings(authority: "other"), Settings(owner: "other"),
            Settings(custodian: "other"), Settings(anchor: otherHash), Settings(checkpoint: otherHash), Settings(enabled: false), Settings(lead: 3601) })
        {
            try { checkDelegation.Invoke(null, [authorized, changed]); check(false); }
            catch (System.Reflection.TargetInvocationException error) { check(error.InnerException is InvalidDataException); }
        }
        var protectedStorage = typeof(EngineProvisionApi).GetMethod("VerifyAutomaticRenewalMachineStorage",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic) ?? throw new InvalidOperationException();
        foreach (var invalid in new[] { ("relative", "relative/file"), (Path.GetFullPath("."), Path.GetFullPath("../outside.json")) })
        {
            try { protectedStorage.Invoke(null, [invalid.Item1, invalid.Item2]); check(false); }
            catch (System.Reflection.TargetInvocationException error) { check(error.InnerException is InvalidDataException); }
        }
        check(State(null, null, null, false, null, null) == "not_configured");
        check(State(5, firstHash, 200, true, "5", firstHash) == "applied");
        check(State(5, firstHash, 200, true, "4", otherHash) == "pending");
        check(State(5, firstHash, 200, true, "5", otherHash) == "error");
        check(State(5, firstHash, 200, true, "6", firstHash) == "error");
        check(State(5, firstHash, 200, false, "5", firstHash) == "error");
        check(State(5, firstHash, 100, true, "5", firstHash) == "error");
        check(State(5, firstHash, 200, true, null, null) == "error");
        check(State(5, firstHash, 200, true, "05", firstHash) == "error");

        const string org = "fixture", hub = "fixture-hub", other = "other-hub";
        const string local = "local:11111111111111111111111111111111";
        const string ad = "S-1-5-21-1-2-3-1001", group = "S-1-5-21-1-2-3-1201";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=managed-fixture", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        string thumb = Convert.ToHexStringLower(SHA256.HashData(cert.RawData));
        var localItem = new PolicyAuthoring.ManagedAttachment("local", local, 55, "02:00:00:00:00:01", ["l2"], JoinedEthernet: true);
        var adItem = new PolicyAuthoring.ManagedAttachment("ad", ad, 55, "02:00:00:00:00:02", ["l2"], GroupSid: group, JoinedEthernet: true);
        var certItem = new PolicyAuthoring.ManagedAttachment("certificate", "certificate-fixture", 55, "02:00:00:00:00:03", ["l2"],
            CertificateDerBase64: Convert.ToBase64String(cert.RawData), JoinedEthernet: true);
        var placements = new PolicyAuthoring.ManagedAttachments("1", [localItem, adItem, certItem], []);
        var allocate = typeof(PolicyAuthoring).GetMethod("AssignManagedSourceMacs",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        var blankAd = adItem with { SourceMac = "" };
        var empty = new PolicyAuthoring.ManagedAttachments("0", [], []);
        PolicyAuthoring.ManagedAttachment[] Assign(PolicyAuthoring.ManagedAttachments previous, params PolicyAuthoring.ManagedAttachment[] rows) =>
            (PolicyAuthoring.ManagedAttachment[])allocate.Invoke(null, [org, hub, previous, rows])!;
        var automaticallyAssigned = Assign(empty, blankAd).Single();
        check(automaticallyAssigned.SourceMac.Length == 17 && (Convert.ToByte(automaticallyAssigned.SourceMac[..2], 16) & 3) == 2);
        check(automaticallyAssigned == Assign(empty, blankAd).Single());
        check(Assign(placements, blankAd).Single().SourceMac == adItem.SourceMac);
        var reservedLocal = localItem with { SourceMac = automaticallyAssigned.SourceMac };
        var collision = Assign(empty, blankAd, reservedLocal);
        check(collision[0].SourceMac != reservedLocal.SourceMac && collision[1] == reservedLocal);
        check(Assign(new("1", [automaticallyAssigned], []), blankAd).Single().SourceMac == automaticallyAssigned.SourceMac);
        var accounts = new LocalHubAccountsView("1", [],
            [new("local-user", true, [], ["l2"], [], local, [new("l2", true, ["account:allow"])])]);
        var identities = new HubIdentitySnapshot(1, 1, [new("cert-group", org, hub, "Fixture", true)],
            [new("certificate-fixture", org, hub, "Certificate fixture", thumb, ["cert-group"], true)]);
        var config = ProductConfiguration.Empty with
        {
            Organizations = [new(org, "Test organization")], Hubs = [new(hub, org), new(other, org)],
            Acl = [new("allow-https", org, hub, "allow", "tcp", "192.0.2.0/24", "192.0.2.64/26", 443),
                new("deny-host", org, hub, "deny", "any", "192.0.2.10/32", "192.0.2.0/24", null)]
        };
        var priorOtherAcl = new PolicyAuthoring.IpAccessRule(other, "deny", "any", "::/0", "::/0", null);
        var previous = new PolicyAuthoring.Policy(2, false, org, 1, 10, 100, 8, 8,
            [], [], [], null, [], IpAccessRules: [priorOtherAcl]);
        var renew = typeof(PolicyAuthoring).GetMethod("RenewUnchangedPolicy",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic) ?? throw new InvalidOperationException();
        var renewed = (PolicyAuthoring.Policy)renew.Invoke(null, [previous, 50UL, false])!;
        check(renewed == previous with { Revision = 2, IssuedAt = 50, ExpiresAt = 50 + 7 * 24 * 60 * 60 });
        foreach (var invalid in new[] { (previous, 100UL), (previous with { IssuedAt = 51 }, 50UL),
            (previous with { Revision = ulong.MaxValue }, 50UL), (previous with { ExpiresAt = 604850 }, 50UL) })
        {
            try { _ = renew.Invoke(null, [invalid.Item1, invalid.Item2, false]); check(false); }
            catch (System.Reflection.TargetInvocationException error) { check(error.InnerException is InvalidDataException); }
        }
        var recovered = (PolicyAuthoring.Policy)renew.Invoke(null, [previous, 100UL, true])!;
        check(recovered == previous with { Revision = 2, IssuedAt = 100, ExpiresAt = 100 + 7 * 24 * 60 * 60 });
        var members = new HashSet<(string User, string? Group)> { (ad, group) };
        var first = PolicyAuthoring.CompileManagedPolicy(previous, hub, placements, accounts, identities, config, members);
        check(first.Policy.SubjectBindings.Length == 2 && first.Policy.Bindings.Length == 1);
        var signedAd = first.Policy.SubjectBindings.Single(item => item.SubjectSid == ad);
        check(signedAd.RequiredGroupSid == group && signedAd.VlanId == 55);
        check(first.Policy.CertificateModeGrants!.Single().CertificateSha256 == thumb);
        check(first.Policy.EthernetSegments!.Single() == new PolicyAuthoring.EthernetSegment(hub, 55, null));
        check(first.Policy.IpAccessRules is { Length: 3 } rules && rules[0] == priorOtherAcl && rules[1].Port == 443 && rules[2].Action == "deny");
        check(first.Changes.BindingsChanged == 3 && first.Changes.VlanSegmentsChanged && first.Changes.IpAclChanged);
        var repeated = PolicyAuthoring.CompileManagedPolicy(first.Policy, hub, placements, accounts, identities, config, members);
        check(repeated.Changes == new PolicyAuthoring.ManagedPolicyChanges(0, 0, false, false));
        check(repeated.Policy.SubjectBindings.Single(item => item.SubjectSid == ad).PortId == signedAd.PortId);
        // A retained L2 endpoint can still use the router neighbor for Ethernet
        // traffic, even after its permission to connect in L3 is withdrawn.
        var localBinding = first.Policy.SubjectBindings.Single(item => item.SubjectSid == local);
        var localNeighbor = new PolicyAuthoring.Neighbor("10.44.0.2", localBinding.SourceMac);
        var retainedNeighbor = new PolicyAuthoring.Neighbor("10.44.0.3", [2, 0, 0, 0, 0, 42]);
        var localRouter = new PolicyAuthoring.RouterInterface("local-router", hub, 999, 55,
            "10.44.0.1", "10.44.0.0", 24, [2, 0, 0, 0, 0, 99], 1500, [localNeighbor, retainedNeighbor]);
        var beforeL3Withdrawal = first.Policy with
        {
            SubjectBindings = first.Policy.SubjectBindings.Select(binding => binding.SubjectSid == local
                ? binding with { AllowedModes = ["l2", "l3"] } : binding).ToArray(),
            Router = new([localRouter], []),
            Rules = [new(org, hub, localBinding.PortId, localRouter.PortId), new(org, hub, localRouter.PortId, localBinding.PortId)],
        };
        var afterL3Withdrawal = PolicyAuthoring.CompileManagedPolicy(beforeL3Withdrawal, hub, placements, accounts, identities, config, members);
        check(afterL3Withdrawal.Policy.SubjectBindings.Single(binding => binding.SubjectSid == local).AllowedModes.SequenceEqual(["l2"]));
        check(afterL3Withdrawal.Policy.Router!.Interfaces.Single().Neighbors.SequenceEqual(localRouter.Neighbors));
        check(afterL3Withdrawal.Policy.Rules.SequenceEqual(beforeL3Withdrawal.Rules));
        var groups = typeof(PolicyAuthoring).GetMethod("ResolveManagedGroupAttachments",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        const string anotherMember = "S-1-5-21-1-2-3-1002";
        var groupRow = new PolicyAuthoring.ManagedAttachment("ad_group", group, 55, "", ["l2"], JoinedEthernet: true);
        var directoryGroups = new Dictionary<string, (string[] Members, string? DisplayName)> { [group] = ([ad, anotherMember], "Groupe de recette") };
        PolicyAuthoring.ManagedAttachments Resolve(PolicyAuthoring.ManagedAttachments baseline, params PolicyAuthoring.ManagedAttachment[] rows) =>
            (PolicyAuthoring.ManagedAttachments)groups.Invoke(null, [org, hub, baseline, rows, directoryGroups, null])!;
        var groupSnapshot = Resolve(empty, groupRow);
        check(groupSnapshot.Attachments.Single().GroupDisplayName == "Groupe de recette");
        check(groupSnapshot.GroupMembers is { Length: 2 } && groupSnapshot.GroupMembers.All(member => member.GroupSid == group));
        check(groupSnapshot.GroupMembers!.Select(member => member.SourceMac).Distinct().Count() == 2);
        var restoredGroup = System.Text.Json.JsonSerializer.Deserialize<PolicyAuthoring.ManagedAttachments>(
            System.Text.Json.JsonSerializer.Serialize(groupSnapshot))!;
        check(restoredGroup.GroupMembers!.Select(member => member.SourceMac).SequenceEqual(groupSnapshot.GroupMembers!.Select(member => member.SourceMac)));
        var groupMembers = new HashSet<(string User, string? Group)> { (ad, group), (anotherMember, group) };
        var groupPolicy = PolicyAuthoring.CompileManagedPolicy(previous, hub, restoredGroup, accounts, identities, config, groupMembers);
        check(groupPolicy.Policy.SubjectBindings.Length == 2 && groupPolicy.Policy.SubjectBindings.All(binding =>
            binding.RequiredGroupSid == group && binding.VlanId == 55));
        var groupRestricted = PolicyAuthoring.CompileManagedPolicy(groupPolicy.Policy, hub, groupSnapshot, accounts, identities, config, members);
        check(groupRestricted.Policy.SubjectBindings.Single().SubjectSid == ad && groupRestricted.Changes.BindingsRemoved == 1);
        directoryGroups[group] = ([ad], "Groupe de recette");
        var shrunk = Resolve(groupSnapshot, groupRow);
        check(shrunk.Retired.Single().IdentityId == anotherMember && shrunk.GroupMembers!.Single().SourceMac ==
            groupSnapshot.GroupMembers!.Single(member => member.IdentityId == ad).SourceMac);
        var activeMember = typeof(PolicyAuthoring).Assembly.GetType("CommercialAdPolicyMembershipCore+EnabledGroupMember")!;
        var activeNames = Array.CreateInstance(activeMember, 2);
        activeNames.SetValue(Activator.CreateInstance(activeMember, ad, "member@example.test", "Membre actif"), 0);
        activeNames.SetValue(Activator.CreateInstance(activeMember, anotherMember, "other@example.test", "Autre membre"), 1);
        var readMembers = typeof(PolicyAuthoring).GetMethod("SavedActiveGroupMembers",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        var listed = (Array)readMembers.Invoke(null, [shrunk, group, activeNames])!;
        check(listed.Length == 1 && listed.GetValue(0)!.GetType().GetProperty("SubjectId")!.GetValue(listed.GetValue(0))?.Equals(ad) == true);
        var remainingNames = Array.CreateInstance(activeMember, 1);
        remainingNames.SetValue(activeNames.GetValue(0), 0);
        check(((Array)readMembers.Invoke(null, [groupSnapshot, group, remainingNames])!).Length == 1);
        var selectMember = typeof(PolicyAuthoring).GetMethod("SelectSavedDirectoryAttachment",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        check(selectMember.Invoke(null, [shrunk, ad, group, shrunk.Revision]) is PolicyAuthoring.ManagedAttachment chosen &&
            chosen.SourceMac == shrunk.GroupMembers!.Single().SourceMac);
        foreach (var rejected in new[] { new[] { anotherMember, group, shrunk.Revision }, new[] { ad, group, groupSnapshot.Revision },
            new[] { ad, "S-1-5-21-1-2-3-1301", shrunk.Revision } })
        {
            try { _ = selectMember.Invoke(null, [shrunk, .. rejected]); check(false); }
            catch (System.Reflection.TargetInvocationException error) { check(error.InnerException?.Message == "profile_group_membership_changed"); }
        }
        try { _ = Resolve(empty, groupRow, adItem); check(false); }
        catch (System.Reflection.TargetInvocationException error) { check(error.InnerException?.Message == "managed_group_members_overlap"); }
        directoryGroups[group] = (Enumerable.Range(2000, 129).Select(number => "S-1-5-21-1-2-3-" + number).ToArray(), "Groupe de recette");
        try { _ = Resolve(empty, groupRow); check(false); }
        catch (System.Reflection.TargetInvocationException error) { check(error.InnerException?.Message == "managed_group_member_limit"); }

        var automatic = groupRow with { AutomaticMembership = true };
        const string fixedGroup = "S-1-5-21-1-2-3-3001", fixedMember = "S-1-5-21-1-2-3-3002";
        var fixedRow = groupRow with { IdentityId = fixedGroup, VlanId = 55 };
        directoryGroups[group] = ([ad, anotherMember], "Groupe automatique");
        directoryGroups[fixedGroup] = ([fixedMember], "Groupe manuel");
        var syncBaseline = Resolve(empty, automatic, fixedRow);
        var syncBefore = PolicyAuthoring.CompileManagedPolicy(previous, hub, syncBaseline, accounts, identities, config,
            new HashSet<(string, string?)> { (ad, group), (anotherMember, group), (fixedMember, fixedGroup) }).Policy;
        directoryGroups[group] = ([ad], "Groupe automatique");
        var syncNext = Resolve(syncBaseline, automatic, fixedRow);
        var syncAfter = PolicyAuthoring.CompileManagedPolicy(syncBefore, hub, syncNext, accounts, identities, config,
            new HashSet<(string, string?)> { (ad, group), (fixedMember, fixedGroup) }).Policy;
        var scope = typeof(PolicyAuthoring).GetMethod("DirectoryGroupRefreshPolicyInScope",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        bool InScope(PolicyAuthoring.Policy next) => scope.Invoke(null, [syncBefore, next, hub, syncBaseline, syncNext]) is true;
        check(InScope(syncAfter));
        check(!InScope(syncAfter with { IpAccessRules = [] }));
        check(!InScope(syncAfter with { SubjectBindings = syncAfter.SubjectBindings.Where(binding => binding.SubjectSid != fixedMember).ToArray() }));
        check(!InScope(syncAfter with { SubjectBindings = syncAfter.SubjectBindings.Select(binding => binding.SubjectSid == ad
            ? binding with { AllowedModes = ["l3"] } : binding).ToArray() }));
        var scopeWithNewMember = scope.Invoke(null, [syncAfter, syncBefore, hub, syncNext, syncBaseline]);
        check(scopeWithNewMember is true);
        check(syncBefore.SubjectBindings.All(binding => binding.SubjectSid != anotherMember || binding.RequiredGroupSid == group));

        var consent = typeof(PolicyAuthoring).GetMethod("RequiresAutomaticMembershipConsent",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        bool Consent(PolicyAuthoring.ManagedAttachments saved, params PolicyAuthoring.ManagedAttachment[] requested) =>
            consent.Invoke(null, [saved, requested]) is true;
        check(Consent(empty, automatic));
        check(!Consent(syncBaseline, automatic, fixedRow));
        check(Consent(syncBaseline, automatic with { VlanId = 57 }, fixedRow));
        var refreshType = typeof(PolicyAuthoring).GetNestedType("DirectoryGroupRefresh", System.Reflection.BindingFlags.NonPublic)!;
        var snapshot = typeof(PolicyAuthoring).GetMethod("DirectoryGroupRefreshSnapshot",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        object Refresh(string revision, PolicyAuthoring.ManagedAttachment[] members, PolicyAuthoring.EthernetSegment[]? bridges = null) =>
            Activator.CreateInstance(refreshType, hub, revision, 1UL, members, bridges)!;
        var resumed = (PolicyAuthoring.ManagedAttachments)snapshot.Invoke(null, [syncBaseline, Refresh(syncBaseline.Revision, syncNext.GroupMembers!)])!;
        check(resumed.Revision == syncNext.Revision && resumed.Retired.Single().IdentityId == anotherMember && resumed.GroupMembers!.Length == 2);
        try { _ = snapshot.Invoke(null, [syncBaseline, Refresh(syncBaseline.Revision, syncNext.GroupMembers!.Where(row => row.GroupSid == group).ToArray())]); check(false); }
        catch (System.Reflection.TargetInvocationException error) { check(error.InnerException?.Message == "directory_group_refresh_contains_other_changes"); }
        var direct = placements with { Attachments = [localItem, adItem with { GroupSid = null }, certItem] };
        var checkedAccount = new HashSet<(string User, string? Group)> { (ad, null) };
        var directPolicy = PolicyAuthoring.CompileManagedPolicy(first.Policy, hub, direct, accounts, identities, config, checkedAccount);
        var directGrant = directPolicy.Policy.SubjectBindings.Single(item => item.SubjectSid == ad);
        check(directGrant.PortId == signedAd.PortId && directGrant.RequiredGroupSid is null && directGrant.RequireDirectoryFreshness);
        check(!signedAd.RequireDirectoryFreshness && directPolicy.Changes.BindingsChanged == 1);
        var deniedDirect = PolicyAuthoring.CompileManagedPolicy(directPolicy.Policy, hub, direct, accounts, identities, config, members);
        check(deniedDirect.Policy.SubjectBindings.All(item => item.SubjectSid != ad) && deniedDirect.Changes.BindingsRemoved == 1);
        var observe = typeof(PolicyAuthoring).GetMethod("ManagedAttachmentsObserved",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        bool Observes(PolicyAuthoring.Policy policy, PolicyAuthoring.ManagedAttachments desired) =>
            observe.Invoke(null, [policy, hub, desired, accounts, identities, config]) is true;
        check(Observes(first.Policy, placements));
        var quotas = placements with
        {
            Attachments = [localItem with { MaxUnicastFramesPerSecond = 1200 }, adItem with { MaxUnicastFramesPerSecond = 1500 }, certItem]
        };
        var configuredQuotas = PolicyAuthoring.CompileManagedPolicy(first.Policy, hub, quotas, accounts, identities, config, members);
        check(configuredQuotas.Changes == new PolicyAuthoring.ManagedPolicyChanges(2, 0, false, false));
        check(configuredQuotas.Policy.SubjectBindings.Single(item => item.SubjectSid == local).MaxUnicastFramesPerSecond == 1200);
        check(configuredQuotas.Policy.SubjectBindings.Single(item => item.SubjectSid == ad).MaxUnicastFramesPerSecond == 1500);
        check(configuredQuotas.Policy.Rules.ToHashSet().SetEquals(first.Policy.Rules));
        check(!Observes(first.Policy, quotas) && Observes(configuredQuotas.Policy, quotas));
        var resetQuotas = PolicyAuthoring.CompileManagedPolicy(configuredQuotas.Policy, hub, placements, accounts, identities, config, members);
        check(resetQuotas.Changes == new PolicyAuthoring.ManagedPolicyChanges(2, 0, false, false));
        check(resetQuotas.Policy.SubjectBindings.All(item => item.MaxUnicastFramesPerSecond is null));
        foreach (var invalid in new[]
        {
            localItem with { MaxUnicastFramesPerSecond = 0 },
            adItem with { MaxUnicastFramesPerSecond = 65537 },
            localItem with { AllowedModes = ["l2", "l3"], NeighborAddress = "10.44.0.2", MaxUnicastFramesPerSecond = 1200 },
            certItem with { MaxUnicastFramesPerSecond = 1200 }
        })
        {
            try
            {
                PolicyAuthoring.CompileManagedPolicy(first.Policy, hub, placements with { Attachments = [invalid] }, accounts, identities, config, members);
                check(false);
            }
            catch (InvalidDataException error) { check(error.Message == "invalid_managed_attachment"); }
        }
        check(Observes(directPolicy.Policy, direct));
        check(!Observes(first.Policy, direct));
        check(!Observes(deniedDirect.Policy, direct));

        var groupDisabled = identities with { Groups = [identities.Groups[0] with { Enabled = false }] };
        var emptyMembers = new HashSet<(string, string?)>();
        var disabled = PolicyAuthoring.CompileManagedPolicy(first.Policy, hub, placements, accounts, groupDisabled,
            config with { Acl = [] }, emptyMembers);
        check(disabled.Policy.SubjectBindings.Single().SubjectSid == local && disabled.Policy.Bindings.Length == 0);
        check(disabled.Changes.BindingsRemoved == 2 && disabled.Policy.IpAccessRules!.Where(rule => rule.HubId == hub).All(rule => rule.Action == "deny"));

        var retired = new PolicyAuthoring.ManagedAttachments("2", [],
            [new("local", local), new("ad", ad), new("certificate", "certificate-fixture", thumb)]);
        var closed = PolicyAuthoring.CompileManagedPolicy(first.Policy, hub, retired, accounts, identities, config, members);
        check(closed.Changes.BindingsRemoved == 3 && closed.Changes.VlanSegmentsChanged && closed.Policy.EthernetSegments!.Length == 0);

        var bridge = new PolicyAuthoring.EthernetSegment(hub, 55, new(11, Guid.NewGuid().ToString("D")));
        var bridged = previous with { EthernetSegments = [bridge] };
        var bridgeApproval = new PolicyAuthoring.AutomaticBridgeAuthorization(group, bridge);
        var approvedGroup = automatic with { AutomaticBridgeMembership = true };
        var approvedState = syncNext with { Attachments = [approvedGroup, fixedRow], AutomaticBridges = [bridgeApproval] };
        var withoutSecondMember = syncAfter with { EthernetSegments = [bridge] };
        directoryGroups[group] = ([ad, anotherMember], "Groupe automatique");
        var withSecondMember = Resolve(approvedState, approvedGroup, fixedRow);
        var reviewedPhysical = PolicyAuthoring.CompileManagedPolicy(withoutSecondMember, hub, withSecondMember, accounts, identities,
            config, new HashSet<(string, string?)> { (ad, group), (anotherMember, group), (fixedMember, fixedGroup) }, preparePhysicalMembershipReview: true);
        check(reviewedPhysical.Changes.PhysicalBridgeMemberships!.Single() == bridge && reviewedPhysical.Policy.EthernetSegments!.Single() == bridge);
        var allowsPhysical = typeof(PolicyAuthoring).GetMethod("AllowsAutomaticPhysicalMembership",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        bool Allows(PolicyAuthoring.ManagedAttachments state, PolicyAuthoring.EthernetSegment[] bridges) =>
            allowsPhysical.Invoke(null, [state, withSecondMember.GroupMembers, bridges]) is true;
        check(Allows(approvedState, [bridge]));
        check(!Allows(syncNext, [bridge]));
        check(!Allows(approvedState, [bridge with { Bridge = bridge.Bridge! with { InterfaceId = Guid.NewGuid().ToString("D") } }]));
        check(!Allows(approvedState, [bridge with { Bridge = bridge.Bridge! with { PortId = 12 } }]));
        var confirmedRefresh = (PolicyAuthoring.ManagedAttachments)snapshot.Invoke(null,
            [approvedState, Refresh(approvedState.Revision, withSecondMember.GroupMembers!, [bridge])])!;
        check(confirmedRefresh.AutomaticBridges!.Single() == bridgeApproval && confirmedRefresh.GroupMembers!.Length == 3);
        var retain = typeof(PolicyAuthoring).GetMethod("RetainAutomaticBridgeAuthorizations",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
        PolicyAuthoring.AutomaticBridgeAuthorization[] Retained(PolicyAuthoring.ManagedAttachment row, params string[] reconfirmed) =>
            (PolicyAuthoring.AutomaticBridgeAuthorization[])retain.Invoke(null,
                [approvedState, new[] { row, fixedRow }, reconfirmed])!;
        check(Retained(approvedGroup).Single() == bridgeApproval && Retained(approvedGroup, group).Length == 0);
        check(Retained(approvedGroup with { VlanId = 56 }).Length == 0 && Retained(automatic).Length == 0);
        try
        {
            _ = PolicyAuthoring.CompileManagedPolicy(bridged, hub, placements, accounts, identities, config, members);
            check(false);
        }
        catch (Exception error) { check(error.Message == "managed_physical_bridge_requires_explicit_policy"); }
        var bridgedPlan = PolicyAuthoring.CompileManagedPolicy(bridged, hub, placements, accounts, identities, config, members,
            preparePhysicalMembershipReview: true);
        check(bridgedPlan.Policy.EthernetSegments!.Single() == bridge && bridgedPlan.Policy.SubjectBindings.Length == 2);
        check(bridgedPlan.Changes.PhysicalBridgeMemberships!.Single() == bridge);
        var noBridgeChanges = PolicyAuthoring.CompileManagedPolicy(bridgedPlan.Policy, hub, placements, accounts, identities, config, members);
        check(noBridgeChanges.Changes == new PolicyAuthoring.ManagedPolicyChanges(0, 0, false, false));
        var widened = PolicyAuthoring.CompileManagedPolicy(bridgedPlan.Policy, hub, direct, accounts, identities, config,
            checkedAccount, preparePhysicalMembershipReview: true);
        check(widened.Changes.PhysicalBridgeMemberships!.Single() == bridge);
        try
        {
            _ = PolicyAuthoring.CompileManagedPolicy(bridged, hub, placements with { Attachments = [localItem with { JoinedEthernet = false }] },
                accounts, identities, config, members, preparePhysicalMembershipReview: true);
            check(false);
        }
        catch (Exception error) { check(error.Message == "managed_physical_bridge_requires_explicit_policy"); }
        const System.Reflection.BindingFlags membersOnly = System.Reflection.BindingFlags.NonPublic;
        var portType = typeof(CommercialSessionsApi).GetNestedType("StatusBridge", membersOnly)!;
        var countersType = typeof(CommercialSessionsApi).GetNestedType("BridgeCounters", membersOnly)!;
        var observationsMatch = typeof(PolicyAuthoring).GetMethod("ManagedBridgeObservationsMatch",
            System.Reflection.BindingFlags.Static | membersOnly)!;
        bool BridgeObserved(string state, bool allowIdle, string? revision = null, string? adapter = null, ushort vlan = 55)
        {
            var reports = Array.CreateInstance(portType, 1);
            object? counters = revision is null ? null : Activator.CreateInstance(countersType, revision, "0", "0");
            reports.SetValue(Activator.CreateInstance(portType, hub, bridge.Bridge!.PortId, adapter ?? bridge.Bridge.InterfaceId, state, counters, vlan, null), 0);
            return observationsMatch.Invoke(null, [hub, "2", new[] { bridge }, reports, allowIdle]) is true;
        }
        check(BridgeObserved("idle", true));
        check(!BridgeObserved("idle", false));
        check(BridgeObserved("open", false, "2"));
        check(!BridgeObserved("open", false, "3"));
        check(!BridgeObserved("open", false, "2", Guid.NewGuid().ToString("D")));
        check(!BridgeObserved("open", false, "2", vlan: 56));
        check(!BridgeObserved("blocked", true, "2"));
        var trunkAnchor = new PolicyAuthoring.EthernetSegment(hub, 54, bridge.Bridge! with { Trunk = new([54, 55], null) });
        var bridgedTrunk = previous with { EthernetSegments = [trunkAnchor, new(hub, 55, null)] };
        try { _ = PolicyAuthoring.CompileManagedPolicy(bridgedTrunk, hub, placements, accounts, identities, config, members); check(false); }
        catch (Exception error) { check(error.Message == "managed_physical_bridge_requires_explicit_policy"); }
        var trunkPlan = PolicyAuthoring.CompileManagedPolicy(bridgedTrunk, hub, placements, accounts, identities, config, members,
            preparePhysicalMembershipReview: true);
        var physicalScope = trunkPlan.Changes.PhysicalBridgeMemberships!.Single();
        check(physicalScope.VlanId == 55 && physicalScope.Bridge?.Trunk?.AllowedVlans.SequenceEqual((ushort[])[54,55]) == true);
        var retiredTrunkUsers = PolicyAuthoring.CompileManagedPolicy(trunkPlan.Policy, hub, retired, accounts, identities, config, members);
        check(retiredTrunkUsers.Policy.EthernetSegments!.Length == 2);

        try
        {
            var wrong = placements with { Attachments = [localItem with { JoinedEthernet = false }, adItem] };
            _ = PolicyAuthoring.CompileManagedPolicy(previous, hub, wrong, accounts, identities, config, members);
            check(false);
        }
        catch (Exception error) { check(error.Message == "managed_vlan_join_requires_explicit_selection"); }
        Console.WriteLine("PASS compiled local, AD and certificate attachments, scoped VLAN and IP ACL, including revocation");
    }
}
