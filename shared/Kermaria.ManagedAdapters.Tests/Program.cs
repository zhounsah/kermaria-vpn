using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text.Json;
using Kermaria.ManagedAdapters;
using Kermaria.NetworkAccess;

var scope = new MachineScope("org-lab", "poste-lab", Guid.NewGuid());
var adapter = new ManagedAdapter(Guid.NewGuid(), 1, "Carte VPN", AdapterKind.L3);
var profile = new MachineProfile(Guid.NewGuid(), "Accès laboratoire", AdapterKind.L3, adapter.Id, "profil-lab",
    new(AddressMode.Assigned, ["192.0.2.5/24"], ["198.51.100.0/24"], ["192.0.2.53"]),
    [TrafficMode.AllowedNetworks, TrafficMode.FullTunnel], TrafficMode.AllowedNetworks);
var desired = new DesiredConfiguration(1, scope, 1, [adapter], [profile, profile with { Id = Guid.NewGuid() }],
    profile.Id, new(true, true, false, false, false),
    new(3600, 7200, [OverrideAction.SuspendConnection], 1, 1));

byte[] document = ManagedJson.WriteConfiguration(desired, scope);
var received = ManagedJson.ReadConfiguration(document, scope);
Check(ManagedValidation.CompareRevision(null, received, scope) == RevisionDecision.NewRevision);
Check(ManagedValidation.CompareRevision(desired, received, scope) == RevisionDecision.Duplicate);
Reject(() => ManagedJson.ReadConfiguration(document, scope with { EnrollmentId = Guid.NewGuid() }));
Reject(() => ManagedJson.ReadConfiguration("""{"version":1,"version":1}"""u8, scope));
Reject(() => ManagedValidation.Validate(desired with { Profiles = [profile with { Kind = AdapterKind.L2 }] }, scope));

var renamed = received with { Revision = 2, Adapters = [adapter with { Name = "Carte VPN du poste" }] };
Check(ManagedValidation.CompareRevision(received, renamed, scope) == RevisionDecision.NewRevision);
Check(renamed.Adapters[0].Id == renamed.Profiles[0].AdapterId);
Reject(() => ManagedValidation.CompareRevision(received, renamed with { Revision = 1 }, scope));
Reject(() => ManagedValidation.CompareRevision(renamed, received, scope));
Reject(() => ManagedValidation.CompareRevision(received, renamed with
{
    Profiles = [], AlwaysOnProfileId = null, Adapters = [adapter with { Kind = AdapterKind.L2 }]
}, scope));

var secondAdapter = new ManagedAdapter(Guid.NewGuid(), 2, "Carte VPN secondaire", AdapterKind.L3);
var secondProfile = profile with
{
    Id = Guid.NewGuid(), AdapterId = secondAdapter.Id, AccessProfileId = "profil-lab-2",
    Network = new(AddressMode.Assigned, ["203.0.113.5/24"], [], [])
};
var twoCards = renamed with { Adapters = [renamed.Adapters[0], secondAdapter], Profiles = [profile, secondProfile] };
ManagedValidation.Validate(twoCards, scope);
var firstLease = new ManagedSessionLease(Guid.NewGuid(), new(adapter.Id, adapter.Generation, profile.Id), TrafficMode.AllowedNetworks);
var secondTarget = new SessionTarget(secondAdapter.Id, secondAdapter.Generation, secondProfile.Id);
var ethernetAdapter = adapter with { Kind = AdapterKind.L2 };
var ethernetProfile = profile with { Kind = AdapterKind.L2, Network = new(AddressMode.Static, ["10.71.0.2/24"], [], []) };
var mixed = twoCards with { Adapters = [ethernetAdapter, secondAdapter], Profiles = [ethernetProfile, secondProfile] };
ManagedValidation.Validate(mixed, scope);
// The managed Ethernet network configurator only implements IPv4 static settings.
// Reject impossible profiles before publishing them to a Windows machine.
Reject(() => ManagedValidation.Validate(mixed with { Profiles =
    [ethernetProfile with { Network = ethernetProfile.Network with { Addresses = ["2001:db8::2/64"] } }, secondProfile] }, scope));
Reject(() => ManagedValidation.Validate(mixed with { Profiles =
    [ethernetProfile with { Network = ethernetProfile.Network with { Addresses = ["10.71.0.2/0"] } }, secondProfile] }, scope));
Reject(() => ManagedValidation.Validate(mixed with { Profiles =
    [ethernetProfile with { Network = ethernetProfile.Network with { Routes = ["2001:db8::/64"] } }, secondProfile] }, scope));
Reject(() => ManagedValidation.Validate(mixed with { Profiles =
    [ethernetProfile with { Network = ethernetProfile.Network with { DnsServers = ["2001:db8::53"] } }, secondProfile] }, scope));
ManagedValidation.Validate(mixed with { Profiles =
    [ethernetProfile with { Network = ethernetProfile.Network with { Addresses = ["10.71.0.2/32"] } }, secondProfile] }, scope);
Check(ManagedSessionPolicy.RequireCompatible(mixed, secondTarget, TrafficMode.AllowedNetworks, [firstLease]) == secondProfile);
var ethernetWindowsId = Guid.NewGuid();
var mixedWindows = new ObservedState(1, scope, 3, 2, ApplicationStatus.Pending, DateTimeOffset.UtcNow,
    [new(ethernetAdapter.Id, ethernetAdapter.Generation, AdapterStatus.Present, ethernetWindowsId, ethernetAdapter.Name, []),
     new(secondAdapter.Id, secondAdapter.Generation, AdapterStatus.Present, Guid.NewGuid(), secondAdapter.Name, [])], null);
var renamedEthernet = mixed with { Revision = 3, Adapters = [ethernetAdapter with { Name = "Ethernet administré" }, secondAdapter] };
var liveEthernet = new ActiveAdapterSession(firstLease.Target, firstLease.Id);
RejectConflict(() => AdapterReconciliation.Plan(mixed, renamedEthernet, mixedWindows, [liveEthernet], false, scope));
var renameEthernetPlan = AdapterReconciliation.Plan(mixed, renamedEthernet, mixedWindows, [liveEthernet], true, scope);
Check(renameEthernetPlan.Changes is [{ Kind: AdapterChangeKind.Rename }] &&
    renameEthernetPlan.Changes[0].WindowsInterfaceId == ethernetWindowsId &&
    renameEthernetPlan.SessionsToDisconnect is [var renamedSession] && renamedSession.SessionId == firstLease.Id);
var retiredEthernet = mixed with { Revision = 3, Adapters = [secondAdapter], Profiles = [secondProfile], AlwaysOnProfileId = null };
var retirementPlan = AdapterReconciliation.Plan(mixed, retiredEthernet, mixedWindows, [], false, scope);
Check(retirementPlan.Changes is [{ Kind: AdapterChangeKind.Remove }] &&
    retirementPlan.Changes[0].WindowsInterfaceId == ethernetWindowsId);
var missingEthernet = mixedWindows with { DesiredRevision = 2, Adapters = mixedWindows.Adapters.SetItem(0,
    new(ethernetAdapter.Id, ethernetAdapter.Generation, AdapterStatus.Missing, null, null, [])) };
RejectConflict(() => AdapterReconciliation.Plan(mixed, mixed, missingEthernet, [liveEthernet], false, scope));
var recreation = AdapterReconciliation.Plan(mixed, mixed, missingEthernet, [], false, scope);
Check(recreation.Changes is [{ Kind: AdapterChangeKind.Create, WindowsInterfaceId: null }] &&
    recreation.Changes[0].Adapter.Id == ethernetAdapter.Id &&
    recreation.Changes[0].Adapter.Generation == ethernetAdapter.Generation);
var recoveredEthernet = missingEthernet with { Adapters = missingEthernet.Adapters.SetItem(0,
    new(ethernetAdapter.Id, ethernetAdapter.Generation, AdapterStatus.Present, Guid.NewGuid(), ethernetAdapter.Name, [])) };
Check(AdapterReconciliation.Plan(mixed, mixed, recoveredEthernet, [], false, scope).Changes.IsEmpty);
Check(ManagedSessionPolicy.CoversTransport(ethernetProfile.Network, [IPAddress.Parse("10.71.0.80")]));
Check(!ManagedSessionPolicy.CoversTransport(ethernetProfile.Network, [IPAddress.Parse("10.72.0.80")]));
var dhcpProfile = ethernetProfile with { Network = new(AddressMode.Dhcp, [], [], []) };
var dhcpMixed = mixed with { Profiles = [dhcpProfile, secondProfile] };
ManagedValidation.Validate(dhcpMixed, scope);
RejectConflict(() => ManagedSessionPolicy.RequireCompatible(dhcpMixed, secondTarget, TrafficMode.AllowedNetworks, [firstLease]));
var dhcpSnapshot = Guid.NewGuid();
var dhcpLease = new ManagedDhcpLease(dhcpSnapshot, firstLease.Id, firstLease.Target, ethernetWindowsId,
    new(AddressMode.Static, ["10.71.0.2/24"], ["10.71.0.0/24"], ["10.71.0.53"]));
var withDhcp = ManagedSessionPolicy.WithObservedDhcp(dhcpMixed, [firstLease], [dhcpLease], dhcpSnapshot);
Check(ManagedSessionPolicy.RequireCompatible(withDhcp, secondTarget, TrafficMode.AllowedNetworks, [firstLease]) == secondProfile);
Check(dhcpMixed.Profiles[0].Network.AddressMode == AddressMode.Dhcp && withDhcp.Profiles[0].Network.AddressMode == AddressMode.Static);
Reject(() => ManagedSessionPolicy.WithObservedDhcp(dhcpMixed, [firstLease], [dhcpLease with { SnapshotId = Guid.NewGuid() }], dhcpSnapshot));
Reject(() => ManagedSessionPolicy.WithObservedDhcp(dhcpMixed, [firstLease], [dhcpLease with { SessionId = Guid.NewGuid() }], dhcpSnapshot));
Reject(() => ManagedSessionPolicy.WithObservedDhcp(dhcpMixed, [firstLease], [dhcpLease with
    { Target = firstLease.Target with { AdapterGeneration = 2 } }], dhcpSnapshot));
var conflictingDhcp = ManagedSessionPolicy.WithObservedDhcp(dhcpMixed, [firstLease],
    [dhcpLease with { Network = new(AddressMode.Static, ["203.0.113.80/24"], ["203.0.113.0/24"], []) }], dhcpSnapshot);
RejectConflict(() => ManagedSessionPolicy.RequireCompatible(conflictingDhcp, secondTarget, TrafficMode.AllowedNetworks, [firstLease]));
Check(ManagedSessionPolicy.RequireCompatible(twoCards, secondTarget, TrafficMode.AllowedNetworks, [firstLease]) == secondProfile);
RejectConflict(() => ManagedSessionPolicy.RequireCompatible(twoCards, secondTarget, TrafficMode.FullTunnel, [firstLease]));
RejectConflict(() => ManagedSessionPolicy.RequireCompatible(twoCards with
{
    Profiles = [profile, secondProfile with { Network = secondProfile.Network with { Routes = ["198.51.100.128/25"] } }]
}, secondTarget, TrafficMode.AllowedNetworks, [firstLease]));

var now = DateTimeOffset.UtcNow;
var operation = new ManagedOperation(1, scope, Guid.NewGuid(), 2, OperationKind.Disconnect,
    new(adapter.Id, adapter.Generation, profile.Id), Guid.NewGuid(), false, now.AddMinutes(1));
ManagedValidation.Validate(operation, renamed, scope, now);
Reject(() => ManagedValidation.Validate(operation with { ExpectedSessionId = null }, renamed, scope, now));
Reject(() => ManagedValidation.Validate(operation with { ConfigurationRevision = 1 }, renamed, scope, now));
Reject(() => ManagedValidation.Validate(operation, renamed, scope, now.AddMinutes(2)));

var observation = new ObservedState(1, scope, 2, 1, ApplicationStatus.Pending, now,
    [new(adapter.Id, adapter.Generation, AdapterStatus.Missing, null, null, [])], null);
ManagedValidation.Validate(observation, scope);
Reject(() => ManagedValidation.Validate(observation with { Status = ApplicationStatus.Applied }, scope));
Reject(() => ManagedValidation.Validate(observation with
{
    Adapters = [observation.Adapters[0] with { WindowsInterfaceId = Guid.NewGuid() }]
}, scope));

var result = new OperationResult(1, scope, operation.Id, 2, OperationStatus.Failed, now, "adapter_missing");
ManagedValidation.Validate(result, operation);
Reject(() => ManagedValidation.Validate(result with { OperationId = Guid.NewGuid() }, operation));

var live = new ActiveAdapterSession(operation.Target!, operation.ExpectedSessionId!.Value);
var plan = AdapterReconciliation.Plan(received, renamed, observation, [], false, scope);
Check(plan.Changes is [{ Kind: AdapterChangeKind.Create, WindowsInterfaceId: null }] &&
    plan.Changes[0].Adapter.Id == adapter.Id);
var windowsId = Guid.NewGuid();
var present = observation with
{
    Adapters = [new(adapter.Id, adapter.Generation, AdapterStatus.Present, windowsId, adapter.Name, ["192.0.2.5/24"])]
};
try
{
    AdapterReconciliation.Plan(received, renamed, present, [live], false, scope);
    throw new Exception("La modification d’une carte active devait être refusée.");
}
catch (InvalidOperationException)
{
    // Le même inventaire peut être rapproché après autorisation explicite de déconnecter.
}
var approved = AdapterReconciliation.Plan(received, renamed, present, [live], true, scope);
Check(approved.SessionsToDisconnect is [var session] && session.SessionId == live.SessionId &&
    approved.Changes is [{ Kind: AdapterChangeKind.Rename }] && approved.Changes[0].WindowsInterfaceId == windowsId);

var journalPath = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "managed-journal-" + Guid.NewGuid().ToString("N"))).FullName;
try
{
    var apply = new ManagedOperation(1, scope, Guid.NewGuid(), 1, OperationKind.ApplyConfiguration,
        null, null, false, now.AddMinutes(1));
    using (var journal = new ManagedMachineJournal(journalPath, scope, CheckDirectory, CheckFile, initialize: true))
    {
        Check(journal.AcceptConfiguration(received) == RevisionDecision.NewRevision);
        var password = OverrideVerifier.FromPassword("Laboratoire123456", 1);
        var recovery = OverrideVerifier.NewRecoveryCode(1);
        var clock = new OverrideClock(now, Guid.NewGuid(), 0);
        var start = journal.TryStartOverride(OverrideAction.SuspendConnection, null, "S-1-5-21-42", "Essai local",
            clock, _ => password.Verify("Laboratoire123456"));
        Check(start.Grant?.ExpiresAt == now.AddHours(1));
        Check(journal.AcceptConfiguration(received) == RevisionDecision.Duplicate && journal.ReadOverride(clock).Active == start.Grant);
        var expired = journal.ReadOverride(clock with { ElapsedTicks = TimeSpan.FromHours(1).Ticks });
        Check(expired.Active is null && expired.ConfigurationToRestore?.Revision == 1);
        Check(journal.TryStartOverride(OverrideAction.SuspendConnection, null, "S-1-5-21-42", "Secours laboratoire",
            clock, _ => recovery.Verifier.Verify(recovery.Code)).Grant is not null);
        Check(journal.ReadOverride(clock with { ServiceEpoch = Guid.NewGuid() }).ConfigurationToRestore?.Revision == 1);
        Check(journal.TryStartOverride(OverrideAction.SuspendConnection, null, "S-1-5-21-42", "Rejeu laboratoire",
            clock, _ => recovery.Verifier.Verify(recovery.Code)).RetryAt > now);
        var later = clock with { UtcNow = now.AddSeconds(4), ElapsedTicks = TimeSpan.FromSeconds(4).Ticks };
        Check(journal.TryStartOverride(OverrideAction.SuspendConnection, null, "S-1-5-21-42", "Politique laboratoire",
            later, _ => password.Verify("Laboratoire123456")).Grant is not null);
        Check(journal.SelectTrafficMode(profile.Id, TrafficMode.FullTunnel, 1) == TrafficMode.FullTunnel);
        var receipt = journal.Begin(apply, now);
        Check(receipt.MayStart && receipt.Result.Status == OperationStatus.Pending);
        Check(!journal.Begin(apply, now).MayStart);
        Reject(() => journal.Begin(apply with { DisconnectBeforeApply = true }, now));
    }

    using (var reopened = new ManagedMachineJournal(journalPath, scope, CheckDirectory, CheckFile))
    {
        Check(reopened.Read().Applied is null);
        Check(reopened.Read().UserTrafficModes![profile.Id] == TrafficMode.FullTunnel);
        var pending = reopened.Begin(apply, now.AddMinutes(2));
        Check(!pending.MayStart && pending.Result.Status == OperationStatus.Pending);
        Check(reopened.AcceptConfiguration(renamed) == RevisionDecision.NewRevision);
        Check(reopened.Read().LocalOverride is { Grant: null, UsedRecoveryRevision: 1 });
        var completed = pending.Result with { Status = OperationStatus.Applied, ReportedAt = now.AddSeconds(15) };
        Check(reopened.Complete(completed) == completed);
        Check(reopened.Complete(completed) == completed);
        Check(reopened.Read().Applied?.Revision == 1 && reopened.Read().Desired?.Revision == 2);
        Reject(() => reopened.Complete(completed with { Status = OperationStatus.Failed, ErrorCode = "interrupted" }));
        var removed = renamed with { Revision = 3, Adapters = [], Profiles = [], AlwaysOnProfileId = null };
        Check(reopened.AcceptConfiguration(removed) == RevisionDecision.NewRevision);
        Check(reopened.Read().UserTrafficModes!.Count == 0);
        Reject(() => reopened.AcceptConfiguration(renamed with { Revision = 4, Adapters = [adapter with { Generation = 4 }] }));
        await RunChannelAsync(reopened, removed);
        var delegated = twoCards with { Revision = 5,
            Adapters = [.. twoCards.Adapters.Select(item => item with { Id = Guid.NewGuid(), Generation = 5 })],
            Profiles = [], AlwaysOnProfileId = null,
            Permissions = twoCards.Permissions with { ManageProfilesAndAssignments = true } };
        var assignedProfile = profile with { AdapterId = delegated.Adapters[0].Id };
        delegated = delegated with { Profiles = [assignedProfile],
            OverridePolicy = delegated.OverridePolicy! with { AllowedActions = [OverrideAction.SuspendConnection, OverrideAction.UseProvisionedProfile] } };
        var replacement = delegated.Adapters[1].Id;
        reopened.AcceptConfiguration(delegated);
        ApplyConfiguration(reopened, delegated, now);
        reopened.SelectAdapter(assignedProfile.Id, assignedProfile.AdapterId, replacement, delegated.Revision);
        Check(reopened.Read().EffectiveApplied()!.Profiles.Single().AdapterId == replacement);
        Check(reopened.Read().Applied!.Profiles.Single().AdapterId == assignedProfile.AdapterId);
        Reject(() => reopened.SelectAdapter(assignedProfile.Id, assignedProfile.AdapterId, replacement, delegated.Revision));
        var observedSelection = new ObservedState(1, scope, 5, 5, ApplicationStatus.Applied, now, [], null,
            SelectedAdapters: reopened.Read().SelectedAdapters);
        Check(reopened.RecordObservation(observedSelection, now));
        var connect = new ManagedOperation(1, scope, Guid.NewGuid(), 5, OperationKind.Connect,
            new(replacement, 5, assignedProfile.Id), null, false, now.AddMinutes(1));
        Reject(() => reopened.Begin(connect with { Target = new(assignedProfile.AdapterId, 5, assignedProfile.Id) }, now));
        Check(reopened.Begin(connect, now).MayStart);
        reopened.Complete(reopened.Read().Operations.Last().Result with { Status = OperationStatus.Applied });
        var profileClock = new OverrideClock(now.AddMinutes(1), Guid.NewGuid(), 0);
        OverrideProof Permit(OverridePolicy _) => new(OverrideCredentialKind.Password, 1);
        Reject(() => reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Profil laboratoire", profileClock, Permit, Guid.NewGuid(), delegated.Revision));
        Reject(() => reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Profil laboratoire", profileClock, Permit, assignedProfile.Id, delegated.Revision - 1));
        var temporaryProfile = reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Profil laboratoire", profileClock, Permit, assignedProfile.Id, delegated.Revision).Grant;
        Check(temporaryProfile?.ProfileId == assignedProfile.Id && temporaryProfile.ConfigurationRevision == delegated.Revision);
        Check(reopened.AcceptConfiguration(delegated) == RevisionDecision.Duplicate);
        Check(reopened.ReadOverride(profileClock).Active?.Id == temporaryProfile!.Id);
        var newerPolicy = delegated with { Revision = 6, Permissions = delegated.Permissions with { ManageProfilesAndAssignments = false } };
        reopened.AcceptConfiguration(newerPolicy);
        Check(reopened.ReadOverride(profileClock).Active is null);
        Check(reopened.Read().EffectiveApplied()!.Profiles.Single().AdapterId == replacement);
        ApplyConfiguration(reopened, newerPolicy, now);
        Check(reopened.Read().EffectiveApplied()!.Profiles.Single().AdapterId == assignedProfile.AdapterId);

        bool verifierCalled = false;
        try
        {
            reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
                "Carte laboratoire", profileClock, _ => { verifierCalled = true; return Permit(_); },
                assignedProfile.Id, newerPolicy.Revision, replacement);
            throw new InvalidOperationException("Une carte temporaire a été autorisée sans délégation.");
        }
        catch (UnauthorizedAccessException) { Check(!verifierCalled); }

        var alternatePolicy = newerPolicy with { Revision = 7, OverridePolicy = newerPolicy.OverridePolicy! with
            { AllowedActions = [OverrideAction.UseProvisionedProfile, OverrideAction.AssignCompatibleAdapter] } };
        reopened.AcceptConfiguration(alternatePolicy);
        ApplyConfiguration(reopened, alternatePolicy, now);
        var alternateGrant = reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Carte laboratoire", profileClock, Permit, assignedProfile.Id, alternatePolicy.Revision, replacement).Grant;
        Check(alternateGrant?.AdapterId == replacement && reopened.Read().EffectiveApplied()!.Profiles.Single().AdapterId == assignedProfile.AdapterId);

        var temporaryTarget = new SessionTarget(replacement, 5, assignedProfile.Id);
        var temporarySession = new ManagedSessionObservation(alternateGrant!.Id, temporaryTarget, ManagedSessionPhase.Connected);
        var temporaryObservation = new ObservedState(1, scope, 7, 7, ApplicationStatus.Applied, now, [], null,
            [temporarySession], TemporarySessionId: temporarySession.Id);
        Reject(() => reopened.RecordObservation(temporaryObservation with { TemporarySessionId = null }, now));
        Check(reopened.RecordObservation(temporaryObservation, now));
        var stopTemporary = new ManagedOperation(1, scope, Guid.NewGuid(), 7, OperationKind.Disconnect,
            temporaryTarget, temporarySession.Id, false, now.AddMinutes(1));
        Reject(() => reopened.Begin(stopTemporary with { ExpectedSessionId = Guid.NewGuid() }, now));
        Reject(() => reopened.Begin(stopTemporary with { Kind = OperationKind.Connect, ExpectedSessionId = null }, now));
        Check(reopened.Begin(stopTemporary, now).MayStart);
        reopened.Complete(reopened.Read().Operations.Last().Result with { Status = OperationStatus.Applied });
        Check(reopened.CancelOverride(profileClock).Active is null && reopened.Read().EffectiveApplied()!.Profiles.Single().AdapterId == assignedProfile.AdapterId);

        var requestedNetwork = assignedProfile.Network with { Routes = ["10.48.0.0/25"], DnsServers = ["10.48.0.53"] };
        RejectUnauthorized(() => reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Réseau laboratoire", profileClock, Permit, assignedProfile.Id, 7, network: requestedNetwork));
        var networkPolicy = alternatePolicy with { Revision = 8, OverridePolicy = alternatePolicy.OverridePolicy! with
            { AllowedActions = [OverrideAction.UseProvisionedProfile, OverrideAction.ChangeNetworkSettings] } };
        reopened.AcceptConfiguration(networkPolicy);
        ApplyConfiguration(reopened, networkPolicy, now);
        RejectUnauthorized(() => reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Réseau laboratoire", profileClock, Permit, assignedProfile.Id, 8,
            network: requestedNetwork with { Addresses = ["192.0.2.40/24"] }));
        var networkGrant = reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Réseau laboratoire", profileClock, Permit, assignedProfile.Id, 8, network: requestedNetwork).Grant;
        Check(networkGrant?.Network == requestedNetwork && reopened.Read().EffectiveApplied()!.Profiles.Single().Network == assignedProfile.Network);

        reopened.CancelOverride(profileClock);
        RejectUnauthorized(() => reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Mode laboratoire", profileClock, Permit, assignedProfile.Id, 8, mode: TrafficMode.FullTunnel));
        var modePolicy = networkPolicy with { Revision = 9, OverridePolicy = networkPolicy.OverridePolicy! with
            { AllowedActions = [OverrideAction.UseProvisionedProfile, OverrideAction.ChangeTrafficMode] } };
        reopened.AcceptConfiguration(modePolicy);
        ApplyConfiguration(reopened, modePolicy, now);
        var temporaryMode = reopened.TryStartOverride(OverrideAction.UseProvisionedProfile, null, "S-1-5-21-42",
            "Mode laboratoire", profileClock, Permit, assignedProfile.Id, 9, mode: TrafficMode.FullTunnel).Grant;
        Check(temporaryMode?.Mode == TrafficMode.FullTunnel &&
            reopened.Read().EffectiveApplied()!.Profiles.Single().DefaultTrafficMode == TrafficMode.AllowedNetworks &&
            reopened.Read().UserTrafficModes is null or { Count: 0 });
        reopened.CancelOverride(profileClock);

        VerifyPartialApplyReconciliation(journalPath, scope, now);

        var signedRights = new NetworkGrant("kermaria-vpn-network-grant-v1", scope.OrganizationId, scope.MachineId,
            new string('a', 64), new string('b', 64), 8, 1, now.AddMinutes(-1), now.AddMinutes(3),
            "10.200.0.1", "10.200.0.2", "020000000001", "020000000002", "hub-lab", 1, 2, 10, ["10.48.0.0/24"]);
        using var authority = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var verified = NetworkGrantVerifier.Verify(NetworkGrantVerifier.Sign(signedRights, authority, now),
            Convert.ToBase64String(authority.ExportSubjectPublicKeyInfo()), scope.MachineId, signedRights.ClientCertificateSha256, now);
        var limited = NetworkGrantVerifier.RestrictVerifiedPrefixes(verified, requestedNetwork.Routes);
        Check(NetworkGrantVerifier.ValidateDnsServers(limited, requestedNetwork.DnsServers).Single().Equals(IPAddress.Parse("10.48.0.53")));
        Reject(() => NetworkGrantVerifier.ValidateDnsServers(limited, ["10.48.0.200"]));
        try
        {
            NetworkGrantVerifier.SelectInternetEgress(verified, true);
            throw new InvalidOperationException("Une sortie non signée a été autorisée.");
        }
        catch (System.Security.Authentication.AuthenticationException) { }
        var internetSigned = NetworkGrantVerifier.Sign(signedRights with { AllowInternetEgress = true }, authority, now);
        var internet = NetworkGrantVerifier.Verify(internetSigned,
            Convert.ToBase64String(authority.ExportSubjectPublicKeyInfo()), scope.MachineId, signedRights.ClientCertificateSha256, now);
        var publicAddress = IPAddress.Parse("8.8.4.4");
        var ungrantedPrivate = IPAddress.Parse("10.99.0.20");
        Check(InternetIpv4.RoutingPrefixes.Count(prefix => prefix.Contains(publicAddress)) == 1);
        Check(new[] { "10.99.0.20", "127.0.0.1", "100.64.0.1", "198.18.0.1", "224.0.0.1" }
            .Select(IPAddress.Parse).All(address => !InternetIpv4.Allows(address) &&
                InternetIpv4.RoutingPrefixes.All(prefix => !prefix.Contains(address))));
        Check(NetworkGrantVerifier.Allows(NetworkGrantVerifier.SelectInternetEgress(internet, true), publicAddress));
        Check(!NetworkGrantVerifier.Allows(NetworkGrantVerifier.SelectInternetEgress(internet, false), publicAddress));
        var publicPacket = TestIpv4(internet.ClientIp, publicAddress.ToString());
        var internetClient = new ClientPacketCodec(NetworkGrantVerifier.SelectInternetEgress(internet, true));
        var internetGateway = new GatewayPacketCodec(internet);
        Check(internetGateway.DecodeClient(internetClient.EncodeOutgoing(publicPacket)).SequenceEqual(publicPacket));
        Reject(() => new ClientPacketCodec(NetworkGrantVerifier.SelectInternetEgress(internet, false)).EncodeOutgoing(publicPacket));
        Reject(() => internetClient.EncodeOutgoing(TestIpv4(internet.ClientIp, ungrantedPrivate.ToString())));
        try
        {
            NetworkGrantVerifier.RestrictVerifiedPrefixes(verified, ["10.48.0.0/23"]);
            throw new InvalidOperationException("Le filtre a étendu les droits signés.");
        }
        catch (System.Security.Authentication.AuthenticationException) { }
    }
}
finally
{
    Directory.Delete(journalPath, recursive: true);
}

Console.WriteLine("PASS — cycle de gestion du poste, rapprochement et reprise du journal (LAB_ONLY).");

static void VerifyPartialApplyReconciliation(string parent, MachineScope scope, DateTimeOffset now)
{
    var path = Directory.CreateDirectory(Path.Combine(parent, "partial-apply")).FullName;
    var initial = new DesiredConfiguration(1, scope, 1, [], [], null, new(false, false, false, false, false), null);
    var card = new ManagedAdapter(Guid.NewGuid(), 2, "Carte créée avant échec", AdapterKind.L2);
    var failed = initial with { Revision = 2, Adapters = [card] };
    using (var journal = new ManagedMachineJournal(path, scope, CheckDirectory, CheckFile, initialize: true))
    {
        journal.AcceptConfiguration(initial);
        ApplyConfiguration(journal, initial, now);
        journal.AcceptConfiguration(failed);
        var receipt = journal.Begin(new(1, scope, Guid.NewGuid(), 2, OperationKind.ApplyConfiguration,
            null, null, false, now.AddMinutes(1)), now);
        Check(journal.Read().UnreconciledAdapters is [{ Id: var id }] && id == card.Id);
        journal.Complete(receipt.Result with { Status = OperationStatus.Failed, ErrorCode = "ethernet_enrollment_required" });
        Check(journal.Read().Applied?.Revision == 1 && journal.Read().UnreconciledAdapters is [{ Id: var retained }] && retained == card.Id);
    }

    using var reopened = new ManagedMachineJournal(path, scope, CheckDirectory, CheckFile);
    var cleanup = initial with { Revision = 3 };
    reopened.AcceptConfiguration(cleanup);
    var current = reopened.Read();
    Guid windowsId = Guid.NewGuid();
    var observed = new ObservedState(1, scope, 3, 1, ApplicationStatus.Pending, now,
        [new(card.Id, card.Generation, AdapterStatus.Present, windowsId, card.Name, [])], null);
    Check(reopened.RecordObservation(observed, now));
    var plan = AdapterReconciliation.Plan(current.Applied, cleanup, observed, [], false, scope, current.KnownAdapters());
    Check(plan.Changes is [{ Kind: AdapterChangeKind.Remove }] && plan.Changes[0].WindowsInterfaceId == windowsId);
    ApplyConfiguration(reopened, cleanup, now);
    Check(reopened.Read().Applied?.Revision == 3 && reopened.Read().UnreconciledAdapters is null);
}

static void ApplyConfiguration(ManagedMachineJournal journal, DesiredConfiguration configuration, DateTimeOffset now)
{
    var order = new ManagedOperation(1, configuration.Scope, Guid.NewGuid(), configuration.Revision,
        OperationKind.ApplyConfiguration, null, null, false, now.AddMinutes(1));
    var receipt = journal.Begin(order, now);
    Check(receipt.MayStart);
    journal.Complete(receipt.Result with { Status = OperationStatus.Applied });
}

static byte[] TestIpv4(string source, string destination)
{
    byte[] packet = [0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 12);
    IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 16);
    uint sum = 0;
    for (int offset = 0; offset < packet.Length; offset += 2)
        sum += System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(offset, 2));
    while (sum > ushort.MaxValue)
        sum = (sum & ushort.MaxValue) + (sum >> 16);
    System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), (ushort)~sum);
    return packet;
}

static void CheckDirectory(string path) => Check(Directory.Exists(path));
static void CheckFile(string path) => Check(File.Exists(path));

static void Check(bool condition)
{
    if (!condition)
        throw new InvalidOperationException("Résultat inattendu dans le scénario AG01.");
}

static void RejectConflict(Action action)
{
    try { action(); }
    catch (InvalidOperationException) { return; }
    throw new Exception("Conflit de session non détecté.");
}

static void RejectUnauthorized(Action action)
{
    try { action(); }
    catch (UnauthorizedAccessException) { return; }
    throw new InvalidOperationException("Une dérogation a été acceptée sans délégation.");
}

static void Reject(Action action)
{
    try
    {
        action();
    }
    catch (Exception error) when (error is InvalidDataException or JsonException)
    {
        return;
    }
    throw new InvalidOperationException("Le contrat a accepté une donnée invalide.");
}

static async Task RunChannelAsync(ManagedMachineJournal journal, DesiredConfiguration desired)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var stop = timeout.Token;
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var outbound = new TcpClient();
    await outbound.ConnectAsync((IPEndPoint)listener.LocalEndpoint, stop);
    using var inbound = await listener.AcceptTcpClientAsync(stop);
    using var agent = WebSocket.CreateFromStream(outbound.GetStream(), false, ManagementChannel.Subprotocol, Timeout.InfiniteTimeSpan);
    using var server = WebSocket.CreateFromStream(inbound.GetStream(), true, ManagementChannel.Subprotocol, Timeout.InfiniteTimeSpan);
    var executor = new TestExecutor();
    OverrideMaterial? receivedMaterial = null;
    int revisions = 0;
    var worker = new ManagedChannelWorker(journal, executor, TimeProvider.System,
        storeOverrideMaterial: material => receivedMaterial = material, onNewConfiguration: () => revisions++);
    var processing = worker.RunAsync(agent, stop);
    var peer = new ManagedChannelPeer(server, desired.Scope);
    await peer.PingAsync(stop);
    var newer = desired with { Revision = desired.Revision + 1 };
    var receipt = await peer.SendConfigurationAsync(newer, stop);
    Check(receipt.Revision == newer.Revision && receipt.Decision == RevisionDecision.NewRevision && revisions == 1);
    Check((await peer.SendConfigurationAsync(newer, stop)).Decision == RevisionDecision.Duplicate && revisions == 1);
    var verifier = OverrideVerifier.FromPassword("Laboratoire123456", newer.OverridePolicy!.PasswordRevision);
    var materialReceipt = await peer.SendOverrideMaterialAsync(new(1, newer.Scope, newer.Revision, verifier, null), newer, stop);
    Check(materialReceipt.PasswordRevision == verifier.Revision && receivedMaterial?.Password.Verify("Laboratoire123456") is not null);
    var operation = new ManagedOperation(1, desired.Scope, Guid.NewGuid(), newer.Revision,
        OperationKind.ApplyConfiguration, null, null, false, DateTimeOffset.UtcNow.AddMinutes(1));
    var result = await peer.SendOperationAsync(operation, stop);
    Check(result.Status == OperationStatus.Applied && journal.Read().Applied?.Revision == newer.Revision);
    Check(await peer.SendOperationAsync(operation, stop) == result && executor.Executions == 1);
    var inventory = await peer.ReadObservationAsync(stop);
    Check(inventory.DesiredRevision == newer.Revision && inventory.AppliedRevision == newer.Revision &&
        inventory.Status == ApplicationStatus.Pending);
    Check(journal.RecordObservation(inventory, DateTimeOffset.UtcNow));
    Check(journal.Read().LastObservation == inventory);
    await server.CloseAsync(WebSocketCloseStatus.NormalClosure, string.Empty, stop);
    await processing;
}

sealed class TestExecutor : IManagedOperationExecutor
{
    internal int Executions { get; private set; }

    public Task<OperationResult> ExecuteAsync(JournaledOperation entry, CancellationToken stop)
    {
        Executions++;
        return Task.FromResult(entry.Result with { Status = OperationStatus.Applied });
    }

    public Task<OperationResult?> RecoverAsync(JournaledOperation entry, CancellationToken stop) =>
        throw new InvalidOperationException("Un résultat déjà enregistré ne doit pas être rejoué.");
}
