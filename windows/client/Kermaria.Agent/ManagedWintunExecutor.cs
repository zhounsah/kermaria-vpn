using System.Collections.Immutable;
using System.ComponentModel;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using Kermaria.ManagedAdapters;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal sealed partial class ManagedWintunExecutor(ManagedMachineJournal journal, MachineScope scope, Guid guestUuid,
    ManagedEthernetLab ethernet, Action<string> audit) :
    IManagedOperationExecutor, IDisposable
{
    private sealed record Owned(ManagedAdapter Adapter, Guid WindowsId, string InternalName, WintunDevice Device);
    private sealed record WindowsAdapter(Guid Id, string Name);
    private readonly Dictionary<Guid, Owned> owned = [];
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly ManagedWintunSessions sessions = new();
    private ManagedAlwaysOnSession? managedAlwaysOn;
    private long suppressedBootRevision;
    private long bootRevision;
    private DateTimeOffset nextBootAttempt;
    private int bootFailures;
    private sealed record ProfileOverrideSession(LocalOverrideGrant Grant, SessionTarget Target, CancellationTokenSource Lifetime);
    private ProfileOverrideSession? profileOverride;
    private readonly Guid overrideEpoch = Guid.NewGuid();
    private readonly long overrideStart = TimeProvider.System.GetTimestamp();

    public async Task<OperationResult> ExecuteAsync(JournaledOperation entry, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            L3ServiceLab.ValidateCurrentGuest(guestUuid);
            var state = journal.Read();
            await ReconcileManagedAlwaysOnAsync(state, stop);
            await ReconcileProfileOverrideAsync(stop);
            var operation = entry.Operation;
            if (operation.Kind == OperationKind.Connect && journal.ReadOverride(Clock()).Active is not null ||
                operation.Kind == OperationKind.ApplyConfiguration && profileOverride is not null)
                return Result(entry, "override_active");
            if (L3ActiveMaintenance.IsBlocked() && operation.Kind != OperationKind.Disconnect)
                return Result(entry, "maintenance");
            if (operation.Kind == OperationKind.ApplyConfiguration)
            {
                if (!Supported(entry.Configuration))
                    return Result(entry, "native_provider_unavailable");
                var prior = state.EffectiveApplied();
                var next = prior?.Revision == entry.Configuration!.Revision ? prior : entry.Configuration!;
                if (!await ApplyAsync(prior, next, operation.DisconnectBeforeApply, stop))
                    return Result(entry, "ethernet_enrollment_required");
            }
            else
            {
                var configuration = state.EffectiveApplied();
                if (!Supported(configuration) || configuration!.Revision != operation.ConfigurationRevision)
                    return Result(entry, "native_provider_unavailable");
                var target = operation.Target!;
                bool temporaryDisconnect = operation.Kind == OperationKind.Disconnect && profileOverride is { } temporary &&
                    temporary.Grant.Id == operation.ExpectedSessionId && temporary.Target == target;
                if ((!temporaryDisconnect && !configuration.Profiles.Any(profile => profile.Id == target.ProfileId && profile.AdapterId == target.AdapterId)) ||
                    !configuration.Adapters.Any(adapter => adapter.Id == target.AdapterId && adapter.Generation == target.AdapterGeneration))
                    return Result(entry, "assignment_changed");
                if (operation.Kind == OperationKind.Connect)
                {
                    var profile = configuration.Profiles.Single(item => item.Id == target.ProfileId);
                    if (profile.Kind == AdapterKind.L2 && profile.Network.AddressMode == AddressMode.Dhcp && !Reservations.IsEmpty)
                    {
                        if (!operation.DisconnectBeforeApply || profileOverride is not null)
                            return Result(entry, "dhcp_acquisition_interruption_required");
                        await AcquireDhcpAsync(state, configuration, target, operation.Id, stop);
                    }
                    else
                        await ConnectAsync(state, configuration, target, operation.Id, stop);
                }
                else
                {
                    localIntents.Remove(target.ProfileId);
                    await DisconnectAsync(target, operation.ExpectedSessionId!.Value, stop);
                    if (profileOverride?.Grant.Id == operation.ExpectedSessionId)
                    {
                        _ = journal.CancelOverride(Clock());
                        await ReconcileProfileOverrideAsync(stop);
                    }
                    if (configuration.AlwaysOnProfileId == target.ProfileId)
                        suppressedBootRevision = configuration.Revision;
                }
            }
            return Result(entry, null);
        }
        catch (Exception error) when (NativeError(error))
        {
            audit($"native_reconciliation_failed:{error.GetType().Name}:{error.HResult:X8}" +
                (error is System.Text.Json.JsonException json ? $":json_path={json.Path}:line={json.LineNumber}:byte={json.BytePositionInLine}" : ""));
            return Result(entry, "native_reconciliation_failed");
        }
        finally { gate.Release(); }
    }

    public async Task<OperationResult?> RecoverAsync(JournaledOperation entry, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            L3ServiceLab.ValidateCurrentGuest(guestUuid);
            await ReconcileProfileOverrideAsync(stop);
            if (entry.Operation.Kind == OperationKind.Connect && entry.Operation.Target is { } target)
                return Result(entry, (sessions.Connected(target, entry.Operation.Id) || ethernet.Connected(target, entry.Operation.Id)) ? null : "native_state_unconfirmed");
            if (!Supported(entry.Configuration))
                return Result(entry, "native_state_unconfirmed");
            var prior = journal.Read().EffectiveApplied();
            var next = prior?.Revision == entry.Configuration!.Revision ? prior : entry.Configuration!;
            var plan = Plan(prior, next);
            ValidateEthernetLifecycle(prior, next, plan);
            if (!EthernetProfilesReady(next))
                return Result(entry, "ethernet_enrollment_required");
            return Result(entry, plan.Changes.IsEmpty && plan.SessionsToDisconnect.IsEmpty ? null : "native_state_unconfirmed");
        }
        catch (Exception error) when (NativeError(error))
        {
            return Result(entry, "native_state_unconfirmed");
        }
        finally { gate.Release(); }
    }

    private async Task ConnectAsync(MachineJournalState state, DesiredConfiguration configuration, SessionTarget target,
        Guid sessionId, CancellationToken stop, CancellationToken sessionLifetime = default, TrafficMode? requestedMode = null)
    {
        var boot = managedAlwaysOn;
        if (boot is not null && !boot.Matches(target, sessionId)) boot = null;
        using var bootStartup = boot is null ? null : CancellationTokenSource.CreateLinkedTokenSource(stop, boot.Token);
        if (boot is not null)
        {
            boot.CheckAssignment(journal.Read());
            stop = bootStartup!.Token;
            stop.ThrowIfCancellationRequested();
            sessionLifetime = boot.Token;
        }
        PruneSessions();
        var adapter = configuration.Adapters.Single(item => item.Id == target.AdapterId);
        var profile = configuration.Profiles.Single(candidate => candidate.Id == target.ProfileId);
        var mode = requestedMode ?? state.UserTrafficModes?.GetValueOrDefault(profile.Id, profile.DefaultTrafficMode) ?? profile.DefaultTrafficMode;
        ImmutableArray<ManagedSessionLease> active = [.. sessions.Leases, .. ethernet.Leases];
        var snapshotId = Guid.NewGuid();
        var effectiveNetworks = ManagedSessionPolicy.WithObservedDhcp(configuration, active, ethernet.SampleDhcp(snapshotId), snapshotId);
        _ = ManagedSessionPolicy.RequireCompatible(effectiveNetworks, target, mode, active);
        if (adapter.Kind == AdapterKind.L2)
        {
            await ethernet.ConnectAsync(configuration, adapter, target, sessionId, mode, audit, sessions, stop, sessionLifetime);
            return;
        }

        if (!owned.TryGetValue(target.AdapterId, out var item) || item.Adapter.Generation != target.AdapterGeneration ||
            item.Device.GetInterfaceGuid() != item.WindowsId)
            throw new InvalidOperationException("Propriété de la carte de session non confirmée.");
        if (!ethernet.Leases.IsEmpty && ethernet.ConflictsWithTransport(profile.Network,
            ManagedWintunSessions.Endpoints(ManagedWintunSessions.ValidateAccess(profile, scope))))
            throw new InvalidOperationException("Les routes Wintun recouvrent un chemin de contrôle Ethernet.");

        await sessions.ConnectAsync(configuration, target, sessionId, mode,
            new ManagedWintunBinding(item.InternalName, item.Adapter.Name, item.WindowsId, profile.Network, mode), stop, sessionLifetime);
    }

    private ImmutableArray<ActiveAdapterSession> Reservations =>
        [.. sessions.Reservations, .. ethernet.Leases.Select(lease => new ActiveAdapterSession(lease.Target, lease.Id))];

    private async Task AcquireDhcpAsync(MachineJournalState state, DesiredConfiguration configuration,
        SessionTarget target, Guid sessionId, CancellationToken stop)
    {
        var prior = sessions.Leases.Concat(ethernet.Leases).ToArray();
        if (prior.Any(item => item.Target.AdapterId == target.AdapterId))
            throw new InvalidOperationException("La carte demandée est déjà réservée.");
        var profile = configuration.Profiles.Single(item => item.Id == target.ProfileId);
        var mode = state.UserTrafficModes?.GetValueOrDefault(profile.Id, profile.DefaultTrafficMode) ?? profile.DefaultTrafficMode;
        _ = ManagedSessionPolicy.RequireCompatible(configuration, target, mode, []);
        _ = ethernet.ValidateProfile(profile, scope);
        audit("dhcp_acquisition_drain_started");
        Exception? acquisitionFailure = null;
        try
        {
            if (!await DrainAllAsync(stop))
                throw new InvalidOperationException("Fermeture préalable non confirmée.");
            await ConnectAsync(state, configuration, target, sessionId, stop);
        }
        catch (Exception error) { acquisitionFailure = error; }
        // Restore through the ordinary admission and conflict checks; never override the acquired lease.
        bool restoreFailed = false;
        using var recovery = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        foreach (var previous in prior)
        {
            try
            {
                if (journal.Read().Desired?.Revision != configuration.Revision || journal.ReadOverride(Clock()).Active is not null)
                    throw new InvalidOperationException("La politique a changé pendant l’acquisition DHCP.");
                if (Reservations.Any(item => item.SessionId == previous.Id && item.Target == previous.Target))
                    continue;
                await ConnectAsync(state, configuration, previous.Target, previous.Id, recovery.Token,
                    requestedMode: previous.Mode);
            }
            catch (Exception error) when (NativeError(error) || error is OperationCanceledException)
            {
                restoreFailed = true;
                audit("dhcp_acquisition_session_restore_failed");
            }
        }
        if (restoreFailed)
        {
            // Do not retain the new lease at the expense of sessions it displaced.
            if (ethernet.Uses(target.AdapterId))
                await DisconnectAsync(target, sessionId, recovery.Token);
            foreach (var previous in prior.Where(item => !UsesAdapter(item.Target.AdapterId)))
            {
                if (journal.Read().Desired?.Revision != configuration.Revision || journal.ReadOverride(Clock()).Active is not null)
                    break;
                try { await ConnectAsync(state, configuration, previous.Target, previous.Id, recovery.Token, requestedMode: previous.Mode); }
                catch (Exception error) when (NativeError(error) || error is OperationCanceledException)
                { audit("dhcp_acquisition_rollback_restore_failed"); }
            }
            throw new InvalidOperationException("Acquisition annulée ; vérifier la restauration des sessions précédentes.");
        }
        if (acquisitionFailure is not null)
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(acquisitionFailure).Throw();
        audit("dhcp_acquisition_coexistence_restored");
    }

    private bool UsesAdapter(Guid adapterId) => sessions.Uses(adapterId) || ethernet.Uses(adapterId);

    private void PruneSessions()
    {
        sessions.Prune();
        ethernet.Prune();
    }

    private Task DisconnectAsync(SessionTarget target, Guid id, CancellationToken stop) =>
        ethernet.Uses(target.AdapterId) ? ethernet.DisconnectAsync(target, id, stop) : sessions.DisconnectAsync(target, id, stop);

    private async Task<bool> DrainAllAsync(CancellationToken stop) =>
        (await Task.WhenAll(sessions.DrainAsync(stop), ethernet.DrainAsync(stop))).All(complete => complete);

    internal async Task<ObservedState> ObserveAsync(MachineJournalState state, CancellationToken stop)
    {
        var desired = state.Desired ?? throw new InvalidDataException("Configuration centrale manquante.");
        await gate.WaitAsync(stop);
        try
        {
            var windows = ReadWindowsAdapters();
            var known = desired.Adapters.Concat(state.KnownAdapters().Where(adapter => desired.Adapters.All(item => item.Id != adapter.Id))).ToArray();
            var observations = known.Select(adapter => Observe(adapter, windows)).ToImmutableArray();
            var latest = state.Operations.LastOrDefault(entry => entry.Operation.Kind == OperationKind.ApplyConfiguration &&
                entry.Operation.ConfigurationRevision == desired.Revision)?.Result;
            bool matches = Supported(desired) && state.Applied?.Revision == desired.Revision &&
                EthernetProfilesReady(desired) &&
                desired.Adapters.All(adapter => observations.Any(observation => observation.AdapterId == adapter.Id &&
                    observation.Status == AdapterStatus.Present && observation.WindowsName == adapter.Name)) &&
                observations.All(observation => desired.Adapters.Any(adapter => adapter.Id == observation.AdapterId) ||
                    observation.Status == AdapterStatus.Missing);
            var status = latest?.Status == OperationStatus.Failed ? ApplicationStatus.Failed :
                matches ? ApplicationStatus.Applied : ApplicationStatus.Pending;
            var clock = Clock();
            var overrideUntil = journal.ReadOverride(clock).Active?.ExpiresAt;
            PruneSessions();
            ImmutableArray<ManagedSessionObservation> observedSessions = [.. sessions.Observe(), .. ethernet.ObserveSessions()];
            Guid? temporaryId = profileOverride is { } temporary && observedSessions.Any(session => session.Id == temporary.Grant.Id)
                ? temporary.Grant.Id : null;
            return new(ManagedValidation.Version, scope, desired.Revision, state.Applied?.Revision, status,
                clock.UtcNow, observations, latest?.ErrorCode, observedSessions, OverrideUntil: overrideUntil, TemporarySessionId: temporaryId);
        }
        finally { gate.Release(); }
    }

    internal async Task RestoreAsync(Action<string> audit, CancellationToken stop)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        var nextReconciliation = DateTimeOffset.MinValue;
        while (await timer.WaitForNextTickAsync(stop))
        {
            await gate.WaitAsync(stop);
            try
            {
                await ReconcileManagedAlwaysOnAsync(journal.Read(), stop);
                await ethernet.RecoverNetworksAsync(stop);
                await ethernet.StopIfUnexpectedGatewayAsync(stop);
                var networkState = journal.Read();
                if (networkState.EffectiveApplied() is { } appliedNetwork)
                {
                    if (profileOverride is { } temporary)
                        appliedNetwork = appliedNetwork with
                        {
                            Profiles = [.. appliedNetwork.Profiles.Select(profile => profile.Id == temporary.Target.ProfileId
                                ? profile with { AdapterId = temporary.Target.AdapterId, Network = temporary.Grant.Network ?? profile.Network }
                                : profile)]
                        };
                    await ethernet.StopConflictingDhcpAsync(appliedNetwork, [.. sessions.Leases, .. ethernet.Leases], sessions, stop);
                }
                if (DateTimeOffset.UtcNow < nextReconciliation)
                    continue;
                nextReconciliation = DateTimeOffset.UtcNow.AddSeconds(10);
                var grant = await ReconcileProfileOverrideAsync(stop);
                if (grant is not null)
                {
                    if (grant.Action == OverrideAction.SuspendConnection)
                    {
                        using var drainTimeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
                        drainTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                        try { await DrainAllAsync(drainTimeout.Token); }
                        catch (OperationCanceledException) when (!stop.IsCancellationRequested) { audit("override_drain_pending"); }
                    }
                    continue;
                }
                var state = journal.Read();
                if (L3ActiveMaintenance.IsBlocked() || !Supported(state.Applied) || state.Applied?.Revision != state.Desired?.Revision ||
                    state.Operations.Any(entry => entry.Result.Status == OperationStatus.Pending))
                    continue;
                L3ServiceLab.ValidateCurrentGuest(guestUuid);
                PruneSessions();
                var config = state.EffectiveApplied()!;
                var plan = Plan(config, config);
                foreach (var change in plan.Changes.Where(change => change.Kind == AdapterChangeKind.Create))
                {
                    if (change.Adapter.Kind == AdapterKind.L2)
                        await CreateEthernetAsync(change.Adapter, stop);
                    else
                        await CreateAsync(change.Adapter, stop);
                    audit("adapter_recreated");
                }
                if (!EthernetProfilesReady(config))
                    continue;
                await RestoreLocalConnectionsAsync(state, stop);
                if (config.Revision != bootRevision)
                {
                    bootRevision = config.Revision;
                    bootFailures = 0;
                    nextBootAttempt = default;
                }
                if (managedAlwaysOn is null && config.AlwaysOnProfileId is Guid profileId && suppressedBootRevision != config.Revision &&
                    DateTimeOffset.UtcNow >= nextBootAttempt)
                {
                    string? forcedProfile;
                    try { forcedProfile = ActiveConnectionPolicy.Load().EffectivePresentationPolicy.ForcedProfileId; }
                    catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
                    { audit("policy_unavailable"); continue; }
                    if (forcedProfile is not null && !string.Equals(forcedProfile, profileId.ToString("D"), StringComparison.OrdinalIgnoreCase))
                    { audit("always_on_forced_profile_conflict"); continue; }
                    var profile = config.Profiles.Single(candidate => candidate.Id == profileId);
                    var adapter = config.Adapters.Single(candidate => candidate.Id == profile.AdapterId);
                    if (!UsesAdapter(adapter.Id))
                    {
                        try
                        {
                            if (await ConnectManagedAlwaysOnAsync(state, config, profile, new(adapter.Id, adapter.Generation, profileId), stop))
                            {
                                bootFailures = 0;
                                audit("always_on_connected");
                            }
                        }
                        catch (ClientPolicyUnavailableException) { audit("policy_unavailable"); }
                        catch (ClientPolicyConflictException) { audit("always_on_forced_profile_conflict"); }
                        catch (Exception error) when (IsRecoveryFailure(error, stop))
                        {
                            if (ActiveConnectionPolicy.Retryable(error))
                            {
                                nextBootAttempt = DateTimeOffset.UtcNow + ActiveConnectionPolicy.RetryDelay(bootFailures);
                                bootFailures = Math.Min(bootFailures + 1, 5);
                            }
                            else
                                suppressedBootRevision = config.Revision;
                            audit($"always_on_unavailable:{error.GetType().Name}:{error.HResult:X8}");
                        }
                    }
                }
            }
            catch (Exception error) when (NativeError(error)) { audit($"adapter_inventory_unavailable:{error.GetType().Name}:{error.HResult:X8}"); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
            catch (Exception error) { audit($"native_restore_fatal:{error.GetType().Name}:{error.HResult:X8}"); throw; }
            finally { gate.Release(); }
        }
    }

    private bool Supported(DesiredConfiguration? configuration) =>
        configuration is not null &&
        configuration.Adapters.All(adapter => adapter.Kind == AdapterKind.L3 ||
            adapter.Kind == AdapterKind.L2 && ethernet.CanObserve(adapter.Id));

    private AdapterReconciliationPlan Plan(DesiredConfiguration? prior, DesiredConfiguration desired, bool disconnect = false)
    {
        if (prior is not null && !Supported(prior))
            throw new InvalidOperationException("État antérieur hors du fournisseur Wintun.");
        var windows = ReadWindowsAdapters();
        var candidates = journal.Read().KnownAdapters();
        var known = (prior?.Adapters ?? []).Concat(candidates).Concat(desired.Adapters).DistinctBy(adapter => adapter.Id);
        var observed = new ObservedState(ManagedValidation.Version, scope, desired.Revision, prior?.Revision,
            ApplicationStatus.Pending, DateTimeOffset.UtcNow,
            [.. known.Select(adapter => Observe(adapter, windows))], null);
        return AdapterReconciliation.Plan(prior, desired, observed, Reservations, disconnect, scope, candidates);
    }

    private bool EthernetProfilesReady(DesiredConfiguration configuration) =>
        configuration.Profiles.Where(profile => profile.Kind == AdapterKind.L2).All(profile => ethernet.ProfileReady(profile, scope));

    private async Task CreateEthernetAsync(ManagedAdapter adapter, CancellationToken stop)
    {
        var observed = await ethernet.CreateAsync(adapter, stop);
        if (!string.Equals(observed.WindowsName, adapter.Name, StringComparison.Ordinal))
            await RenameExactAsync(ethernet.RequireCreatedInterface(adapter, observed.WindowsInterfaceId), adapter.Name, stop);
    }

    private void ValidateEthernetLifecycle(DesiredConfiguration? prior, DesiredConfiguration desired, AdapterReconciliationPlan plan)
    {
        foreach (var retired in (prior?.Adapters ?? []).Concat(journal.Read().KnownAdapters()).DistinctBy(adapter => adapter.Id).Where(adapter => adapter.Kind == AdapterKind.L2 &&
            !desired.Adapters.Any(current => current.Id == adapter.Id)))
            ethernet.RequireRetirement(retired);
        foreach (var change in plan.Changes.Where(change => change.Adapter.Kind == AdapterKind.L2))
            switch (change.Kind)
            {
                case AdapterChangeKind.Create:
                    ethernet.RequireCreation(change.Adapter);
                    break;
                case AdapterChangeKind.Rename:
                    _ = ethernet.RequireRename(change);
                    break;
                case AdapterChangeKind.Remove:
                    ethernet.RequireRetirement(change.Adapter);
                    break;
            }
    }

    private async Task<bool> ApplyAsync(DesiredConfiguration? prior, DesiredConfiguration desired, bool disconnect, CancellationToken stop)
    {
        PruneSessions();
        var plan = Plan(prior, desired, disconnect);
        ValidateEthernetLifecycle(prior, desired, plan);
        var creatingEthernet = plan.Changes.Where(change => change.Kind == AdapterChangeKind.Create && change.Adapter.Kind == AdapterKind.L2)
            .Select(change => change.Adapter.Id).ToHashSet();
        foreach (var profile in desired.Profiles)
        {
            if (profile.Kind == AdapterKind.L3)
                ManagedWintunSessions.ValidateAccess(profile, scope);
            else if (!creatingEthernet.Contains(profile.AdapterId) && !ethernet.ProfileReady(profile, scope))
                return false;
        }
        var requestedNames = desired.Adapters.Select(adapter => adapter.Name).ToArray();
        if (requestedNames.Any(name => name.Length > 127 || name.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) >= 0))
            throw new InvalidDataException("Nom d’interface Windows invalide.");

        var created = new List<Owned>();
        try
        {
            foreach (var session in plan.SessionsToDisconnect)
                await DisconnectAsync(session.Target, session.SessionId, stop);
            // Finish reversible work before retiring Ethernet devices.
            foreach (var change in plan.Changes.OrderBy(change => change.Adapter.Kind == AdapterKind.L2 && change.Kind == AdapterChangeKind.Remove))
            {
                stop.ThrowIfCancellationRequested();
                switch (change.Kind)
                {
                    case AdapterChangeKind.Create:
                        if (change.Adapter.Kind == AdapterKind.L2)
                            await CreateEthernetAsync(change.Adapter, stop);
                        else
                            created.Add(await CreateAsync(change.Adapter, stop));
                        break;
                    case AdapterChangeKind.Rename:
                        if (change.Adapter.Kind == AdapterKind.L2)
                            await RenameExactAsync(ethernet.RequireRename(change), change.Adapter.Name, stop);
                        else
                            await RenameAsync(change, stop);
                        break;
                    case AdapterChangeKind.Remove:
                        if (change.Adapter.Kind == AdapterKind.L2)
                            await ethernet.RemoveAsync(change, stop);
                        else
                            await RemoveAsync(change, stop);
                        break;
                }
            }
            if (!Plan(prior, desired).Changes.IsEmpty)
                throw new InvalidOperationException("État natif final non confirmé.");
            return EthernetProfilesReady(desired);
        }
        catch
        {
            foreach (var item in created.AsEnumerable().Reverse())
            {
                if (owned.Remove(item.Adapter.Id))
                    item.Device.Dispose();
            }
            throw;
        }
    }

    private async Task<Owned> CreateAsync(ManagedAdapter adapter, CancellationToken stop)
    {
        var before = ReadWindowsAdapters();
        if (before.Any(item => item.Name.Equals(adapter.Name, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Nom Windows déjà utilisé.");
        if (owned.Remove(adapter.Id, out var stale))
        {
            if (before.Any(item => item.Id == stale.WindowsId))
            {
                owned.Add(adapter.Id, stale);
                throw new InvalidOperationException("L’interface est encore présente.");
            }
            stale.Device.Dispose();
        }
        var requested = RequestedGuid(adapter);
        if (before.Any(item => item.Id == requested))
            throw new InvalidOperationException("L’identité Windows demandée est déjà occupée.");

        var device = WintunDevice.Load(Path.Combine(AppContext.BaseDirectory, "wintun.dll"), WintunDevice.OfficialAmd64Sha256);
        try
        {
            // Wintun may rename a foreign alias on a duplicate. Pass a random internal name, never the desired alias.
            string internalName = "Kermaria-" + Guid.NewGuid().ToString("N");
            if (before.Any(item => item.Name.Equals(internalName, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("Nom interne Windows déjà utilisé.");
            device.Open(internalName, create: true, tunnelType: "Kermaria Managed", requestedGuid: requested);
            var actual = device.GetInterfaceGuid();
            if (before.Any(item => item.Id == actual))
                throw new InvalidOperationException("L’interface Windows préexistante ne peut pas être adoptée.");
            await RequireAsync(actual, internalName, stop);
            await RenameExactAsync(actual, adapter.Name, stop);
            var result = new Owned(adapter, actual, internalName, device);
            owned.Add(adapter.Id, result);
            return result;
        }
        catch
        {
            device.Dispose();
            throw;
        }
    }

    private async Task RenameAsync(AdapterChange change, CancellationToken stop)
    {
        var item = RequireOwnership(change);
        await RenameExactAsync(item.WindowsId, change.Adapter.Name, stop);
        owned[change.Adapter.Id] = item with { Adapter = change.Adapter };
    }

    private static async Task RenameExactAsync(Guid windowsId, string name, CancellationToken stop)
    {
        var snapshot = ReadWindowsAdapters();
        if (snapshot.Any(adapter => adapter.Id != windowsId &&
            adapter.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Nom Windows déjà utilisé.");

        using var search = new ManagementObjectSearcher(@"root\StandardCimv2",
            $"SELECT * FROM MSFT_NetAdapter WHERE InterfaceGuid = '{windowsId:B}' OR InterfaceGuid = '{windowsId:D}'");
        using var results = search.Get();
        var rows = results.Cast<ManagementObject>().ToArray();
        try
        {
            if (rows.Length != 1 || !Guid.TryParse(rows[0]["InterfaceGuid"] as string, out var target) || target != windowsId)
                throw new InvalidOperationException("Cible de renommage Windows non confirmée.");
            using var input = rows[0].GetMethodParameters("Rename");
            input["NewName"] = name;
            using var output = rows[0].InvokeMethod("Rename", input, null);
            if (output?["ReturnValue"] is not uint code || code != 0)
                throw new InvalidOperationException("Renommage Windows refusé.");
        }
        finally
        {
            foreach (var row in rows)
                row.Dispose();
        }
        await RequireAsync(windowsId, name, stop);
    }

    private async Task RemoveAsync(AdapterChange change, CancellationToken stop)
    {
        var item = RequireOwnership(change);
        owned.Remove(change.Adapter.Id);
        item.Device.Dispose();
        await RequireAsync(item.WindowsId, null, stop);
    }

    private Owned RequireOwnership(AdapterChange change)
    {
        if (!owned.TryGetValue(change.Adapter.Id, out var item) || item.Adapter.Generation != change.Adapter.Generation ||
            item.WindowsId != change.WindowsInterfaceId || item.Device.GetInterfaceGuid() != item.WindowsId)
            throw new InvalidOperationException("Propriété de l’interface Windows non confirmée.");
        return item;
    }

    private AdapterObservation Observe(ManagedAdapter adapter, WindowsAdapter[] windows)
    {
        if (adapter.Kind == AdapterKind.L2)
            return ethernet.Observe(adapter);
        if (adapter.Kind != AdapterKind.L3)
            return new(adapter.Id, adapter.Generation, AdapterStatus.Unavailable, null, null, []);
        if (owned.TryGetValue(adapter.Id, out var own))
        {
            if (own.Adapter.Generation != adapter.Generation)
                throw new InvalidOperationException("Génération de carte observée incohérente.");
            if (windows.SingleOrDefault(item => item.Id == own.WindowsId) is { } item)
            {
                if (own.Device.GetInterfaceGuid() != item.Id)
                    throw new InvalidOperationException("Identité Windows observée non confirmée.");
                if (adapter.MacHex is not null)
                {
                    var nics = NetworkInterface.GetAllNetworkInterfaces().Where(nic =>
                        Guid.TryParse(nic.Id, out var id) && id == item.Id).ToArray();
                    if (nics.Length != 1 || !string.Equals(
                        Convert.ToHexString(nics[0].GetPhysicalAddress().GetAddressBytes()),
                        adapter.MacHex, StringComparison.OrdinalIgnoreCase))
                        return new(adapter.Id, adapter.Generation, AdapterStatus.Unavailable, null, null, []);
                }
                return new(adapter.Id, adapter.Generation, AdapterStatus.Present, item.Id, item.Name, ReadAddresses(item.Id));
            }
        }

        bool collision = windows.Any(item => item.Id == RequestedGuid(adapter) ||
            item.Name.Equals(adapter.Name, StringComparison.OrdinalIgnoreCase));
        return new(adapter.Id, adapter.Generation, collision ? AdapterStatus.Unavailable : AdapterStatus.Missing, null, null, []);
    }

    private static async Task RequireAsync(Guid id, string? name, CancellationToken stop)
    {
        for (int attempt = 0; attempt < 32; attempt++)
        {
            try
            {
                var current = ReadWindowsAdapters().SingleOrDefault(adapter => adapter.Id == id);
                if (name is null ? current is null : current?.Name == name)
                    return;
            }
            catch (ManagementException error) when (error.ErrorCode is ManagementStatus.NotFound or ManagementStatus.InvalidObject)
            {
                // PnP can invalidate an enumerated WMI row while removing the device.
                // A failed snapshot is never evidence that the interface is absent.
            }
            await Task.Delay(TimeSpan.FromMilliseconds(250), stop);
        }
        throw new InvalidOperationException("État de l’interface Windows non confirmé.");
    }

    private static WindowsAdapter[] ReadWindowsAdapters()
    {
        using var search = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT InterfaceGuid, Name FROM MSFT_NetAdapter");
        using var results = search.Get();
        var adapters = new List<WindowsAdapter>();
        foreach (ManagementObject item in results)
        {
            using (item)
                if (Guid.TryParse(item["InterfaceGuid"] as string, out var guid) && guid != Guid.Empty &&
                    item["Name"] is string name && name.Length != 0)
                    adapters.Add(new(guid, name));
        }
        return [.. adapters];
    }

    private static ImmutableArray<string> ReadAddresses(Guid id)
    {
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(item =>
            Guid.TryParse(item.Id, out var guid) && guid == id);
        if (adapter is null)
            return [];
        return [.. adapter.GetIPProperties().UnicastAddresses
            .Where(item => !item.Address.Equals(IPAddress.Any) && !item.Address.Equals(IPAddress.IPv6Any))
            .Select(item => $"{new IPAddress(item.Address.GetAddressBytes())}/{item.PrefixLength}").Distinct().Take(16)];
    }

    private Guid RequestedGuid(ManagedAdapter adapter) =>
        new(SHA256.HashData(Encoding.UTF8.GetBytes($"Kermaria VPN managed Wintun v1\n{scope.EnrollmentId:D}\n{adapter.Id:D}")).AsSpan(0, 16));

    internal static bool IsRecoveryFailure(Exception error, CancellationToken stop) =>
        NativeError(error) || error is OperationCanceledException && !stop.IsCancellationRequested;

    private static bool NativeError(Exception error) => error is IOException or InvalidDataException or System.Text.Json.JsonException or ManagementException or
        NetworkInformationException or Win32Exception or InvalidOperationException or UnauthorizedAccessException or
        ArgumentException or System.Security.SecurityException or TimeoutException or AggregateException or
        System.Security.Authentication.AuthenticationException or System.Security.Cryptography.CryptographicException;

    private static OperationResult Result(JournaledOperation entry, string? error) =>
        entry.Result with { Status = error is null ? OperationStatus.Applied : OperationStatus.Failed,
            ReportedAt = DateTimeOffset.UtcNow, ErrorCode = error };

    private OverrideClock Clock() => new(DateTimeOffset.UtcNow, overrideEpoch,
        TimeProvider.System.GetElapsedTime(overrideStart).Ticks);

    internal async Task<string> SelectTrafficModeAsync(ManagedTrafficModeInput input, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            L3ServiceLab.ValidateCurrentGuest(guestUuid);
            var state = journal.Read();
            if (L3ActiveMaintenance.IsBlocked() || state.Applied?.Revision != input.Revision ||
                state.Operations.Any(entry => entry.Result.Status == OperationStatus.Pending) ||
                !Enum.TryParse<TrafficMode>(input.Mode, out var mode) || mode.ToString() != input.Mode)
                return "mode_refused";
            journal.SelectTrafficMode(input.ProfileId, mode, input.Revision);
            return "mode_selected";
        }
        catch (Exception error) when (NativeError(error)) { return "mode_refused"; }
        finally { gate.Release(); }
    }

    internal async Task<string> AssignAdapterAsync(ManagedAssignmentInput input, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            L3ServiceLab.ValidateCurrentGuest(guestUuid);
            var state = journal.Read();
            var config = state.EffectiveApplied();
            if (L3ActiveMaintenance.IsBlocked() || journal.ReadOverride(Clock()).Active?.Action == OverrideAction.UseProvisionedProfile ||
                state.Desired?.Revision != input.Revision || config is null ||
                config.Revision != input.Revision || !config.Permissions.ManageProfilesAndAssignments ||
                state.Operations.Any(entry => entry.Result.Status == OperationStatus.Pending))
                return "assignment_refused";

            var profile = config.Profiles.SingleOrDefault(candidate => candidate.Id == input.ProfileId);
            if (profile is null || profile.AdapterId != input.ExpectedAdapterId ||
                !config.Adapters.Any(adapter => adapter.Id == input.AdapterId && adapter.Kind == profile.Kind))
                return "assignment_refused";
            if (profile.AdapterId == input.AdapterId)
                return "assigned";

            if (Observe(config.Adapters.Single(adapter => adapter.Id == input.AdapterId), ReadWindowsAdapters()).Status
                != AdapterStatus.Present)
                return "assignment_refused";

            if (profile.Kind == AdapterKind.L2)
                ethernet.ValidateProfile(profile with { AdapterId = input.AdapterId }, scope);
            PruneSessions();
            var session = Reservations.SingleOrDefault(item => item.Target.ProfileId == profile.Id);
            if (session is not null)
            {
                if (!input.DisconnectBeforeApply || input.ExpectedSessionId != session.SessionId)
                    return "disconnect_required";
                await DisconnectAsync(session.Target, session.SessionId, stop);
            }

            journal.SelectAdapter(input.ProfileId, input.ExpectedAdapterId, input.AdapterId, input.Revision);
            return "assigned";
        }
        catch (Exception error) when (NativeError(error)) { return "assignment_refused"; }
        finally { gate.Release(); }
    }

    internal void CancelProfileOnCentralRevision() => SignalProfileCancellation(Volatile.Read(ref profileOverride));

    private static void SignalProfileCancellation(ProfileOverrideSession? session)
    {
        try { session?.Lifetime.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    private async Task<LocalOverrideGrant?> ReconcileProfileOverrideAsync(CancellationToken stop)
    {
        var grant = journal.ReadOverride(Clock()).Active;
        if (profileOverride is { } session && (grant?.Id != session.Grant.Id || session.Lifetime.IsCancellationRequested ||
            !sessions.Connected(session.Target, session.Grant.Id)))
        {
            SignalProfileCancellation(session);
            await sessions.DisconnectIfPresentAsync(session.Target, session.Grant.Id, stop);
            if (grant?.Id == session.Grant.Id)
            {
                _ = journal.CancelOverride(Clock());
                grant = null;
            }
            Volatile.Write(ref profileOverride, null);
            session.Lifetime.Dispose();
        }
        return grant;
    }

    private async Task WatchProfileDeadlineAsync(ProfileOverrideSession session, CancellationToken lifetime)
    {
        try
        {
            while (!lifetime.IsCancellationRequested)
            {
                var now = Clock();
                long ticks = Math.Min((session.Grant.ExpiresAt - now.UtcNow).Ticks, session.Grant.DeadlineTicks - now.ElapsedTicks);
                if (ticks <= 0)
                {
                    SignalProfileCancellation(session);
                    return;
                }
                await Task.Delay(TimeSpan.FromTicks(Math.Min(ticks, TimeSpan.TicksPerSecond)), lifetime);
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
    }

    internal async Task<ManagedOverrideReply> ConnectProfileOverrideAsync(ManagedOverrideVault vault, ManagedOverrideInput input,
        string windowsSid, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            L3ServiceLab.ValidateCurrentGuest(guestUuid);
            if (L3ActiveMaintenance.IsBlocked() || await ReconcileProfileOverrideAsync(stop) is not null)
                return new("unavailable");

            var state = journal.Read();
            var config = state.EffectiveApplied();
            if (config is null || config.Revision != input.Revision || state.Desired?.Revision != config.Revision ||
                state.Desired.OverridePolicy?.AllowedActions.Contains(OverrideAction.UseProvisionedProfile) != true)
                return new("unavailable");

            var profile = config.Profiles.SingleOrDefault(item => item.Id == input.ProfileId);
            if (profile is null || !owned.TryGetValue(input.AdapterId ?? profile.AdapterId, out var card) ||
                card.Adapter.Kind != profile.Kind ||
                Observe(card.Adapter, ReadWindowsAdapters()).Status != AdapterStatus.Present)
                return new("unavailable");

            PruneSessions();
            if (UsesAdapter(card.Adapter.Id) || Reservations.Any(session => session.Target.ProfileId == profile.Id))
                return new("unavailable");

            Guid? alternate = card.Adapter.Id != profile.AdapterId ? card.Adapter.Id : null;
            var target = new SessionTarget(card.Adapter.Id, card.Adapter.Generation, profile.Id);
            var requestedNetwork = input.Routes is not null || input.DnsServers is not null
                ? profile.Network with
                {
                    Routes = input.Routes is null ? profile.Network.Routes : [.. input.Routes],
                    DnsServers = input.DnsServers is null ? profile.Network.DnsServers : [.. input.DnsServers]
                } : null;
            var temporaryProfile = profile with { AdapterId = target.AdapterId, Network = requestedNetwork ?? profile.Network };
            ManagedWintunSessions.ValidateAccess(temporaryProfile, scope);
            TrafficMode? requestedMode = input.Mode switch
            {
                null => null,
                nameof(TrafficMode.AllowedNetworks) => TrafficMode.AllowedNetworks,
                nameof(TrafficMode.FullTunnel) => TrafficMode.FullTunnel,
                _ => throw new InvalidDataException("Mode de trafic temporaire inconnu.")
            };
            var attempt = journal.TryStartOverride(OverrideAction.UseProvisionedProfile, input.DurationSeconds, windowsSid,
                input.Reason, Clock(), policy => vault.Verify(policy, input.Secret), profile.Id, input.Revision, alternate, requestedNetwork, requestedMode);
            if (attempt.Grant is not { } grant)
                return new("denied", RetryAt: attempt.RetryAt);

            var temporary = new ProfileOverrideSession(grant, target, new CancellationTokenSource());
            Volatile.Write(ref profileOverride, temporary);
            try
            {
                if (journal.ReadOverride(Clock()).Active?.Id != grant.Id)
                {
                    SignalProfileCancellation(temporary);
                    return new("restore_pending");
                }
                _ = WatchProfileDeadlineAsync(temporary, temporary.Lifetime.Token);
                var temporaryConfig = config with
                {
                    Profiles = [.. config.Profiles.Select(item => item.Id == profile.Id ? temporaryProfile : item)]
                };
                await ConnectAsync(state, temporaryConfig, target, grant.Id, stop, temporary.Lifetime.Token, grant.Mode);
                if (temporary.Lifetime.IsCancellationRequested || journal.ReadOverride(Clock()).Active?.Id != grant.Id)
                {
                    SignalProfileCancellation(temporary);
                    return new("restore_pending");
                }
                return new("profile_connected", grant.ExpiresAt);
            }
            catch
            {
                if (journal.ReadOverride(Clock()).Active?.Id == grant.Id)
                    _ = journal.CancelOverride(Clock());
                SignalProfileCancellation(temporary);
                throw;
            }
        }
        catch (Exception error) when (NativeError(error) || error is OperationCanceledException && !stop.IsCancellationRequested)
        {
            return new("unavailable");
        }
        finally { gate.Release(); }
    }

    internal async Task<ManagedOverrideReply> SuspendAsync(ManagedOverrideVault vault, ManagedOverrideInput input,
        string windowsSid, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            L3ServiceLab.ValidateCurrentGuest(guestUuid);
            if (L3ActiveMaintenance.IsBlocked())
                return new("unavailable");
            var clock = Clock();
            _ = await ReconcileProfileOverrideAsync(stop);
            var attempt = journal.TryStartOverride(OverrideAction.SuspendConnection, input.DurationSeconds, windowsSid,
                input.Reason, clock, policy => vault.Verify(policy, input.Secret));
            if (attempt.Grant is not { } grant)
                return new("denied", RetryAt: attempt.RetryAt);
            if (!await DrainAllAsync(stop))
                return new("drain_pending", grant.ExpiresAt);
            return journal.ReadOverride(Clock()).Active?.Id == grant.Id
                ? new("suspended", grant.ExpiresAt) : new("restore_pending");
        }
        catch (Exception error) when (NativeError(error)) { return new("unavailable"); }
        finally { gate.Release(); }
    }

    internal async Task<ManagedOverrideReply> CancelOverrideAsync(CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            _ = journal.CancelOverride(Clock());
            CancelProfileOnCentralRevision();
            suppressedBootRevision = 0;
            nextBootAttempt = default;
            return new("restore_pending");
        }
        finally { gate.Release(); }
    }

    internal async Task<bool> DrainSessionsAsync(CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try { return await DrainAllAsync(stop); }
        finally { gate.Release(); }
    }

    internal async Task StopSessionsAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            var ethernetDrain = ethernet.DrainAsync(timeout.Token);
            await Task.WhenAll(sessions.StopAllAsync(), ethernetDrain);
            if (!await ethernetDrain)
                throw new InvalidOperationException("Nettoyage Ethernet non confirmé.");
        }
        catch (Exception error) when (NativeError(error) || error is OperationCanceledException)
        {
            audit("managed_shutdown_cleanup_unconfirmed");
            throw new InvalidOperationException("Nettoyage natif d'arrêt non confirmé.", error);
        }
    }

    public void Dispose()
    {
        var boot = Interlocked.Exchange(ref managedAlwaysOn, null);
        boot?.Cancel();
        boot?.Dispose();
        var temporary = Interlocked.Exchange(ref profileOverride, null);
        SignalProfileCancellation(temporary);
        temporary?.Lifetime.Dispose();
        foreach (var item in owned.Values.Where(item => !sessions.Uses(item.Adapter.Id)))
            item.Device.Dispose();
        owned.Clear();
        gate.Dispose();
    }
}
