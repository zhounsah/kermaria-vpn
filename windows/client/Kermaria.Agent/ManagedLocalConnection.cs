using Kermaria.ManagedAdapters;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal sealed record ManagedLocalView(string State, ClientConnectionProfile[] Profiles, string? Transport = null, DateTimeOffset? ConnectedAt = null);

// Reuses Connect/ProfileId and Disconnect. The ID is the centrally assigned profile UUID,
// never an access-profile name supplied by an unprivileged caller.
internal static class ManagedLocalConnection
{
    internal static DesiredConfiguration RequireConfiguration(MachineJournalState state)
    {
        var configuration = state.EffectiveApplied();
        if (configuration is null || configuration.Revision != state.Desired?.Revision ||
            !configuration.Permissions.UseVpn || !state.Desired.Permissions.UseVpn ||
            state.Operations.Any(item => item.Result.Status == OperationStatus.Pending))
            throw new UnauthorizedAccessException("Configuration centrale non appliquée ou utilisation VPN interdite.");
        return configuration;
    }

    internal static ClientConnectionProfile[] Profiles(MachineJournalState state, ClientConnectionProfile[] accessProfiles)
    {
        DesiredConfiguration configuration;
        try { configuration = RequireConfiguration(state); }
        catch (UnauthorizedAccessException) { return []; }
        return configuration.Profiles.Where(profile => profile.Kind == AdapterKind.L3)
            .Select(profile => (profile, access: accessProfiles.SingleOrDefault(access =>
                access.Id == profile.AccessProfileId && access.Protocol == VpnProtocols.Kermaria &&
                access.Organization == configuration.Scope.OrganizationId)))
            .Where(item => item.access is not null)
            .Select(item => item.access! with { Id = item.profile.Id.ToString("D"), Name = item.profile.Name })
            .ToArray();
    }

    internal static SessionTarget Target(DesiredConfiguration configuration, string? profileId, string? protocol)
    {
        if (protocol is not null && protocol != VpnProtocols.Kermaria ||
            !Guid.TryParseExact(profileId, "D", out var id))
            throw new UnauthorizedAccessException("Profil administré ou protocole invalide.");
        var profile = configuration.Profiles.SingleOrDefault(profile => profile.Id == id);
        if (profile is null || profile.Kind != AdapterKind.L3)
            throw new UnauthorizedAccessException("Profil non attribué au poste.");
        var adapter = configuration.Adapters.Single(adapter => adapter.Id == profile.AdapterId);
        return new(adapter.Id, adapter.Generation, profile.Id);
    }

    internal static string State(IEnumerable<ManagedSessionObservation> observations)
    {
        var phases = observations.Select(item => item.Phase).ToArray();
        if (phases.Contains(ManagedSessionPhase.Stopping)) return "Disconnecting";
        if (phases.Contains(ManagedSessionPhase.Connecting)) return "Connecting";
        if (phases.Contains(ManagedSessionPhase.Connected)) return "Connected";
        return phases.Length == 0 ? "Idle" : "Faulted";
    }
}

internal sealed partial class ManagedWintunExecutor
{
    private sealed record LocalIntent(long Revision, SessionTarget Target, DateTimeOffset RetryAt, int Failures);
    private readonly Dictionary<Guid, LocalIntent> localIntents = [];

    internal async Task<ManagedLocalView> LocalViewAsync(CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try { return LocalView(); }
        finally { gate.Release(); }
    }

    private ManagedLocalView LocalView()
    {
        var profiles = ManagedLocalConnection.Profiles(journal.Read(), ClientConnectionProfiles.Load());
        var observations = sessions.Observe().Concat(ethernet.ObserveSessions()).ToArray();
        var state = ManagedLocalConnection.State(observations);
        var connected = observations.Where(item => item.Phase == ManagedSessionPhase.Connected).ToArray();
        var connectedAt = state == "Connected" && connected.Length == 1
            ? sessions.ConnectedAt(connected[0].Id) ?? ethernet.ConnectedAt(connected[0].Id) : null;
        return new(state, profiles, sessions.Transport, connectedAt);
    }

    internal async Task<string> LocalCommandAsync(string operation, string? profileId, string? protocol, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            L3ServiceLab.ValidateCurrentGuest(guestUuid);
            if (operation == "Disconnect")
            {
                if (profileOverride is not null || journal.Read().Applied?.AlwaysOnProfileId is not null)
                    return "conflict"; // An enforced connection requires the existing audited override workflow.
                localIntents.Clear();
                return await DrainAllAsync(stop) ? "accepted" : "conflict";
            }
            var state = journal.Read();
            var configuration = ManagedLocalConnection.RequireConfiguration(state);
            var target = ManagedLocalConnection.Target(configuration, profileId, protocol);
            if (L3ActiveMaintenance.IsBlocked() || journal.ReadOverride(Clock()).Active is not null)
                return "conflict";
            if (!ManagedLocalConnection.Profiles(state, ClientConnectionProfiles.Load()).Any(profile => profile.Id == profileId))
                return "conflict";
            if (Reservations.Any(item => item.Target == target)) return "accepted";
            await ConnectAsync(state, configuration, target, Guid.NewGuid(), stop);
            localIntents[target.ProfileId] = new(configuration.Revision, target, default, 0);
            return "accepted";
        }
        catch (Exception error) when (NativeError(error) || error is UnauthorizedAccessException)
        {
            audit($"local_connection_refused:{operation}:{error.GetType().Name}");
            return "conflict";
        }
        finally { gate.Release(); }
    }

    // Called under the same gate as central reconciliation. A changed central revision
    // cancels user intent; a manual disconnect cannot be undone by this loop.
    private async Task RestoreLocalConnectionsAsync(MachineJournalState state, CancellationToken stop)
    {
        string? forcedProfile;
        try { forcedProfile = ActiveConnectionPolicy.Load().EffectivePresentationPolicy.ForcedProfileId; }
        catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
        { audit("policy_unavailable"); return; }
        foreach (var (id, intent) in localIntents.ToArray())
        {
            if (forcedProfile is not null && forcedProfile != id.ToString("D"))
            { localIntents.Remove(id); continue; }
            var configuration = state.EffectiveApplied();
            if (configuration is null || configuration.Revision != intent.Revision ||
                state.Desired?.Revision != intent.Revision || !configuration.Permissions.UseVpn ||
                !configuration.Profiles.Any(profile => profile.Id == id && profile.AdapterId == intent.Target.AdapterId))
            { localIntents.Remove(id); continue; }
            if (UsesAdapter(intent.Target.AdapterId) || DateTimeOffset.UtcNow < intent.RetryAt) continue;
            try
            {
                await ConnectAsync(state, configuration, intent.Target, Guid.NewGuid(), stop);
                localIntents[id] = intent with { Failures = 0, RetryAt = default };
                audit("local_connection_reconnected");
            }
            catch (Exception error) when (IsRecoveryFailure(error, stop))
            {
                if (!ActiveConnectionPolicy.Retryable(error)) localIntents.Remove(id);
                else localIntents[id] = intent with { Failures = Math.Min(5, intent.Failures + 1),
                    RetryAt = DateTimeOffset.UtcNow + ActiveConnectionPolicy.RetryDelay(intent.Failures) };
                audit($"local_reconnect_unavailable:{error.GetType().Name}");
            }
        }
    }
}
