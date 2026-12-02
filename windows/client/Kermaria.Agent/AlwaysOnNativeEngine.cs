using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

internal static class AlwaysOnNativeBinding
{
    internal static void RequireForcedProfile(string? forcedProfileId, Guid profileId)
    {
        if (forcedProfileId is not null && !string.Equals(forcedProfileId, profileId.ToString("D"), StringComparison.OrdinalIgnoreCase))
            throw new ClientPolicyConflictException();
    }
    internal static void RequireMachineAssignment(AlwaysOnPolicy policy, DesiredConfiguration configuration, SessionTarget target)
    {
        // ManageAlwaysOn delegates editing to the local user. A centrally enforced
        // assignment remains valid when that editing permission is withheld.
        if (policy.Mode != "machine" || configuration.AlwaysOnProfileId != target.ProfileId)
            throw new UnauthorizedAccessException("Profil machine Always On non attribué.");
    }
}

internal sealed partial class ManagedWintunExecutor : IAlwaysOnNativeEngine
{
    // Written under the same gate as central operations and local IPC. Retain a
    // failed attempt until teardown is confirmed; never adopt another session.
    private readonly Dictionary<Guid, SessionTarget> alwaysOnOwned = [];

    private (MachineJournalState State, DesiredConfiguration Configuration, SessionTarget Target) AlwaysOnTarget(AlwaysOnPolicy policy, bool sessionMayExist = false)
    {
        ActiveConnectionPolicy runtime;
        try { runtime = ActiveConnectionPolicy.Load(); }
        catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
        { audit("policy_unavailable"); throw new ClientPolicyUnavailableException(error, sessionMayExist); }
        L3ServiceLab.ValidateCurrentGuest(guestUuid);
        var state = journal.Read();
        var config = ManagedLocalConnection.RequireConfiguration(state);
        var target = ManagedLocalConnection.Target(config, policy.ProfileId, null);
        AlwaysOnNativeBinding.RequireMachineAssignment(policy, config, target);
        AlwaysOnNativeBinding.RequireForcedProfile(runtime.EffectivePresentationPolicy.ForcedProfileId, target.ProfileId);
        if (L3ActiveMaintenance.IsBlocked() ||
            profileOverride is not null || journal.ReadOverride(Clock()).Active is not null)
            throw new UnauthorizedAccessException("Configuration Always On non autorisée.");
        var profile = config.Profiles.Single(p => p.Id == target.ProfileId);
        var access = ManagedWintunSessions.ValidateAccess(profile, scope);
        if (!Uri.TryCreate(policy.Endpoint, UriKind.Absolute, out var policyUri) ||
            !Uri.TryCreate(access.NetworkAccessEndpoint, UriKind.Absolute, out var networkUri) ||
            policyUri.Scheme != Uri.UriSchemeHttps || networkUri.Scheme != Uri.UriSchemeHttps ||
            !string.Equals(policyUri.IdnHost, networkUri.IdnHost, StringComparison.OrdinalIgnoreCase) ||
            policyUri.Port != networkUri.Port)
            throw new UnauthorizedAccessException("Origine de profil différente de la politique.");
        return (state, config, target);
    }

    public async Task ConnectOwnedAsync(AlwaysOnPolicy policy, Guid sessionId, CancellationToken stop)
    {
        await gate.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            var (state, config, target) = AlwaysOnTarget(policy);
            PruneSessions();
            if (alwaysOnOwned.Count != 0 || Reservations.Any(item => item.Target.AdapterId == target.AdapterId || item.Target.ProfileId == target.ProfileId))
                throw new InvalidOperationException("Ressource déjà réservée.");
            alwaysOnOwned.Add(sessionId, target);
            await ConnectAsync(state, config, target, sessionId, stop).ConfigureAwait(false);
            var (_, current, currentTarget) = AlwaysOnTarget(policy, sessionMayExist: true);
            if (current.Revision != config.Revision || currentTarget != target || !sessions.Connected(target, sessionId))
                throw new InvalidOperationException("Liaison ou session modifiée pendant la connexion.");
        }
        finally { gate.Release(); }
    }

    public async Task<AlwaysOnSession> ObserveOwnedAsync(AlwaysOnPolicy policy, Guid? sessionId, CancellationToken stop)
    {
        await gate.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            var (_, _, target) = AlwaysOnTarget(policy, sessionId is not null);
            PruneSessions();
            if (sessionId is null)
                return alwaysOnOwned.Count == 0 && !Reservations.Any(item => item.Target.AdapterId == target.AdapterId || item.Target.ProfileId == target.ProfileId)
                    ? AlwaysOnSession.Disconnected : AlwaysOnSession.Unknown;
            if (!alwaysOnOwned.TryGetValue(sessionId.Value, out var ownedTarget) || ownedTarget != target)
                return AlwaysOnSession.Unknown;
            var observed = sessions.Observe().SingleOrDefault(item => item.Id == sessionId && item.Target == target);
            return observed?.Phase switch
            {
                ManagedSessionPhase.Connecting => AlwaysOnSession.Connecting,
                ManagedSessionPhase.Connected => AlwaysOnSession.Connected,
                _ => AlwaysOnSession.Unknown
            };
        }
        finally { gate.Release(); }
    }

    public async Task DisconnectOwnedAsync(Guid sessionId, CancellationToken stop)
    {
        await gate.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (!alwaysOnOwned.TryGetValue(sessionId, out var target) ||
                !Reservations.Any(item => item.SessionId == sessionId && item.Target == target))
                throw new InvalidOperationException("Fermeture et propriété non confirmées.");
            await sessions.DisconnectAsync(target, sessionId, stop).ConfigureAwait(false);
            if (Reservations.Any(item => item.SessionId == sessionId || item.Target.AdapterId == target.AdapterId))
                throw new InvalidOperationException("Libération non confirmée.");
            alwaysOnOwned.Remove(sessionId);
        }
        finally { gate.Release(); }
    }
}
