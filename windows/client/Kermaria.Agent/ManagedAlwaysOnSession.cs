using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

// Ownership belongs to the automatic startup, not to every session using its profile.
internal sealed class ManagedAlwaysOnSession : IDisposable
{
    private readonly CancellationTokenSource lifetime = new();
    private readonly MachineProfile profile;

    internal ManagedAlwaysOnSession(ActiveAdapterSession session, MachineProfile profile)
    {
        Session = session;
        this.profile = profile;
        Token = lifetime.Token;
    }

    internal ActiveAdapterSession Session { get; }
    internal CancellationToken Token { get; }

    internal bool Matches(SessionTarget target, Guid id) => Session.SessionId == id && Session.Target == target;

    internal void CheckAssignment(MachineJournalState state, string? forcedProfileId = null)
    {
        var desired = state.Desired;
        // Local selections are valid for their applied revision only. A newly
        // accepted revision uses the central assignment while apply is pending.
        if (desired is not null && desired.Revision == state.Applied?.Revision)
            desired = state.EffectiveApplied();
        var target = Session.Target;
        var current = desired?.Profiles.SingleOrDefault(item => item.Id == target.ProfileId);
        if (forcedProfileId is not null && !string.Equals(forcedProfileId, target.ProfileId.ToString("D"), StringComparison.OrdinalIgnoreCase) ||
            desired?.AlwaysOnProfileId != target.ProfileId || current is null ||
            !AdapterReconciliation.SameConnection(profile, current) ||
            !desired.Adapters.Any(adapter => adapter.Id == target.AdapterId && adapter.Generation == target.AdapterGeneration && adapter.Kind == current.Kind))
            Cancel();
    }

    internal void Cancel()
    {
        if (Token.IsCancellationRequested) return;
        try
        {
            // The channel must acknowledge the revision without waiting on a
            // native cancellation callback. The executor still verifies teardown.
            _ = lifetime.CancelAsync().ContinueWith(task => _ = task.Exception, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
        catch (ObjectDisposedException) { /* The executor released this exact session. */ }
    }

    public void Dispose() => lifetime.Dispose();
}

internal sealed partial class ManagedWintunExecutor
{
    internal void OnCentralConfigurationChanged()
    {
        CancelProfileOnCentralRevision();
        var boot = Volatile.Read(ref managedAlwaysOn);
        if (boot is null) return;
        try { boot.CheckAssignment(journal.Read()); }
        catch (Exception error) when (NativeError(error))
        {
            boot.Cancel();
            throw;
        }
    }

    private async Task<bool> ConnectManagedAlwaysOnAsync(MachineJournalState state, DesiredConfiguration configuration,
        MachineProfile profile, SessionTarget target, CancellationToken stop)
    {
        var boot = new ManagedAlwaysOnSession(new(target, Guid.NewGuid()), profile);
        Volatile.Write(ref managedAlwaysOn, boot);
        try
        {
            ActiveConnectionPolicy runtime;
            try { runtime = ActiveConnectionPolicy.Load(); }
            catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
            { throw new ClientPolicyUnavailableException(error); }
            AlwaysOnNativeBinding.RequireForcedProfile(runtime.EffectivePresentationPolicy.ForcedProfileId, target.ProfileId);
            // Cover a configuration received after RestoreAsync took its snapshot
            // but before the ownership was visible to the channel callback.
            var current = journal.Read();
            if (current.Desired?.Revision != configuration.Revision || current.Applied?.Revision != configuration.Revision)
                return false;
            boot.CheckAssignment(current);
            try { await ConnectAsync(state, configuration, target, boot.Session.SessionId, stop); }
            catch (OperationCanceledException) when (!stop.IsCancellationRequested && boot.Token.IsCancellationRequested) { }
            await ReconcileManagedAlwaysOnAsync(journal.Read(), stop);
            return !boot.Token.IsCancellationRequested &&
                (sessions.Connected(target, boot.Session.SessionId) || ethernet.Connected(target, boot.Session.SessionId));
        }
        finally
        {
            if (!OwnsManagedAlwaysOnReservation(boot)) ReleaseManagedAlwaysOn(boot);
        }
    }

    private async Task ReconcileManagedAlwaysOnAsync(MachineJournalState state, CancellationToken stop)
    {
        if (managedAlwaysOn is not { } boot) return;
        try { boot.CheckAssignment(state, ActiveConnectionPolicy.Load().EffectivePresentationPolicy.ForcedProfileId); }
        catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
        { audit("policy_unavailable"); return; }
        if (!boot.Token.IsCancellationRequested) PruneSessions();
        if (boot.Token.IsCancellationRequested && OwnsManagedAlwaysOnReservation(boot))
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                await DisconnectAsync(boot.Session.Target, boot.Session.SessionId, deadline.Token);
                if (OwnsManagedAlwaysOnReservation(boot))
                    throw new InvalidOperationException("Réservation Always On toujours détenue.");
            }
            catch (Exception error) when (IsRecoveryFailure(error, stop))
            {
                audit("always_on_cleanup_unconfirmed");
                throw new InvalidOperationException("Nettoyage de la session Always On non confirmé.", error);
            }
        }
        if (OwnsManagedAlwaysOnReservation(boot)) return;
        if (boot.Token.IsCancellationRequested) audit("always_on_assignment_withdrawn");
        ReleaseManagedAlwaysOn(boot);
    }

    private bool OwnsManagedAlwaysOnReservation(ManagedAlwaysOnSession boot) =>
        Reservations.Any(session => boot.Matches(session.Target, session.SessionId));

    private void ReleaseManagedAlwaysOn(ManagedAlwaysOnSession boot)
    {
        if (ReferenceEquals(managedAlwaysOn, boot))
        {
            Volatile.Write(ref managedAlwaysOn, null);
            boot.Dispose();
        }
    }
}
