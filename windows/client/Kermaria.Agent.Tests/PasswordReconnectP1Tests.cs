using System.Security.Authentication;
using Kermaria.Agent;

internal static class PasswordReconnectP1Tests
{
    private sealed class Journal(TapDhcpJournal? value) : ITapDhcpJournal
    {
        internal TapDhcpJournal? Value = value;
        public TapDhcpJournal? Read() => Value;
        public void Save(TapDhcpJournal value) => throw new NotSupportedException();
        public void Clear() => Value = null;
        public void Dispose() { }
    }
    private sealed class Backend(TapDhcpSnapshot value) : ITapDhcpBackend
    {
        internal TapDhcpSnapshot Current = value;
        internal Action? OnCapture;
        public TapDhcpSnapshot Capture(TapWindows6Binding binding, int index) { OnCapture?.Invoke(); return Current; }
        public uint Release(TapWindows6Binding binding, int index, TapDhcpSnapshot expected, CancellationToken stop) =>
            throw new InvalidOperationException("DHCP release must not run before media");
    }
    internal static async Task Run()
    {
        using var lifetime = new CancellationTokenSource();
        var watch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task watchCancellation = ActiveEthernetSession.CancelOnWatchTermination(watch.Task, lifetime);
        var preparationStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task Preparation() { preparationStarted.TrySetResult(); await Task.Delay(Timeout.Infinite, lifetime.Token); }
        bool media = false, ready = false;
        async Task Activate()
        {
            await ActiveEthernetSession.AwaitTapPreparationAsync(watch.Task, Preparation(), lifetime);
            ActiveEthernetSession.RequireTapWatch(watch.Task, lifetime.Token);
            media = true; ready = true;
        }
        var attempt = Activate(); await preparationStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        watch.TrySetException(new AuthenticationException("fixture revoked"));
        try { await attempt.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("revocation accepted"); }
        catch (AuthenticationException) { }
        await watchCancellation;
        if (media || ready || !lifetime.IsCancellationRequested) throw new InvalidOperationException("Revoked watch allowed TAP activation");
        using (var drainLifetime = new CancellationTokenSource())
        {
            var revocation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var slowPreparation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task guarded = ActiveEthernetSession.AwaitTapPreparationAsync(revocation.Task, slowPreparation.Task, drainLifetime);
            revocation.TrySetException(new AuthenticationException("revoked during write"));
            await Task.Delay(50);
            if (guarded.IsCompleted) throw new InvalidOperationException("preparation was not drained after revocation");
            slowPreparation.TrySetResult();
            try { await guarded.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("revoked preparation succeeded"); }
            catch (AuthenticationException) { }
        }
        using var preflightToken = new CancellationTokenSource();
        var pendingWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            ActiveEthernetSession.RequireTapWatch(pendingWatch.Task, preflightToken.Token,
                () => throw new UnauthorizedAccessException("forced profile changed"));
            throw new InvalidOperationException("automatic policy check ignored");
        }
        catch (UnauthorizedAccessException) { }
        var baseline = new TapDhcpSnapshot(Guid.NewGuid(), "020000000001", 1, true, false, "", 0, "", "0.0.0.0", "", 0, 0, [], []);
        var pending = new TapDhcpJournal(Guid.NewGuid(), new string('A', 32), new(baseline.InterfaceId, @"ROOT\TAP0901\0001", baseline.Mac), 1, 1, "prepared", baseline, null);
        ActiveEthernetSession.RequireEmptyTapJournal(new Journal(null));
        try { ActiveEthernetSession.RequireEmptyTapJournal(new Journal(pending)); throw new InvalidOperationException("unresolved TAP journal accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_previous_journal_unresolved") { }
        bool dialled = false;
        try
        {
            _ = await ActiveEthernetSession.ConnectAfterTapJournalCheckAsync(new Journal(pending), () => { dialled = true; return Task.FromResult(1); });
            throw new InvalidOperationException("pending TAP journal allowed admission");
        }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_previous_journal_unresolved") { }
        if (dialled) throw new InvalidOperationException("TAP connection started before journal guard");
        var preJournal = new Journal(pending); var backend = new Backend(baseline); byte[] session = Enumerable.Repeat((byte)0xaa, 16).ToArray();
        await ActiveEthernetSession.AbortTapPreparationAsync(preJournal, backend, pending.Binding, 1, session);
        if (preJournal.Value is not null) throw new InvalidOperationException("never-activated prepared journal was not cleared");
        preJournal.Value = pending; backend.Current = baseline with { MediaUp = true };
        try { await ActiveEthernetSession.AbortTapPreparationAsync(preJournal, backend, pending.Binding, 1, session); throw new InvalidOperationException("diverged baseline accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_preparation_changed") { }
        if (preJournal.Value is null) throw new InvalidOperationException("diverged journal cleared");
        backend.Current = baseline; preJournal.Value = pending;
        backend.OnCapture = () => preJournal.Value = pending with { Generation = Guid.NewGuid() };
        try { await ActiveEthernetSession.AbortTapPreparationAsync(preJournal, backend, pending.Binding, 1, session); throw new InvalidOperationException("changed journal accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_preparation_changed") { }

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool stopped = false;
        var controller = new L3ControllerLab(async (signal, token) =>
        {
            entered.TrySetResult();
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { stopped = true; signal(true); }
        }, _ => { });
        controller.Execute("Connect", true); await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        if (!L3ActiveControlPipe.StopAutomaticIfDisallowed(true, "selected", new ClientPresentationPolicy(ForcedProfileId: "other"), controller))
            throw new InvalidOperationException("forced profile change ignored");
        await controller.StopAsync();
        if (!stopped || controller.Status == L3ControlState.Connected) throw new InvalidOperationException("automatic attempt survived policy change");
        try { L3ActiveControlPipe.RequireAutomaticProfile("selected", new ClientPresentationPolicy(ForcedProfileId: "other")); throw new InvalidOperationException("forced profile accepted"); }
        catch (UnauthorizedAccessException) { }

        bool physicalDown = true;
        try
        {
            await PasswordReconnectEthernetLifetime.RunAsync(() => Task.FromException(new PasswordReconnectTransportClosedException()),
                () => { physicalDown = false; return ValueTask.CompletedTask; }, () => ValueTask.CompletedTask,
                () => physicalDown, CancellationToken.None);
            throw new InvalidOperationException("physical loss during cleanup was forgotten");
        }
        catch (PasswordReconnectPhysicalNetworkLostException) { }
        bool ranOnLostLink = false;
        using (var missingBindingStop = new CancellationTokenSource())
        {
            try
            {
                await PasswordReconnectEthernetLifetime.RunAsync(
                    () => PasswordReconnectEthernetLifetime.RunWithPhysicalWatchAsync(
                        () => { ranOnLostLink = true; return Task.CompletedTask; }, missingBindingStop, () => true, TimeSpan.FromMilliseconds(10)),
                    () => ValueTask.CompletedTask, () => ValueTask.CompletedTask, () => true, CancellationToken.None);
                throw new InvalidOperationException("missing binding not reported");
            }
            catch (PasswordReconnectPhysicalNetworkLostException) { }
            if (ranOnLostLink) throw new InvalidOperationException("data session started on absent binding");
        }
        bool linkLost = false;
        var cleanupEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finishCleanup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var observedDuringCleanup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool IsLost()
        {
            if (linkLost) observedDuringCleanup.TrySetResult();
            return linkLost;
        }
        async Task FailingTransportWithCleanup()
        {
            try { throw new PasswordReconnectTransportClosedException(); }
            finally { cleanupEntered.TrySetResult(); await finishCleanup.Task; }
        }
        using var sessionStop = new CancellationTokenSource();
        var duringCleanup = PasswordReconnectEthernetLifetime.RunAsync(
            () => PasswordReconnectEthernetLifetime.RunWithPhysicalWatchAsync(FailingTransportWithCleanup, sessionStop,
                IsLost, TimeSpan.FromMilliseconds(10)), () => ValueTask.CompletedTask, () => ValueTask.CompletedTask,
            IsLost, CancellationToken.None);
        await cleanupEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        linkLost = true;
        await observedDuringCleanup.Task.WaitAsync(TimeSpan.FromSeconds(5));
        linkLost = false; finishCleanup.TrySetResult();
        try { await duringCleanup.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("transient physical loss during L3 cleanup forgotten"); }
        catch (PasswordReconnectPhysicalNetworkLostException) { }
        if (PasswordReconnectIntent.OnlyObservedTransportLoss(new AggregateException(new PasswordReconnectTransportClosedException(), new AuthenticationException())))
            throw new InvalidOperationException("concurrent security error classified as network loss");
        bool inspected = false;
        PasswordReconnectIntent.RequireExplicitRetryBinding(false, false, () => { inspected = true; return false; });
        PasswordReconnectIntent.RequireExplicitRetryBinding(true, true, () => { inspected = true; return false; });
        if (inspected) throw new InvalidOperationException("explicit-binding guard applied to wrong mode");
        try { PasswordReconnectIntent.RequireExplicitRetryBinding(true, false, () => false); throw new InvalidOperationException("missing explicit binding accepted"); }
        catch (PasswordReconnectExplicitBindingUnavailableException error) when (PasswordReconnectIntent.IsTransient(error)) { }
        PasswordReconnectIntent.RequireExplicitRetryBinding(true, false, () => true);
        try { PasswordReconnectIntent.RequireExplicitRetryBinding(true, false, () => throw new UnauthorizedAccessException()); throw new InvalidOperationException("binding security failure accepted"); }
        catch (UnauthorizedAccessException error) when (!PasswordReconnectIntent.IsTransient(error)) { }

        using var l3Cancellation = new CancellationTokenSource();
        var physical = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var denied = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var l3Ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var l3 = L3ActiveSession.SuperviseAsync([physical.Task, denied.Task], l3Cancellation,
            () => l3Ready.TrySetResult(), () => denied.TrySetException(new AuthenticationException("concurrent revocation")));
        await l3Ready.Task.WaitAsync(TimeSpan.FromSeconds(5));
        physical.TrySetException(new PasswordReconnectPhysicalLossObservedException());
        try { await l3.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("L3 concurrent refusal lost"); }
        catch (AggregateException error) when (error.Flatten().InnerExceptions.Any(item => item is AuthenticationException) &&
            error.Flatten().InnerExceptions.Any(item => item is PasswordReconnectPhysicalLossObservedException)) { }
        Console.WriteLine("PASS P1 revoked watch during preparation, unresolved journal gate and forced-profile cancellation (fixtures)");
    }
}
