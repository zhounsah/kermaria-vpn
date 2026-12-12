using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Security.Authentication;
using Kermaria.Agent;

internal static class WintunStopLifecycleTests
{
    private sealed class UncertainRouteApi : IWindowsRouteApi
    {
        internal readonly List<NativeIpv4Route> Routes = [];
        internal int Deletes, Creates, SuccessfulCreates;
        internal Exception? NextListFailure;
        internal ManualResetEventSlim? CleanupEntered, ReleaseCleanup;
        public NativeIpv4Route[] List()
        {
            if (NextListFailure is { } failure) { NextListFailure = null; throw failure; }
            if (CleanupEntered is not null)
            {
                CleanupEntered.Set();
                if (!ReleaseCleanup!.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("cleanup fixture timed out");
            }
            return Routes.ToArray();
        }
        public void Create(NativeIpv4Route route)
        {
            Routes.Add(route);
            if (++Creates <= SuccessfulCreates) return;
            throw new Win32Exception(5010); // A concurrent route may have appeared.
        }
        public void Delete(NativeIpv4Route route) { Deletes++; Routes.Remove(route); }
    }

    private static void RepeatUncertainRouteCleanup()
    {
        var api = new UncertainRouteApi();
        var owner = new BetaNetworkRoutes(17, IPAddress.Parse("10.77.1.1"), [], api);
        try { owner.Apply(["10.77.2.3/32"]); throw new InvalidOperationException("creation should fail"); }
        catch (Win32Exception) { }
        for (int attempt = 0; attempt < 2; attempt++)
        {
            bool failed = false;
            try { owner.Dispose(); }
            catch (AggregateException error) { failed = !PasswordReconnectIntent.IsTransient(error); }
            if (!failed) throw new InvalidOperationException("Repeated cleanup falsely confirmed an uncertain route");
        }
        if (api.Deletes != 0 || api.Routes.Count != 1)
            throw new InvalidOperationException("Uncertain route must remain untouched");
        Console.WriteLine("PASS uncertain route cleanup remains failed on repeated disposal (double)");
    }

    private static void UnexpectedObservationFailureStillDrainsOwnedRoutes()
    {
        var api = new UncertainRouteApi { SuccessfulCreates = 1 };
        var owner = new BetaNetworkRoutes(17, IPAddress.Parse("10.77.1.1"), [], api);
        try { owner.Apply(["10.77.2.2/32", "10.77.2.3/32"]); throw new InvalidOperationException("creation should fail"); }
        catch (Win32Exception) { }
        var observationError = new InvalidOperationException("fixture observation failure");
        api.NextListFailure = observationError;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try { owner.Dispose(); throw new Exception("failed observation was forgotten"); }
            catch (AggregateException error) when (error.InnerExceptions.Contains(observationError)) { }
        }
        if (api.Deletes != 1 || api.Routes.Count != 1 ||
            api.Routes[0].Destination != BitConverter.ToUInt32(IPAddress.Parse("10.77.2.3").GetAddressBytes()))
            throw new InvalidOperationException("Confirmed owned route was not drained or uncertain route was removed");
        Console.WriteLine("PASS observation failure remains terminal while confirmed routes are drained (double)");
    }

    private static async Task ConcurrentUncertainRouteCleanup()
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var api = new UncertainRouteApi();
        var owner = new BetaNetworkRoutes(17, IPAddress.Parse("10.77.1.1"), [], api);
        try { owner.Apply(["10.77.2.3/32"]); throw new InvalidOperationException("creation should fail"); }
        catch (Win32Exception) { }
        api.CleanupEntered = entered; api.ReleaseCleanup = release;
        static bool DisposeFailed(BetaNetworkRoutes routes)
        {
            try { routes.Dispose(); return false; }
            catch (AggregateException error) { return !PasswordReconnectIntent.IsTransient(error); }
        }
        Task<bool> first = Task.Run(() => DisposeFailed(owner));
        if (!entered.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("cleanup did not start");
        var secondStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<bool> second = Task.Run(() => { secondStarted.TrySetResult(); return DisposeFailed(owner); });
        try
        {
            await secondStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Task.Delay(100);
            if (second.IsCompleted) throw new InvalidOperationException("Concurrent cleanup returned before the owner finished");
        }
        finally { release.Set(); }
        if (!await first.WaitAsync(TimeSpan.FromSeconds(5)) || !await second.WaitAsync(TimeSpan.FromSeconds(5)) ||
            api.Deletes != 0 || api.Routes.Count != 1)
            throw new InvalidOperationException("Concurrent callers must both see uncertain cleanup");
        Console.WriteLine("PASS concurrent route cleanup waits and preserves the failure (double)");
    }

    private static async Task PhysicalLossDuringDrain()
    {
        foreach (bool failCleanup in new[] { false, true })
        {
            int physicalLost = 0;
            var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var cleanupEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var cleanupRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var sessionStop = new CancellationTokenSource();
            async Task OwnedSession()
            {
                try { running.TrySetResult(); await Task.Delay(Timeout.Infinite, sessionStop.Token); }
                finally
                {
                    cleanupEntered.TrySetResult();
                    await cleanupRelease.Task;
                    if (failCleanup) throw new IOException("fixture cleanup uncertain");
                }
            }
            bool Unavailable() => Volatile.Read(ref physicalLost) != 0;
            Task lifetime = PasswordReconnectEthernetLifetime.RunAsync(
                () => PasswordReconnectEthernetLifetime.RunWithPhysicalWatchAsync(OwnedSession, sessionStop, Unavailable, TimeSpan.FromMilliseconds(10)),
                () => ValueTask.CompletedTask, () => ValueTask.CompletedTask, Unavailable, CancellationToken.None);
            await running.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Interlocked.Exchange(ref physicalLost, 1);
            await cleanupEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (lifetime.IsCompleted) throw new InvalidOperationException("Physical loss returned before cleanup drained");
            cleanupRelease.TrySetResult();
            Exception? result = null;
            try { await lifetime.WaitAsync(TimeSpan.FromSeconds(5)); }
            catch (Exception error) { result = error; }
            if (result is null || PasswordReconnectIntent.IsTransient(result) == failCleanup)
                throw new InvalidOperationException("Physical loss retried despite uncertain cleanup, or safe loss was lost", result);
        }
        Console.WriteLine("PASS physical loss drains owned work and retries only after confirmed cleanup (doubles)");
    }

    private static async Task PreserveSessionCauseAcrossRepeatedCleanup()
    {
        var api = new UncertainRouteApi();
        var owner = new BetaNetworkRoutes(17, IPAddress.Parse("10.77.1.1"), [], api);
        try { owner.Apply(["10.77.2.3/32"]); throw new InvalidOperationException("creation should fail"); }
        catch (Win32Exception) { }
        var refusal = new AuthenticationException("fixture refusal");
        try
        {
            await WintunDevice.RunWithCleanupAsync(
                () => WintunDevice.RunWithCleanupAsync(() => Task.FromException(refusal),
                    () => { owner.Dispose(); return ValueTask.CompletedTask; }),
                () => { owner.Dispose(); return ValueTask.CompletedTask; });
            throw new InvalidOperationException("repeated failed cleanup accepted");
        }
        catch (AggregateException error)
        {
            var causes = error.Flatten().InnerExceptions;
            if (!causes.Contains(refusal) || !causes.Any(item => item is InvalidDataException) ||
                PasswordReconnectIntent.IsTransient(error))
                throw new InvalidOperationException("session refusal or route cleanup failure was lost", error);
        }
        Console.WriteLine("PASS repeated route cleanup retains the original session refusal (double)");
    }

    internal static async Task Run()
    {
        RepeatUncertainRouteCleanup();
        UnexpectedObservationFailureStillDrainsOwnedRoutes();
        await ConcurrentUncertainRouteCleanup();
        await PhysicalLossDuringDrain();
        await PreserveSessionCauseAcrossRepeatedCleanup();
        foreach (bool transportLoss in new[] { false, true })
        {
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var routeCleanup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseCleanup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var linkLost = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var events = new ConcurrentQueue<string>();
            int attempts = 0;
            var controller = new L3ControllerLab(async (signal, stop) =>
            {
                Interlocked.Increment(ref attempts);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop);
                using var registration = linked.Token.Register(() => linkLost.TrySetCanceled(linked.Token));
                Task pending = Task.Delay(Timeout.Infinite, linked.Token);
                Task Supervise() => L3ActiveSession.SuperviseAsync([pending, linkLost.Task], linked,
                    () => { events.Enqueue("ready"); signal(true); ready.TrySetResult(); },
                    () => { events.Enqueue("stopped"); signal(false); });
                await WintunDevice.RunWithCleanupAsync(
                    () => WintunDevice.RunWithCleanupAsync(
                        () => WintunDevice.RunWithCleanupAsync(Supervise, () => { events.Enqueue("channel"); return ValueTask.CompletedTask; }),
                        async () => { events.Enqueue("routes"); routeCleanup.TrySetResult(); await releaseCleanup.Task; }),
                    () => { events.Enqueue("address"); return ValueTask.CompletedTask; });
            }, _ => { });

            controller.Execute("Connect", true);
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (controller.Status != L3ControlState.Connected) throw new InvalidOperationException("session not ready");
            if (transportLoss) linkLost.TrySetException(new IOException("fixture transport loss"));
            else controller.Execute("Disconnect", true);
            await routeCleanup.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (controller.Status != L3ControlState.Disconnecting)
                throw new InvalidOperationException("session became idle before cleanup finished");
            try { controller.Execute("Connect", true); throw new Exception("reconnect during cleanup accepted"); }
            catch (InvalidOperationException) { }
            releaseCleanup.TrySetResult();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var expected = transportLoss ? L3ControlState.Faulted : L3ControlState.Idle;
            while (controller.Status != expected) await Task.Delay(10, timeout.Token);
            if (attempts != 1 || !events.SequenceEqual(["ready", "stopped", "channel", "routes", "address"]))
                throw new InvalidOperationException("unexpected stop or resource cleanup order");
            await controller.StopAsync();
        }
        Console.WriteLine("PASS Wintun stop and transport loss: no reconnect during cleanup, channel then routes then address (doubles)");
    }
}
