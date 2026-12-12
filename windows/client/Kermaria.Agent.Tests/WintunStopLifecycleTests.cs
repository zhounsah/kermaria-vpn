using System.Collections.Concurrent;
using Kermaria.Agent;

internal static class WintunStopLifecycleTests
{
    internal static async Task Run()
    {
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
