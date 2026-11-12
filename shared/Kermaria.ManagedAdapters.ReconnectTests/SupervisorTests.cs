using System.Net.WebSockets;
using Kermaria.ManagedAdapters;

internal static class SupervisorTests
{
    internal static async Task RunAsync()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var events = new List<ManagedChannelEvent>();
        var delays = new List<int>();
        int calls = 0;
        var supervisor = new ManagedChannelSupervisor((established, token) =>
        {
            calls++;
            switch (calls)
            {
                case 1: throw new IOException("secret must not be audited");
                case 2: throw new WebSocketException();
                case 3: throw new OperationCanceledException();
                case 4: established(); throw new IOException("fixture");
                case 5: throw new OperationCanceledException();
                case 6: established(); return Task.CompletedTask;
                default: stop.Cancel(); token.ThrowIfCancellationRequested(); return Task.CompletedTask;
            }
        }, error => error is IOException or WebSocketException, events.Add,
        (delay, _) => { delays.Add((int)delay.TotalMilliseconds); return Task.CompletedTask; }, upper => upper - 1);
        await supervisor.RunAsync(stop.Token);
        Check(delays.SequenceEqual([1000, 2000, 4000, 1000, 2000, 1000]), "Exponential backoff or reset");
        Check(events.Where(e => e.State is "failed" or "disconnected").Select(e => e.Reason)
            .SequenceEqual(["io_error", "websocket_error", "internal_cancellation", "io_error", "internal_cancellation", "remote_close"]), "Reasons");
        Check(events.Where(e => e.State == "established").Select(e => e.Attempt).SequenceEqual([4L, 6L]), "Established attempts");
        Check(events.Where(e => e.State == "attempt").Select(e => e.Attempt).SequenceEqual(Enumerable.Range(1, 7).Select(i => (long)i)), "Attempt counts");
        Check(events.All(e => !e.ToString().Contains("secret", StringComparison.Ordinal)), "Secret in audit");
        Check(events.Last().State == "stopped" && events.Last().Reason == "caller_cancelled", "Caller cancellation audit");

        using var capStop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var capDelays = new List<int>();
        var cap = new ManagedChannelSupervisor((_, _) => throw new IOException(), _ => true, _ => { },
            (delay, _) => { capDelays.Add((int)delay.TotalMilliseconds); if (capDelays.Count == 10) capStop.Cancel(); return Task.CompletedTask; },
            upper => upper - 1);
        await cap.RunAsync(capStop.Token);
        Check(capDelays.SequenceEqual([1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000, 60000]), "Backoff cap");

        using var cancelDelay = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var waitingEvents = new List<ManagedChannelEvent>();
        var waiting = new ManagedChannelSupervisor((_, _) => throw new IOException(), _ => true, waitingEvents.Add,
            async (duration, token) => { Check(duration == TimeSpan.FromMilliseconds(500), "Lower jitter bound"); cancelDelay.Cancel(); await Task.Delay(Timeout.InfiniteTimeSpan, token); }, _ => 0);
        await waiting.RunAsync(cancelDelay.Token);
        Check(waitingEvents.Last().Reason == "caller_cancelled", "Cancellation during delay");
        Console.WriteLine("PASS: deterministic supervisor failures, establishment reset, capped jitter and cancellation (fake connector).");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
