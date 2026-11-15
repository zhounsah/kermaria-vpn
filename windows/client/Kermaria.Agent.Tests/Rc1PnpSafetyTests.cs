using System.Net;
using Kermaria.Agent;

internal static class Rc1PnpSafetyTests
{
    private const string Sid = "S-1-5-21-1-2-3-1001";
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static PilotRequest Request(string operation, Guid? session = null) =>
        new(1, "", Guid.NewGuid(), operation, "A", Guid.NewGuid(), session);

    private static async Task WaitState(PilotControllerLab controller, string expected)
    {
        for (int i = 0; i < 200; i++)
        {
            if (controller.ManagedState == expected) return;
            await Task.Delay(10);
        }
        throw new Exception($"État attendu {expected}, obtenu {controller.ManagedState}");
    }

    internal static async Task RunAsync()
    {
        var identity = new AuthorizedSessionProfileLab(1, Enumerable.Repeat((byte)1, 16).ToArray(),
            [2, 0, 0, 0, 0, 1], "org", "hub", 1, 1);
        var settings = new LabServiceSettings(identity, new IPEndPoint(IPAddress.Loopback, 0),
            new IPEndPoint(IPAddress.Loopback, 443), "server", new byte[32], new byte[32], ActiveTrialEnabled: true);
        var profile = new PilotProfile("A", "A", new HashSet<string> { Sid }, settings);

        // Failure without any terminal cleanup signal must fail closed even
        // when the user did not request cancellation.
        var failed = new PilotControllerLab([profile], _ => { },
            (_, _, _) => Task.FromException(new IOException("failure without cleanup")), _ => "ready");
        Check(failed.Handle(Sid, Request("connect")).result == "accepted", "start refused");
        await WaitState(failed, "Quarantine");
        Check(failed.Handle(Sid, Request("connect")).result == "denied", "missing cleanup allowed retry");

        // Explicit Win32 5 is represented by the real orchestrator's failure
        // report; neither that report nor a later acknowledgement clears it.
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int runs = 0;
        async Task Denied(LabServiceSettings _, Action<string> report, CancellationToken token)
        {
            Interlocked.Increment(ref runs); started.TrySetResult();
            await release.Task;
            report("early_revoke_failure error_kind=win32 native_code=5");
            report("final_revoke_acknowledged");
            throw new IOException("KVX1 denied");
        }
        var denied = new PilotControllerLab([profile], _ => { }, Denied, _ => "ready");
        Check(denied.Handle("S-1-5-21-1-2-3-1002", Request("connect")).result == "denied", "unauthorized connect");
        var first = denied.Handle(Sid, Request("connect"));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Check(denied.Handle("S-1-5-21-1-2-3-1002", Request("disconnect", first.sessionId)).result == "denied", "unauthorized stop");
        Check(denied.Handle(Sid, Request("disconnect", Guid.NewGuid())).result == "conflict", "stale stop accepted");
        release.SetResult();
        await WaitState(denied, "Quarantine");
        Check(denied.Handle(Sid, Request("connect")).result == "denied" && runs == 1, "denial retried");

        // Stop waits for cleanup and cannot be followed by a reconnect.
        var stoppedStart = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var drain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task StopRun(LabServiceSettings _, Action<string> report, CancellationToken token)
        {
            stoppedStart.SetResult();
            try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
            await drain.Task;
            report("final_revoke_acknowledged");
        }
        var stopped = new PilotControllerLab([profile], _ => { }, StopRun, _ => "ready");
        var active = stopped.Handle(Sid, Request("connect"));
        await stoppedStart.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Check(stopped.Handle(Sid, Request("disconnect", active.sessionId)).result == "accepted", "stop refused");
        Check(stopped.Handle(Sid, Request("connect")).result == "conflict", "connect before drain");
        var stop = stopped.StopAsync();
        Check(!stop.IsCompleted, "stop did not wait for drain");
        drain.SetResult(); await stop;
        Check(stopped.Handle(Sid, Request("connect")).result == "denied", "connect after service stop");
        Console.WriteLine("PASS RC1: absence de preuve, refus KVX1, autorisation et ordre d'arrêt (doubles).");
    }
}
