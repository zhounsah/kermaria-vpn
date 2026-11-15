using System.ComponentModel;
using System.Net;
using System.Security.Authentication;
using Kermaria.Agent;

internal static class Rc1PnpRecoveryTests
{
    private const string Sid = "S-1-5-21-1-2-3-1001";
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static PilotRequest Request(string op, Guid? session = null) => new(1, "", Guid.NewGuid(), op, "A", Guid.NewGuid(), session);
    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    private static async Task Until(Func<bool> predicate)
    {
        for (int i = 0; i < 500; i++) { if (predicate()) return; await Task.Delay(10); }
        throw new Exception("Délai du test de reprise dépassé");
    }

    internal static async Task RunAsync()
    {
        var identity = new AuthorizedSessionProfileLab(1, Enumerable.Repeat((byte)1, 16).ToArray(),
            [2, 0, 0, 0, 0, 1], "org", "hub", 1, 1);
        var settings = new LabServiceSettings(identity, new IPEndPoint(IPAddress.Loopback, 0),
            new IPEndPoint(IPAddress.Loopback, 443), "server", new byte[32], new byte[32], ActiveTrialEnabled: true);
        var profile = new PilotProfile("A", "A", new HashSet<string> { Sid }, settings);
        AcceptedSessionLab Proof() => new(new FrameBridgeBinding(Convert.ToHexString(identity.InstanceId), "org", "hub",
            Guid.NewGuid().ToString("N"), 1), 1, (ulong)DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds());

        // PnP can become healthy before cleanup finishes: no second run may
        // start until the first run, including its delayed resources, returns.
        {
            int healthy = 1, runs = 0, readinessChecks = 0;
            var firstStarted = Signal(); var cancelled = Signal(); var drain = Signal(); var secondStarted = Signal();
            PilotControllerLab? controller = null;
            async Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                int n = Interlocked.Increment(ref runs);
                if (n == 1) { controller!.ObserveAccepted(settings, Proof()); firstStarted.SetResult(); }
                else { secondStarted.SetResult(); controller!.ObserveAccepted(settings, Proof()); }
                try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
                if (n == 1) { cancelled.SetResult(); await drain.Task; }
                report("final_revoke_acknowledged");
            }
            controller = new([profile], _ => { }, Run, _ => { Interlocked.Increment(ref readinessChecks); return "ready"; },
                pnpHealthy: _ => Volatile.Read(ref healthy) != 0, recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(10), recoveryLimit: 30);
            var initial = controller.Handle(Sid, Request("connect"));
            await firstStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Check(controller.ManagedState == "Connected", "first admission missing");
            Volatile.Write(ref healthy, 0);
            await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 1);
            await Task.Delay(100);
            Check(runs == 1 && !secondStarted.Task.IsCompleted, "reconnected before resources drained");
            drain.SetResult();
            await secondStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Until(() => controller.ManagedState == "Connected");
            var next = controller.Handle(Sid, Request("status"));
            Check(next.sessionId != initial.sessionId && next.sessionId is not null && runs == 2 && readinessChecks >= 2,
                "new session or readiness check missing");
            Check(controller.Handle(Sid, Request("disconnect", initial.sessionId)).result == "conflict", "old session stopped new session");
            Check(controller.Handle(Sid, Request("disconnect", next.sessionId)).result == "accepted", "new session stop failed");
            await Until(() => controller.ManagedState == "Disconnected");
            await controller.StopAsync();
        }

        // Capture a brief PnP loss at the data-path failure even if the
        // adapter returns before cleanup finishes and before the next poll.
        {
            int healthy = 1, runs = 0;
            var started = Signal(); var fail = Signal(); var seen = Signal(); var drain = Signal(); var resumed = Signal();
            PilotControllerLab? controller = null;
            async Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                int n = Interlocked.Increment(ref runs);
                controller!.ObserveAccepted(settings, Proof());
                if (n == 1)
                {
                    started.SetResult(); await fail.Task;
                    report("session_path_failed error_type=IOException session=test generation=1");
                    seen.SetResult(); await drain.Task;
                    report("final_revoke_acknowledged"); throw new IOException("device gone", new Win32Exception(5));
                }
                resumed.SetResult();
                try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
                report("final_revoke_acknowledged");
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => Volatile.Read(ref healthy) != 0,
                recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(200), recoveryLimit: 5);
            controller.Handle(Sid, Request("connect")); await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 0); fail.SetResult(); await seen.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 1); drain.SetResult(); await resumed.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Check(runs == 2, "brief PnP loss was missed");
            await controller.StopAsync();
        }

        // Win32 5 on the datapath is never a recovery trigger by itself.
        {
            int runs = 0;
            PilotControllerLab? controller = null;
            Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                Interlocked.Increment(ref runs); controller!.ObserveAccepted(settings, Proof());
                report("session_path_failed error_type=IOException session=test generation=1");
                report("final_revoke_acknowledged");
                return Task.FromException(new IOException("denied", new Win32Exception(5)));
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => true,
                recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(10), recoveryLimit: 2);
            controller.Handle(Sid, Request("connect")); await Until(() => controller.ManagedState == "Error");
            await Task.Delay(60); Check(runs == 1, "datapath denial without PnP loss retried");
            await controller.StopAsync();
        }

        // Even rapid alternating PnP loss/return is bounded by the configured
        // number of re-admissions, independently of session duration.
        {
            int healthy = 1, runs = 0;
            PilotControllerLab? controller = null;
            Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                Interlocked.Increment(ref runs); controller!.ObserveAccepted(settings, Proof());
                Volatile.Write(ref healthy, 0);
                report("session_path_failed error_type=IOException session=test generation=1");
                Volatile.Write(ref healthy, 1);
                report("final_revoke_acknowledged");
                return Task.FromException(new IOException("device gone", new Win32Exception(5)));
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => Volatile.Read(ref healthy) != 0,
                recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(10), recoveryLimit: 2);
            controller.Handle(Sid, Request("connect")); await Until(() => controller.ManagedState == "Error");
            await Task.Delay(60); Check(runs == 3, "re-admission budget not enforced");
            await controller.StopAsync();
        }

        // A failed KVX1 wins over a healthy adapter and cannot be retried.
        {
            int healthy = 1, runs = 0;
            var started = Signal();
            PilotControllerLab? controller = null;
            async Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                Interlocked.Increment(ref runs); controller!.ObserveAccepted(settings, Proof()); started.SetResult();
                try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
                report("final_revoke_unconfirmed error_kind=win32 native_code=5");
                throw new IOException("denied", new Win32Exception(5));
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => Volatile.Read(ref healthy) != 0,
                recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(10), recoveryLimit: 10);
            controller.Handle(Sid, Request("connect")); await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 0); await Until(() => controller.ManagedState == "Quarantine");
            Volatile.Write(ref healthy, 1); await Task.Delay(100);
            Check(runs == 1 && controller.Handle(Sid, Request("connect")).result == "denied", "KVX1 denied allowed recovery");
        }

        // Explicit user stop during recovery cancels the wait, even if PnP
        // returns just afterwards. A separate case exhausts the retry budget.
        foreach (bool userStop in new[] { true, false })
        {
            int healthy = 1, runs = 0;
            var started = Signal(); var drained = Signal();
            PilotControllerLab? controller = null;
            async Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                Interlocked.Increment(ref runs); controller!.ObserveAccepted(settings, Proof()); started.SetResult();
                try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
                report("final_revoke_acknowledged"); drained.SetResult();
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => Volatile.Read(ref healthy) != 0,
                recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(30), recoveryLimit: 8);
            var initial = controller.Handle(Sid, Request("connect")); await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 0); await drained.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Until(() => controller.ManagedState == "Connecting");
            if (userStop)
            {
                Check(controller.Handle(Sid, Request("disconnect", initial.sessionId)).result == "accepted", "stop during recovery refused");
                Volatile.Write(ref healthy, 1); await Until(() => controller.ManagedState == "Disconnected");
            }
            else await Until(() => controller.ManagedState == "Error");
            await Task.Delay(100); Check(runs == 1, "retry after stop or exhaustion");
            await controller.StopAsync();
        }

        // An authentication failure on re-admission must not start a third run,
        // even when the adapter also disappears again.
        {
            int healthy = 1, runs = 0;
            var started = Signal(); var drained = Signal();
            PilotControllerLab? controller = null;
            async Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                int n = Interlocked.Increment(ref runs);
                if (n == 2) { Volatile.Write(ref healthy, 0); report("session_cleanup_no_lease"); throw new AuthenticationException("refused"); }
                controller!.ObserveAccepted(settings, Proof()); started.SetResult();
                try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
                report("final_revoke_acknowledged"); drained.SetResult();
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => Volatile.Read(ref healthy) != 0,
                recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(15), recoveryLimit: 20);
            controller.Handle(Sid, Request("connect")); await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 0); await drained.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 1); await Until(() => controller.ManagedState == "Error");
            await Task.Delay(100); Check(runs == 2, "authentication failure retried");
            await controller.StopAsync();
        }
        // A profile/right changed while waiting, or an absent verifier, must
        // prevent a second run even after the device becomes healthy again.
        foreach (bool hasVerifier in new[] { true, false })
        {
            int healthy = 1, authorized = 1, runs = 0;
            var started = Signal(); var drained = Signal();
            PilotControllerLab? controller = null;
            async Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                Interlocked.Increment(ref runs); controller!.ObserveAccepted(settings, Proof()); started.SetResult();
                try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
                report("final_revoke_acknowledged"); drained.SetResult();
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => Volatile.Read(ref healthy) != 0,
                recoveryAuthorization: hasVerifier ? _ => Volatile.Read(ref authorized) != 0 : null,
                recoveryInterval: TimeSpan.FromMilliseconds(50), recoveryLimit: 20);
            controller.Handle(Sid, Request("connect")); await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 0); await drained.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref authorized, 0); Volatile.Write(ref healthy, 1);
            await Until(() => controller.ManagedState == "Error");
            Check(runs == 1, "stale or unverified profile re-admitted during recovery");
            await controller.StopAsync();
        }

        // Manifest can change after the recovery callback and before RunChecked.
        // The actual pre-open guard emits no-lease, so reload remains possible.
        {
            int healthy = 1, runs = 0;
            var started = Signal(); var drained = Signal();
            PilotControllerLab? controller = null;
            async Task Run(LabServiceSettings _, Action<string> report, CancellationToken token)
            {
                if (Interlocked.Increment(ref runs) == 2)
                    PilotProfileSnapshotGuard.BeforeOpeningSession(() => false, report);
                controller!.ObserveAccepted(settings, Proof()); started.SetResult();
                try { await Task.Delay(Timeout.Infinite, token); } catch (OperationCanceledException) { }
                report("final_revoke_acknowledged"); drained.SetResult();
            }
            controller = new([profile], _ => { }, Run, _ => "ready", pnpHealthy: _ => Volatile.Read(ref healthy) != 0,
                recoveryAuthorization: _ => true, recoveryInterval: TimeSpan.FromMilliseconds(30), recoveryLimit: 20);
            controller.Handle(Sid, Request("connect")); await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 0); await drained.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref healthy, 1); await Until(() => controller.ManagedState == "Error");
            await Until(() => controller.ManagedCleanupConfirmed);
            Check(runs == 2 && controller.ReplaceProfiles([]), "pre-open refusal quarantined a resource-free attempt");
            await controller.StopAsync();
        }

        Console.WriteLine("PASS RC1: reprise PnP bornée, nouvelle session, drainage, arrêt et refus d'autorisation (doubles).");
    }
}
