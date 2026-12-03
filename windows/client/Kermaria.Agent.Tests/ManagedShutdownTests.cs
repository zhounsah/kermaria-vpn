using System.Collections;
using System.Reflection;
using Kermaria.Agent;
using Kermaria.ManagedAdapters;

internal static class ManagedShutdownTests
{
    // Populate the private lease ledger without opening an adapter, calling the
    // session engine or adding a production API that could adopt arbitrary state.
    internal static CancellationTokenSource Track(ManagedWintunSessions owner, Task run, ManagedSessionLease? fixtureLease = null)
    {
        var lease = fixtureLease ?? new ManagedSessionLease(Guid.NewGuid(),
            new SessionTarget(Guid.NewGuid(), 1, Guid.NewGuid()), TrafficMode.AllowedNetworks);
        var profile = new L3ActiveProfile("fixture", "fixture", "020000000001", "020000000002", "10.20.0.2", "10.20.0.1",
            1, 1, 1, "fixture", "198.18.10.2", "198.18.10.1", 443, "fixture.invalid", "org", "hub", new string('A', 64), new string('B', 64));
        var binding = new ManagedWintunBinding("fixture", "fixture", Guid.NewGuid(),
            new(AddressMode.Assigned, ["10.20.0.2/30"], [], []), TrafficMode.AllowedNetworks);
        var stop = new CancellationTokenSource();
        var type = typeof(ManagedWintunSessions);
        var observation = Activator.CreateInstance(type.GetNestedType("TransportObservation", BindingFlags.NonPublic)!, true)!;
        var entry = Activator.CreateInstance(type.GetNestedType("Active", BindingFlags.NonPublic)!,
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic, null,
            [lease, profile, binding, stop, Task.CompletedTask, run, observation], null)!;
        ((IDictionary)type.GetField("active", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(owner)!).Add(lease.Target.AdapterId, entry);
        return stop;
    }

    internal static async Task Run()
    {
        var uncertain = new ManagedWintunSessions((_, _) => false);
        using var first = Track(uncertain, Task.FromException(new IOException("fixture cleanup uncertain")));
        await Refused(uncertain.StopAllAsync);
        Check(uncertain.Reservations.Length == 1, "completed fault must not release uncertain OS ownership");

        bool clean = true;
        var confirmed = new ManagedWintunSessions((_, _) => clean);
        using var second = Track(confirmed, Task.FromException(new IOException("fixture transport fault, cleanup confirmed")));
        await confirmed.StopAllAsync();
        Check(confirmed.Reservations.IsEmpty, "verified native-cleanup observation permits release despite transport fault");

        var unknown = new ManagedWintunSessions((_, _) => throw new IOException("fixture OS observation unavailable"));
        using var third = Track(unknown, Task.CompletedTask);
        await Refused(unknown.StopAllAsync);
        Check(unknown.Reservations.Length == 1, "observation error retains ownership");

        using var release = new ManualResetEventSlim(false);
        var cancellation = new ManagedWintunSessions((_, _) => true, TimeSpan.FromMilliseconds(75));
        using var fourth = Track(cancellation, Task.CompletedTask);
        using var registration = fourth.Token.Register(() => release.Wait());
        try
        {
            await Refused(() => cancellation.StopAllAsync().WaitAsync(TimeSpan.FromSeconds(2)));
            Check(cancellation.Reservations.Length == 1 && fourth.IsCancellationRequested, "non-cooperative cancellation is bounded without losing ownership");
        }
        finally { release.Set(); }
        await CancellationDeadlineRegression();
        await CancellationOwnershipRegression();
        await ExternalLifetimeRegression();
        Console.WriteLine("PASS: shutdown ownership, confirmed cleanup, observation failure and non-cooperative cancellation (doubles; no OS/network mutation).");
    }

    private static async Task CancellationDeadlineRegression()
    {
        var stuck = new List<string>();
        foreach (bool targeted in new[] { false, true })
        {
            using var release = new ManualResetEventSlim(false);
            using var entered = new ManualResetEventSlim(false);
            var owner = new ManagedWintunSessions((_, _) => true, TimeSpan.FromMilliseconds(75));
            var lease = new ManagedSessionLease(Guid.NewGuid(), new(Guid.NewGuid(), 1, Guid.NewGuid()), TrafficMode.AllowedNetworks);
            using var token = Track(owner, Task.CompletedTask, lease);
            using var registration = token.Token.Register(() => { entered.Set(); release.Wait(); });
            using var deadline = new CancellationTokenSource(75);
            Task attempt = targeted ? owner.DisconnectAsync(lease.Target, lease.Id, CancellationToken.None) : owner.DrainAsync(deadline.Token);
            try
            {
                Check(entered.Wait(TimeSpan.FromSeconds(2)), "callback not entered");
                if (await Task.WhenAny(attempt, Task.Delay(350)) != attempt)
                    stuck.Add(targeted ? "DisconnectAsync" : "DrainAsync");
            }
            finally { release.Set(); }
            bool refused = false;
            try { await attempt.WaitAsync(TimeSpan.FromSeconds(2)); }
            catch (OperationCanceledException) { refused = true; }
            catch (InvalidOperationException) { refused = true; }
            catch (TimeoutException) { refused = true; }
            if (!refused) stuck.Add(targeted ? "DisconnectAsync accepted" : "DrainAsync accepted");
        }
        Check(stuck.Count == 0, "cancellation deadline ignored: " + string.Join(", ", stuck));
    }

    private static Task RecordedCancellation(ManagedWintunSessions owner)
    {
        var active = (IDictionary)typeof(ManagedWintunSessions).GetField("active", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(owner)!;
        var entry = active.Values.Cast<object>().Single();
        var state = entry.GetType().GetField("CancellationState", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(entry)!;
        return (Task)state.GetType().GetField("Completion", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(state)!;
    }

    private static async Task CancellationOwnershipRegression()
    {
        foreach (bool lateFault in new[] { false, true })
        {
            using var release = new ManualResetEventSlim(false);
            using var entered = new ManualResetEventSlim(false);
            bool clean = false;
            var owner = new ManagedWintunSessions((_, _) => clean, TimeSpan.FromMilliseconds(75));
            using var token = Track(owner, Task.CompletedTask);
            using var registration = token.Token.Register(() =>
            {
                entered.Set(); release.Wait();
                if (lateFault) throw new InvalidOperationException("fixture late callback failure");
            });
            using var deadline = new CancellationTokenSource(75);
            Task attempt = owner.DrainAsync(deadline.Token);
            try
            {
                Check(entered.Wait(TimeSpan.FromSeconds(2)), "ownership callback not entered");
                try { await attempt.WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("cancellation deadline accepted"); }
                catch (OperationCanceledException) { }
                Task cancellation = RecordedCancellation(owner);
                clean = true;
                owner.Prune();
                Check(owner.Reservations.Length == 1 && !cancellation.IsCompleted, "pending callback released reservation");
                using (var retry = new CancellationTokenSource(75))
                {
                    try { await owner.DrainAsync(retry.Token).WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("pending cancellation reused as complete"); }
                    catch (OperationCanceledException) { }
                }
                Check(ReferenceEquals(cancellation, RecordedCancellation(owner)) && owner.Reservations.Length == 1, "retry lost callback ownership");
                release.Set();
                try { await cancellation.WaitAsync(TimeSpan.FromSeconds(2)); if (lateFault) throw new Exception("late callback fault missing"); }
                catch (InvalidOperationException) when (lateFault) { }
                owner.Prune();
                if (lateFault)
                {
                    Check(owner.Reservations.Length == 1 && cancellation.IsFaulted, "faulting callback released reservation");
                    await Refused(() => owner.DrainAsync(CancellationToken.None));
                }
                else
                    Check(owner.Reservations.IsEmpty, "completed callback and verified cleanup did not release reservation");
            }
            finally { release.Set(); }
        }
        // A run fault arriving after the waiter timed out is observed and cannot
        // release ownership before the run itself finishes and cleanup is checked.
        var lateRun = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runOwner = new ManagedWintunSessions((_, _) => true, TimeSpan.FromMilliseconds(75));
        using var runStop = Track(runOwner, lateRun.Task);
        using (var runDeadline = new CancellationTokenSource(75))
        {
            try { await runOwner.DrainAsync(runDeadline.Token); throw new Exception("unfinished run accepted"); }
            catch (OperationCanceledException) { }
        }
        runOwner.Prune();
        Check(runOwner.Reservations.Length == 1, "unfinished run released reservation");
        lateRun.SetException(new IOException("fixture late run failure"));
        try { await lateRun.Task; } catch (IOException) { }
        runOwner.Prune();
        Check(runOwner.Reservations.IsEmpty, "finished run with confirmed cleanup was not released");
        // A completed callback alone is insufficient if OS cleanup is uncertain.
        bool verified = false;
        var pendingCleanup = new ManagedWintunSessions((_, _) => verified, TimeSpan.FromMilliseconds(75));
        using var source = Track(pendingCleanup, Task.CompletedTask);
        Check(!await pendingCleanup.DrainAsync(CancellationToken.None) && pendingCleanup.Reservations.Length == 1, "uncertain cleanup released reservation");
        verified = true;
        Check(await pendingCleanup.DrainAsync(CancellationToken.None) && pendingCleanup.Reservations.IsEmpty, "confirmed cleanup retained reservation");
    }

    private static async Task ExternalLifetimeRegression()
    {
        using var release = new ManualResetEventSlim(false);
        using var entered = new ManualResetEventSlim(false);
        using var lifetime = new CancellationTokenSource();
        bool clean = false;
        var owner = new ManagedWintunSessions((_, _) => clean, TimeSpan.FromMilliseconds(75));
        using var token = Track(owner, Task.CompletedTask);
        using var callback = token.Token.Register(() => { entered.Set(); release.Wait(); });
        var active = (IDictionary)typeof(ManagedWintunSessions).GetField("active", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(owner)!;
        var entry = active.Values.Cast<object>().Single();
        var state = entry.GetType().GetField("CancellationState", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(entry)!;
        var binding = (CancellationTokenRegistration)state.GetType().GetMethod("Bind", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(state, [lifetime.Token])!;
        entry.GetType().GetField("LifetimeRegistration", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(entry, binding);
        try
        {
            owner.Prune();
            Check(owner.Reservations.Length == 1, "unverified cleanup lost lifetime binding");
            lifetime.Cancel();
            clean = true;
            Check(entered.Wait(TimeSpan.FromSeconds(2)), "external lifetime did not signal session");
            var cancellation = RecordedCancellation(owner);
            owner.Prune();
            Check(owner.Reservations.Length == 1 && !cancellation.IsCompleted, "external cancellation released pending callback");
            using var deadline = new CancellationTokenSource(75);
            try { await owner.DrainAsync(deadline.Token); throw new Exception("external callback incorrectly drained"); }
            catch (OperationCanceledException) { }
            release.Set();
            await cancellation.WaitAsync(TimeSpan.FromSeconds(2));
            owner.Prune();
            Check(owner.Reservations.IsEmpty, "external callback finished but cleanup was not released");
            var afterRetirement = (Task)state.GetType().GetMethod("Cancel", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(state, null)!;
            await afterRetirement.WaitAsync(TimeSpan.FromSeconds(2));
        }
        finally { release.Set(); }
    }

    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Refused(Func<Task> action)
    {
        try { await action(); }
        catch (Exception e) when (e is InvalidOperationException or IOException or OperationCanceledException) { return; }
        throw new Exception("Expected uncertain shutdown refusal");
    }
}
