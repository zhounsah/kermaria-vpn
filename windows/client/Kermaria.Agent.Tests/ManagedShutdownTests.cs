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
        Console.WriteLine("PASS: shutdown ownership, confirmed cleanup, observation failure and non-cooperative cancellation (doubles; no OS/network mutation).");
    }

    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Refused(Func<Task> action)
    {
        try { await action(); }
        catch (Exception e) when (e is InvalidOperationException or IOException or OperationCanceledException) { return; }
        throw new Exception("Expected uncertain shutdown refusal");
    }
}
