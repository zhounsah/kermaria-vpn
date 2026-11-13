using Kermaria.Agent;

internal static class ReconnectBackoffSprint122Tests
{
    internal static void Run()
    {
        var retry = new ReconnectBackoff(1000, 4000, n => n - 1);
        Check(retry.Next(ReconnectFailure.Offline) == TimeSpan.FromSeconds(1));
        Check(retry.Next(ReconnectFailure.TransportUnavailable) == TimeSpan.FromSeconds(2));
        Check(retry.Next(ReconnectFailure.Offline) == TimeSpan.FromSeconds(4));
        for (int i = 0; i < 100; i++) Check(retry.Next(ReconnectFailure.Offline) == TimeSpan.FromSeconds(4));
        Check(retry.Next(ReconnectFailure.IdentityRejected) is null);
        Check(new ReconnectBackoff().Next(ReconnectFailure.PolicyRejected) is null);
        Check(new ReconnectBackoff().Next(ReconnectFailure.CleanupUnconfirmed) is null);
        Check(new ReconnectBackoff().Next((ReconnectFailure)999) is null);
        Check(retry.Next(ReconnectFailure.Offline) is null);
        retry.ResetAfterVerifiedConnected();
        Check(retry.Next(ReconnectFailure.Offline) is null);
        retry = new ReconnectBackoff(1000, 4000, n => n - 1);
        Check(retry.Next(ReconnectFailure.Offline) == TimeSpan.FromSeconds(1));
        Check(retry.Next(ReconnectFailure.Offline) == TimeSpan.FromSeconds(2));
        retry.ResetAfterVerifiedConnected();
        Check(retry.Next(ReconnectFailure.Offline) == TimeSpan.FromSeconds(1));
        var minimum = new ReconnectBackoff(1000, 4000, _ => 0);
        Check(minimum.Next(ReconnectFailure.Offline) == TimeSpan.FromMilliseconds(500));
        Throws(() => new ReconnectBackoff(0, 1000));
        Throws(() => new ReconnectBackoff(1000, 999));
        Throws(() => new ReconnectBackoff(1000, 3600001));
        Throws(() => new ReconnectBackoff(1000, 4000, n => n).Next(ReconnectFailure.Offline));
        Console.WriteLine("Sprint 12.2 : temporisation et refus automatiques OK");
    }
    private static void Check(bool value) { if (!value) throw new Exception("Backoff 12.2 incorrect"); }
    private static void Throws(Action action)
    {
        try { action(); } catch (ArgumentOutOfRangeException) { return; } catch (InvalidOperationException) { return; }
        throw new Exception("Échec attendu absent");
    }
}

