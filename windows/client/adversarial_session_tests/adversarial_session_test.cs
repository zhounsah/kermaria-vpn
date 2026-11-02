using System.IO;
using System.Net;
using Kermaria.Agent;

// User-mode fakes simulate an exclusive device claim and a blocked connection.
// This test does not contact a driver, Windows SCM, QUIC peer or production.
internal static class Program
{
    private static readonly byte[] ExpectedId = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly byte[] ExpectedMac = [2, 0, 0, 0, 0, 1];
    private static int activeClaim, opened, closed;
    private static readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private static readonly ManualResetEventSlim CapsEntered = new(), ReleaseCaps = new();
    private static bool blockCaps;
    private sealed class Control : ISessionControlLab
    {
        private bool claim;
        internal Control() => Interlocked.Increment(ref opened);
        public void VerifyCapabilities()
        {
            if (!blockCaps) return;
            CapsEntered.Set();
            if (!ReleaseCaps.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("contrôle fictif bloqué");
        }
        public DriverIdentityLab QueryIdentity(ulong luid) => new(luid, 8, ExpectedId, ExpectedMac);
        public DriverIdentityLab BindIdentity(ulong luid)
        {
            if (Interlocked.CompareExchange(ref activeClaim, 1, 0) != 0) throw new IOException("instance déjà réservée");
            claim = true; return new(luid, 8, ExpectedId, ExpectedMac);
        }
        public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl) =>
            throw new InvalidOperationException("fake admission must remain blocked");
        public void RevokeLease(SessionLeaseProtocolLab proposal) =>
            throw new InvalidOperationException("fake admission must remain blocked");
        public void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl) =>
            throw new InvalidOperationException("fake admission must remain blocked");
        public void Dispose()
        {
            if (claim) Interlocked.Exchange(ref activeClaim, 0);
            Interlocked.Increment(ref closed);
        }
    }
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static QuicTransportOptionsLab Options() => new(new(IPAddress.Loopback, 0), new(IPAddress.Loopback, 443),
        "localhost", null!, null!, new("unused", "org-a", "hub-a", "unused", 1));
    private static async Task<IAsyncDisposable> HoldConnection(QuicTransportOptionsLab options, CancellationToken token)
    {
        Check(options.Binding.Instance == Convert.ToHexString(ExpectedId) && options.Binding.Generation == 8,
            "liaison non issue de l'identité vérifiée");
        Entered.TrySetResult();
        await Task.Delay(Timeout.InfiniteTimeSpan, token);
        throw new Exception("connexion fictive non annulée");
    }
    private static async Task Main()
    {
        byte[] callerId = (byte[])ExpectedId.Clone(), callerMac = (byte[])ExpectedMac.Clone();
        var profile = new AuthorizedSessionProfileLab(42, callerId, callerMac, "org-a", "hub-a");
        Array.Clear(callerId); Array.Clear(callerMac); // profile must own immutable copies
        using var stop = new CancellationTokenSource();
        Task<SessionResultLab> first = SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => new Control(), HoldConnection, stop.Token);
        await Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var contenders = Enumerable.Range(0, 7).Select(_ => SessionOrchestratorLab.RunCoreAsync(
            profile, Options(), () => new Control(), HoldConnection, CancellationToken.None)).ToArray();
        foreach (var contender in contenders)
        {
            try { await contender; throw new Exception("association concurrente acceptée"); }
            catch (InvalidOperationException) { }
        }
        Check(activeClaim == 1 && opened == 1 && closed == 0, "durée de vie pendant admission bloquée");
        stop.Cancel();
        try { await first; throw new Exception("annulation ignorée"); }
        catch (OperationCanceledException) { }
        Check(activeClaim == 0 && opened == closed, "arrêt sans libération");
        // A synchronous IOCTL is not cancelled mid-call. Stop must take effect
        // after it returns, before BIND or connection; disposal is then required.
        blockCaps = true;
        using var blockedStop = new CancellationTokenSource();
        Task<SessionResultLab> blocked = Task.Run(() => SessionOrchestratorLab.RunCoreAsync(
            profile, Options(), () => new Control(), HoldConnection, blockedStop.Token));
        Check(CapsEntered.Wait(TimeSpan.FromSeconds(5)), "contrôle bloqué non atteint");
        blockedStop.Cancel();
        Check(opened == closed + 1 && !blocked.IsCompleted, "contrôle libéré avant la fin de son appel");
        ReleaseCaps.Set();
        try { await blocked; throw new Exception("arrêt ignoré après contrôle"); }
        catch (OperationCanceledException) { }
        Check(activeClaim == 0 && opened == closed, "contrôle bloqué non libéré après annulation");
        Console.WriteLine("LAB_ONLY: exclusivité et arrêt concurrent de session simulés ; aucun état connecté");
    }
}
