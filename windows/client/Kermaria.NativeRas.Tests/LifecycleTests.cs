using Kermaria.NativeVpn;
using Kermaria.NativeVpn.Ras;

// Doubles strictement locaux : aucune fonction Windows ou réseau n'est appelée.
internal static class LifecycleTests
{
    internal static async Task<(int Count, List<string> Failures)> RunAsync()
    {
        var failures = new List<string>();
        int count = 0;
        async Task Check(string name, Func<Task> test)
        {
            count++;
            try { await test(); }
            catch (Exception e) { failures.Add($"{name}: {e.GetType().Name} {e.Message}"); }
        }
        var config = new RasConfiguration
        {
            PhonebookPath = @"C:\lab\test.pbk", PhonebookSha256 = new string('A', 64), EntryName = "lab",
            EntryId = Guid.NewGuid(), CampaignId = Guid.NewGuid(), ServerName = "vpn.lab.example", Protocol = RasVpnProtocol.Ikev2,
            TrustedSids = ["S-1-5-18"], PollInterval = TimeSpan.FromMilliseconds(20),
            DialTimeout = TimeSpan.FromMilliseconds(200), TeardownTimeout = TimeSpan.FromMilliseconds(90)
        };
        NativeObservation Observation(RasConfiguration c, IRasDialDriver d, nint h) => new("ikev2", true, 4, "10.0.0.2", 0, 0, null, "test");
        async Task<INativeSession> Start(FakeDriver d, FakeLease lease, CancellationToken token = default) =>
            await WindowsRasEngine.StartCoreAsync(config, new FakeAuthorization(), d, lease, Observation, token);

        await Check("lifecycle connexion et fermeture", async () =>
        {
            var d = new FakeDriver(); var lease = new FakeLease();
            var session = await Start(d, lease);
            if (!(await session.ObserveAsync(default)).Negotiated || lease.Disposed) throw new Exception("observation");
            await session.DisposeAsync();
            if (!d.Released || !lease.Disposed || d.Hangups != 1) throw new Exception("fermeture");
        });
        await Check("échec natif avec handle ferme la référence", async () =>
        {
            var d = new FakeDriver { Result = new(633, 42) }; var lease = new FakeLease();
            try { await Start(d, lease); throw new Exception("accepté"); } catch (InvalidOperationException) { }
            if (d.Hangups != 1 || !d.Released || !lease.Disposed) throw new Exception("ressources");
        });
        await Check("erreur tardive entraîne fermeture", async () =>
        {
            var d = new FakeDriver { StatusError = 691 }; var lease = new FakeLease();
            try { await Start(d, lease); throw new Exception("accepté"); } catch (InvalidOperationException) { }
            if (d.Hangups != 1 || !d.Released || !lease.Disposed) throw new Exception("ressources");
        });
        await Check("fermeture ambiguë conserve ressources", async () =>
        {
            var d = new FakeDriver { RefuseTeardown = true }; var lease = new FakeLease();
            var session = await Start(d, lease);
            try { await session.DisposeAsync(); throw new Exception("accepté"); } catch (InvalidOperationException) { }
            if (d.Released || lease.Disposed) throw new Exception("libération prématurée");
        });
        await Check("annulation avant composition", async () =>
        {
            var d = new FakeDriver(); var lease = new FakeLease(); using var token = new CancellationTokenSource(); token.Cancel();
            try { await Start(d, lease, token.Token); throw new Exception("accepté"); } catch (OperationCanceledException) { }
            if (d.Started || !lease.Disposed) throw new Exception("ressources");
        });
        await Check("annulation pendant la négociation ferme le handle", async () =>
        {
            var d = new FakeDriver { DialState = 2 }; var lease = new FakeLease();
            using var token = new CancellationTokenSource(); token.CancelAfter(55);
            try { await Start(d, lease, token.Token); throw new Exception("accepté"); } catch (OperationCanceledException) { }
            if (d.Hangups != 1 || !d.Released || !lease.Disposed) throw new Exception("fermeture absente");
        });
        await Check("autorisation révoquée ferme le handle", async () =>
        {
            var d = new FakeDriver(); var lease = new FakeLease();
            try
            {
                await WindowsRasEngine.StartCoreAsync(config, new RevokedAuthorization(), d, lease, Observation, default);
                throw new Exception("accepté");
            }
            catch (UnauthorizedAccessException) { }
            if (d.Hangups != 1 || !d.Released || !lease.Disposed) throw new Exception("fermeture absente");
        });
        await Check("délai de démarrage conserve puis ferme le handle tardif", async () =>
        {
            var pending = new TaskCompletionSource<NativeDialResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var d = new FakeDriver { Pending = pending }; var lease = new FakeLease();
            try { await Start(d, lease); throw new Exception("accepté"); } catch (TimeoutException) { }
            if (lease.Disposed || d.Released) throw new Exception("libération prématurée");
            pending.SetResult(new NativeDialResult(0, 42));
            for (int i = 0; i < 100 && !lease.Disposed; i++) await Task.Delay(10);
            if (!lease.Disposed || !d.Released || d.Hangups != 1) throw new Exception("handle tardif non fermé");
        });
        await Check("observation négociée fausse ferme le handle", async () =>
        {
            var d = new FakeDriver(); var lease = new FakeLease();
            try
            {
                await WindowsRasEngine.StartCoreAsync(config, new FakeAuthorization(), d, lease,
                    (c, driver, handle) => new NativeObservation("ikev2", false, 0, null, 0, 0, null, "test"), default);
                throw new Exception("accepté");
            }
            catch (InvalidOperationException) { }
            if (!lease.Disposed || d.Hangups != 1) throw new Exception("handle non fermé");
        });
        await Check("observation lente conserve le handle jusqu'à sa fin", async () =>
        {
            var d = new FakeDriver(); var lease = new FakeLease();
            using var unblock = new ManualResetEventSlim(false);
            try
            {
                await WindowsRasEngine.StartCoreAsync(config, new FakeAuthorization(), d, lease,
                    (c, driver, handle) => { unblock.Wait(); return Observation(c, driver, handle); }, default);
                throw new Exception("accepté");
            }
            catch (TimeoutException) { }
            if (lease.Disposed || d.Hangups != 0) throw new Exception("fermeture prématurée");
            unblock.Set();
            for (int i = 0; i < 100 && !lease.Disposed; i++) await Task.Delay(10);
            if (!lease.Disposed || d.Hangups != 1) throw new Exception("nettoyage tardif absent");
        });
        return (count, failures);
    }

    private sealed class FakeAuthorization : INativeAuthorization { public void Check() { } }
    private sealed class RevokedAuthorization : INativeAuthorization
    {
        private int checks;
        public void Check() { if (++checks > 1) throw new UnauthorizedAccessException(); }
    }
    private sealed class FakeLease : IDisposable { public bool Disposed; public void Dispose() => Disposed = true; }
    private sealed class FakeDriver : IRasDialDriver
    {
        public bool Started, Released, RefuseTeardown;
        public int Hangups;
        public uint StatusError;
        public uint DialState = 0x2000;
        public NativeDialResult Result = new(0, 42);
        public TaskCompletionSource<NativeDialResult>? Pending;
        public Task<NativeDialResult> StartAsync(RasConfiguration _) { Started = true; return Pending?.Task ?? Task.FromResult(Result); }
        public NativeDialStatus Status(nint _) => Hangups > 0 && !RefuseTeardown ? new(6, 0, 0) : new(0, DialState, StatusError);
        public bool TryProjection(nint _, RasVpnProtocol __, out RasProjection result) { result = default; return false; }
        public uint HangUp(nint _) { Hangups++; return RefuseTeardown ? 5u : 0u; }
        public void ReleaseAfterConfirmedTeardown() => Released = true;
    }
}
