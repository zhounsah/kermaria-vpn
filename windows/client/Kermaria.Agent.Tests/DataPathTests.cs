using System.Diagnostics;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NetworkAccess;

internal static class DataPathTests
{
    internal static void Run(bool benchmark)
    {
        var time = new Clock();
        long version = 0;
        int reads = 0;
        var cache = new RouteValidationCache(() => reads++, () => version, time);
        cache.Check();
        for (int i = 0; i < 100_000; i++) cache.Check();
        Require(reads == 1, "Lectures natives répétées sans changement de route");
        version++;
        cache.Check();
        Require(reads == 2, "Notification de changement ignorée");
        time.Advance(TimeSpan.FromMilliseconds(999)); cache.Check();
        Require(reads == 2, "Expiration prématurée du cache");
        time.Advance(TimeSpan.FromMilliseconds(1)); cache.Check();
        Require(reads == 3, "Borne monotone d'une seconde ignorée");
        cache.Check(force: true);
        Require(reads == 4, "Vérification forcée lors de la modification des routes ignorée");

        int attempts = 0;
        var racing = new RouteValidationCache(() => { attempts++; if (attempts == 1) version++; }, () => version, time);
        racing.Check();
        Require(attempts == 2, "Changement pendant la lecture non repris");
        attempts = 0;
        var unstable = new RouteValidationCache(() => { attempts++; version++; }, () => version, time);
        Deny(() => unstable.Check());
        Require(attempts == 3, "Table instable non bornée");
        Deny(() => unstable.Check());
        Require(attempts == 3, "Échec de routes non terminal");

        bool broken = true;
        var failed = new RouteValidationCache(() => { if (broken) throw new IOException("route absente"); }, () => 0, time);
        Deny(() => failed.Check()); broken = false;
        Deny(() => failed.Check());

        var now = DateTimeOffset.UtcNow;
        var grant = Grant(now);
        NetworkGrantVerifier.Validate(grant, now);
        NetworkGrantVerifier.CheckLifetime(grant, now);
        Deny(() => NetworkGrantVerifier.CheckLifetime(grant, now.AddTicks(-1)));
        Deny(() => NetworkGrantVerifier.CheckLifetime(grant, grant.ExpiresAt));
        Deny(() => NetworkGrantVerifier.CheckLifetime(grant with { ExpiresAt = now.AddMinutes(16) }, now));
        Console.WriteLine("PASS cache routes : 100000 contrôles, invalidation, borne monotone, courses, échec terminal ; expiration des droits inchangée (doubles).");
        if (benchmark) Benchmark(grant);
    }

    private static void Benchmark(NetworkGrant grant)
    {
        // Seulement des lectures de la table IPv4 et une inscription/désinscription
        // aux notifications ; aucun paquet envoyé, adaptateur créé ou route modifiée.
        using var changes = new WindowsRouteChangeSource();
        var api = new WindowsRouteApi();
        int rows = api.List().Length;
        int nativeReads = 0;
        var cache = new RouteValidationCache(() => { _ = api.List(); nativeReads++; }, () => changes.Generation);
        void Before()
        {
            NetworkGrantVerifier.Validate(grant, DateTimeOffset.UtcNow); _ = api.List();
            NetworkGrantVerifier.Validate(grant, DateTimeOffset.UtcNow); _ = api.List();
        }
        void After()
        {
            NetworkGrantVerifier.CheckLifetime(grant, DateTimeOffset.UtcNow); cache.Check();
            NetworkGrantVerifier.CheckLifetime(grant, DateTimeOffset.UtcNow); cache.Check();
        }
        for (int i = 0; i < 16; i++) { Before(); After(); }
        const int iterations = 1000;
        static object Measure(Action action, int iterations)
        {
            using var process = Process.GetCurrentProcess();
            long allocated = GC.GetAllocatedBytesForCurrentThread();
            var cpu = process.TotalProcessorTime;
            var timer = Stopwatch.StartNew();
            for (int i = 0; i < iterations; i++) action();
            timer.Stop(); process.Refresh();
            return new { iterations, elapsedMs = timer.Elapsed.TotalMilliseconds,
                cpuMs = (process.TotalProcessorTime - cpu).TotalMilliseconds,
                allocatedBytes = GC.GetAllocatedBytesForCurrentThread() - allocated };
        }
        var before = Measure(Before, iterations);
        nativeReads = 0;
        var after = Measure(After, iterations * 1000);
        Console.WriteLine(JsonSerializer.Serialize(new { mode = "READ_ONLY_NATIVE_ROUTE_MICROBENCHMARK_NO_VPN_TRAFFIC", rows, before, after, afterNativeReads = nativeReads }));
    }

    private static NetworkGrant Grant(DateTimeOffset now) => new("kermaria-vpn-network-grant-v1", "fixture", "client", new string('A',64), new string('B',64),
        1, 1, now, now.AddMinutes(10), "10.245.1.1", "10.245.1.2", "021300000001", "021300000002", "hub", 1, 2, 10, ["192.168.50.0/24"]);
    private static void Require(bool condition, string error) { if (!condition) throw new Exception(error); }
    private static void Deny(Action action)
    {
        try { action(); } catch (Exception error) when (error is IOException or InvalidDataException) { return; }
        throw new Exception("Opération non refusée");
    }
    private sealed class Clock : TimeProvider
    {
        private long timestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => timestamp;
        internal void Advance(TimeSpan elapsed) => timestamp += elapsed.Ticks;
    }
}
