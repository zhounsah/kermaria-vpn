using System.Diagnostics;
using System.Text;
using Kermaria.Configuration;

internal static class HaAuthorityTests
{
    private const HaExclusiveRole Config = HaExclusiveRole.Configuration;
    private const HaExclusiveRole Vip = HaExclusiveRole.IngressVip;
    private static readonly HaRoleTopology TopologyA = new("test-cluster", 42, "node-a", "node-b", "node-a", "node-b");
    private static readonly HaRoleTopology TopologyB = TopologyA with { LocalNode = "node-b", PeerNode = "node-a" };

    private static HaRoleAuthority Node(string folder, HaRoleTopology topology) => new(folder, topology, machineOwned: false);

    internal static async Task RunAsync(string root)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var stop = timeout.Token;
        root = Path.GetFullPath(root);
        var fixture = Path.Combine(root, "ha-authority-" + Guid.NewGuid().ToString("N"));
        var folderA = Path.Combine(fixture, "a");
        var folderB = Path.Combine(fixture, "b");
        StorageSecurity.EnsurePrivateDirectory(root);
        StorageSecurity.EnsurePrivateDirectory(fixture);
        StorageSecurity.EnsurePrivateDirectory(folderA);
        StorageSecurity.EnsurePrivateDirectory(folderB);
        var a = Node(folderA, TopologyA);
        var b = Node(folderB, TopologyB);
        Check(!Directory.EnumerateFiles(folderA).Any(), "construction has zero default authority");
        Refuse(() => a.Read(Config));
        foreach (var role in new[] { Config, Vip })
        {
            a.Initialize(role);
            b.Initialize(role);
        }
        Refuse(() => a.Initialize(Config));
        var epochOnePath = Path.Combine(folderA, "ha-v1-configuration.journal");
        var savedOldPrefix = File.ReadAllBytes(epochOnePath);
        var storeA = new ConfigurationStore(Path.Combine(folderA, "settings"));
        var storeB = new ConfigurationStore(Path.Combine(folderB, "settings"));
        var approved = ProductConfiguration.Empty with
        {
            Organizations = [new("fixture-org", "Explicit test organization")]
        };
        Task<HaRoleExclusion?> Ask(HaRoleAuthority peer, HaRoleChallenge request, bool excluded = true) =>
            Task.FromResult<HaRoleExclusion?>(peer.ProveExclusion(request, () => excluded));

        await RefuseAsync(() => a.AcquireAsync(Config, (_, _) => Task.FromResult<HaRoleExclusion?>(null), stop));
        using var vip = await b.AcquireAsync(Vip, (request, _) => Ask(a, request), stop);
        using var writer = await a.AcquireAsync(Config, (request, _) => Ask(b, request), stop);
        Check(vip.State.Holder == "node-b" && writer.State.Holder == "node-a", "roles can be held by different nodes");
        Check(writer.Execute(() => storeA.Commit(approved, 0, "fixture-admin", "test protected write")).Revision == 1,
            "real configuration commit guarded by authority");
        await ContendFromChildAsync(folderA, stop);
        Refuse(() => writer.Execute(() => Task.FromResult(1)));
        await RefuseAsync(() => Node(folderA, TopologyA).AcquireAsync(Config, (request, _) => Ask(b, request), stop));
        Console.WriteLine("PASS role journals independent, operating-system handle contention across processes, real configuration commit guarded");

        var pending = writer.BeginRelease();
        Check(pending.Phase == HaLocalRolePhase.Fencing && pending.Epoch == 1, "intent durable before effect");
        Refuse(() => writer.Execute(() => storeA.Commit(approved, 1, "fixture-admin", "fenced write")));
        await RefuseAsync(() => b.AcquireAsync(Config, (request, _) => Ask(a, request), stop));
        a = Node(folderA, TopologyA);
        Refuse(() => a.CompleteRelease(Config, Guid.NewGuid(), () => true));
        Refuse(() => a.CompleteRelease(Config, pending.Transfer, () => false));
        Check(a.Read(Config) == pending, "restart retains unresolved fencing");
        await RefuseAsync(() => a.AcquireAsync(Config, (request, _) => Ask(b, request), stop));
        var released = a.CompleteRelease(Config, pending.Transfer, () => true);
        Check(released.Epoch == 2 && released.Phase == HaLocalRolePhase.Released && released.Holder == "node-b",
            "verified local exclusion advances one epoch");
        Check(a.CompleteRelease(Config, pending.Transfer, () => true) == released, "completion is idempotent");

        HaRoleExclusion? cached = null;
        using (var receiver = await b.AcquireAsync(Config, (request, _) =>
        {
            cached = a.ProveExclusion(request, () => true);
            return Task.FromResult<HaRoleExclusion?>(cached);
        }, stop))
        {
            Check(receiver.State.Epoch == 2 && receiver.State.Transfer == pending.Transfer, "peer accepts exact transfer");
            Check(receiver.Execute(() => storeB.Commit(approved, 0, "fixture-admin", "peer guarded write")).Revision == 1,
                "receiver controls a real configuration store");
        }
        b = Node(folderB, TopologyB);
        await RefuseAsync(() => b.AcquireAsync(Config, (_, _) => Task.FromResult(cached), stop));
        await RefuseAsync(() => b.AcquireAsync(Config, (request, _) => Ask(a, request, excluded: false), stop));
        Console.WriteLine("PASS pending release survives restart; inactive peer, stale proof and unverified effects fail closed (fixture effects)");

        using var recoveredB = await b.AcquireAsync(Config, (request, _) => Ask(a, request), stop);
        Check(recoveredB.State.Epoch == 2, "restart needs fresh exclusion and keeps the proven epoch");
        // An old valid prefix in only one store still cannot reactivate the old owner:
        // the current other node will not affirm the lower epoch.
        var latestPrefix = File.ReadAllBytes(epochOnePath);
        File.WriteAllBytes(epochOnePath, savedOldPrefix);
        Check(a.Read(Config).Epoch == 1, "a valid local rollback is deliberately visible as older history");
        await RefuseAsync(() => a.AcquireAsync(Config, (request, _) => Ask(b, request), stop));
        Refuse(() => Node(folderA, TopologyA with { Generation = 43 }).Read(Config));
        File.WriteAllBytes(epochOnePath, latestPrefix);

        var returnIntent = recoveredB.BeginRelease();
        Check(b.CompleteRelease(Config, returnIntent.Transfer, () => true).Epoch == 3, "return advances the epoch");
        using var recoveredA = await a.AcquireAsync(Config, (request, _) => Ask(b, request), stop);
        Check(recoveredA.State.Epoch == 3 && recoveredA.State.Transfer == returnIntent.Transfer,
            "first node acquires only the new handoff");
        Check(recoveredA.Execute(() => storeA.Commit(approved, 1, "fixture-admin", "returned authority")).Revision == 2,
            "guarded writes resume on the first node");
        File.AppendAllText(epochOnePath, "incomplete", Encoding.ASCII);
        Refuse(() => a.Read(Config));
        Refuse(() => recoveredA.Execute(() => storeA.Commit(approved, 2, "fixture-admin", "corrupt authority")));
        Check(vip.Execute(() => 1) == 1, "configuration corruption does not consume the VIP role");
        Console.WriteLine("PASS surviving peer refuses reverted epoch; cooperative return advances authority; incomplete journal closes writes");
    }

    internal static void CheckCompetingProcess(string folder)
    {
        var authority = Node(folder, TopologyA);
        // Use the actual permit handle in a different process. Its existence is not evidence of liveness.
        try
        {
            using var handle = HaRoleJournal.LockPermit(Path.Combine(folder, "ha-v1-configuration.permit"), machineOwned: false);
            throw new Exception("Competing process unexpectedly acquired the permit.");
        }
        catch (IOException)
        {
            Check(authority.Read(Config).Phase == HaLocalRolePhase.Held, "journal remains readable during permit contention");
        }
    }

    private static async Task ContendFromChildAsync(string folder, CancellationToken stop)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(typeof(HaAuthorityTests).Assembly.Location);
        start.ArgumentList.Add("--ha-competing-process");
        start.ArgumentList.Add(folder);
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Fixture process unavailable.");
        try { await child.WaitForExitAsync(stop); }
        catch
        {
            if (!child.HasExited) child.Kill();
            throw;
        }
        Check(child.ExitCode == 0, "exclusive guard survived cross-process contention");
    }

    private static void Check(bool valid, string message)
    {
        if (!valid) throw new InvalidOperationException(message);
    }

    private static void Refuse(Action action)
    {
        try { action(); }
        catch (Exception error) when (error is InvalidOperationException or InvalidDataException or ArgumentException or IOException) { return; }
        throw new InvalidOperationException("Expected authority refusal.");
    }

    private static async Task RefuseAsync(Func<Task<HaRoleLease>> action)
    {
        try { using var lease = await action(); }
        catch (Exception error) when (error is InvalidOperationException or InvalidDataException or IOException) { return; }
        throw new InvalidOperationException("Expected authority refusal.");
    }
}
