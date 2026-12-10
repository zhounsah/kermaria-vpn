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
        await AsyncGuardsAsync(fixture, stop);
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
        var current = a.Read(Config);
        bool exchanged = false;
        await RefuseAsync(() => a.AcquireAsync(Config, (_, _) =>
        {
            exchanged = true;
            return Task.FromResult<HaRoleExclusion?>(null);
        }, stop, current with { Epoch = current.Epoch + 1 }));
        Check(!exchanged && a.Read(Config) == current && savedOldPrefix.SequenceEqual(File.ReadAllBytes(epochOnePath)),
            "stale expected authority is refused before exchange without journal mutation");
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

    private static async Task AsyncGuardsAsync(string root, CancellationToken stop)
    {
        string folderA = Path.Combine(root, "async-a"), folderB = Path.Combine(root, "async-b");
        StorageSecurity.EnsurePrivateDirectory(folderA);
        StorageSecurity.EnsurePrivateDirectory(folderB);
        var a = Node(folderA, TopologyA);
        var b = Node(folderB, TopologyB);
        Check(!HaRoleAuthority.JournalExists(folderA, Config), "missing journal is absent");
        Refuse(() => HaRoleAuthority.JournalExists("relative", Config));
        Refuse(() => HaRoleAuthority.JournalExists(folderA, (HaExclusiveRole)99));
        a.Initialize(Config);
        b.Initialize(Config);
        Check(HaRoleAuthority.JournalExists(folderA, Config) && !HaRoleAuthority.JournalExists(folderA, Vip),
            "journal existence is role specific");
        var challenge = new HaRoleChallenge("test-cluster", 42, Config, 1, "node-a", "node-b", new string('A', 64));
        var before = File.ReadAllBytes(Path.Combine(folderB, "ha-v1-configuration.journal"));
        bool called = false;
        await RejectAsync(() => b.ProveExclusionAsync(challenge with { Nonce = "bad" }, _ => { called = true; return Task.FromResult(true); }, stop));
        await RejectAsync(() => b.ProveExclusionAsync(challenge with { Role = Vip }, _ => { called = true; return Task.FromResult(true); }, stop));
        await RejectAsync(() => b.ProveExclusionAsync(challenge with { ClusterId = "other" }, _ => { called = true; return Task.FromResult(true); }, stop));
        await RejectAsync(() => b.ProveExclusionAsync(challenge with { Epoch = 2 }, _ => { called = true; return Task.FromResult(true); }, stop));
        Check(!called, "invalid scope never invokes exclusion callback");
        using (var alreadyCanceled = new CancellationTokenSource())
        {
            alreadyCanceled.Cancel();
            await CanceledAsync(b.ProveExclusionAsync(challenge, _ => { called = true; return Task.FromResult(true); }, alreadyCanceled.Token));
            Check(!called, "pre-canceled proof does not invoke callback");
        }
        using (var canceled = new CancellationTokenSource())
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var proof = b.ProveExclusionAsync(challenge, async token => { entered.SetResult(); await finish.Task; return true; }, canceled.Token);
            await entered.Task.WaitAsync(stop);
            canceled.Cancel();
            Check(!proof.IsCompleted, "cancellation does not release guards while callback runs");
            Refuse(() => b.ProveExclusion(challenge, () => true));
            Refuse(() => b.Read(Config));
            finish.SetResult();
            await CanceledAsync(proof);
        }
        Check(before.SequenceEqual(File.ReadAllBytes(Path.Combine(folderB, "ha-v1-configuration.journal"))), "canceled proof does not modify journal");
        var exactProof = await b.ProveExclusionAsync(challenge, _ => Task.FromResult(true), stop);
        Check(exactProof.Challenge == challenge && exactProof.Transfer == Guid.Empty, "proof preserves exact challenge and transfer");
        await RejectAsync(() => b.ProveExclusionAsync(challenge, _ => Task.FromResult(false), stop));

        using var lease = await a.AcquireAsync(Config, async (request, token) => await b.ProveExclusionAsync(request, _ => Task.FromResult(true), token), stop);
        var pending = lease.BeginRelease();
        string journalPath = Path.Combine(folderA, "ha-v1-configuration.journal");
        before = File.ReadAllBytes(journalPath);
        called = false;
        await RejectAsync(() => a.CompleteReleaseAsync(Config, Guid.NewGuid(), (_, _) => { called = true; return Task.FromResult(true); }, stop));
        Check(!called, "wrong transfer never invokes callback");
        await RejectAsync(() => a.CompleteReleaseAsync(Config, pending.Transfer, (_, _) => Task.FromResult(false), stop));
        await RejectAsync(() => a.CompleteReleaseAsync(Config, pending.Transfer, (_, _) => throw new InvalidOperationException("fixture callback failure"), stop));
        using (var canceled = new CancellationTokenSource())
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = a.CompleteReleaseAsync(Config, pending.Transfer, async (state, token) =>
            {
                Check(state == pending && token == canceled.Token, "callback receives exact fencing state and cancellation token");
                entered.SetResult(); await finish.Task; return true;
            }, canceled.Token);
            await entered.Task.WaitAsync(stop);
            canceled.Cancel();
            Check(!release.IsCompleted, "release waits for callback despite cancellation");
            Refuse(() => a.CompleteRelease(Config, pending.Transfer, () => true));
            Refuse(() => a.Read(Config));
            finish.SetResult();
            await CanceledAsync(release);
        }
        Check(before.SequenceEqual(File.ReadAllBytes(journalPath)), "failed release leaves journal unchanged");
        var released = await a.CompleteReleaseAsync(Config, pending.Transfer, (state, _) => Task.FromResult(state == pending), stop);
        Check(released.Phase == HaLocalRolePhase.Released && released.Transfer == pending.Transfer && released.Epoch == 2, "async release advances exact transfer");
        Check(await a.CompleteReleaseAsync(Config, pending.Transfer, (state, _) => Task.FromResult(state == released), stop) == released, "async release is idempotent after verification");
        using var receiver = await b.AcquireAsync(Config, async (request, token) => await a.ProveExclusionAsync(request, _ => Task.FromResult(true), token), stop);
        Check(receiver.State.Transfer == pending.Transfer && receiver.State.Epoch == released.Epoch, "async proof completes exact transfer");
        Console.WriteLine("PASS async authority contention, cancellation, exact transfer and journal existence");
    }

    private static async Task RejectAsync(Func<Task> action)
    {
        try { await action(); }
        catch (Exception error) when (error is InvalidOperationException or InvalidDataException or ArgumentException or IOException) { return; }
        throw new InvalidOperationException("Expected async authority refusal.");
    }

    private static async Task CanceledAsync(Task action)
    {
        try { await action; }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("Expected cancellation.");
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

    internal static async Task CheckInterruptedTransferAsync(string root)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var stop = timeout.Token;
        var fixture = Path.Combine(Path.GetFullPath(root), "ha-crash-transfer-" + Guid.NewGuid().ToString("N"));
        var folderA = Path.Combine(fixture, "a");
        var folderB = Path.Combine(fixture, "b");
        StorageSecurity.EnsurePrivateDirectory(Path.GetFullPath(root));
        StorageSecurity.EnsurePrivateDirectory(fixture);
        StorageSecurity.EnsurePrivateDirectory(folderA);
        StorageSecurity.EnsurePrivateDirectory(folderB);
        var a = Node(folderA, TopologyA);
        var b = Node(folderB, TopologyB);
        a.Initialize(Config);
        b.Initialize(Config);
        string effect = Path.Combine(fixture, "fixture-effect.active");
        bool EffectExcluded() => !File.Exists(effect);
        Task<HaRoleExclusion?> Ask(HaRoleAuthority peer, HaRoleChallenge request) =>
            Task.FromResult<HaRoleExclusion?>(peer.ProveExclusion(request, EffectExcluded));

        var start = FixtureProcess("--ha-crash-transfer-peer", fixture);
        start.RedirectStandardInput = true;
        start.RedirectStandardOutput = true;
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Fixture process unavailable.");
        HaRoleState pending;
        byte[] historyBeforeCrash;
        string journalPath = Path.Combine(folderA, "ha-v1-configuration.journal");
        try
        {
            Check(await child.StandardOutput.ReadLineAsync(stop) == "held", "child acquired the real file permit");
            Check(File.Exists(effect) && a.Read(Config).Phase == HaLocalRolePhase.Held,
                "child owns the role and installed its fixture effect");
            await RefuseAsync(() => b.AcquireAsync(Config, (request, _) => Ask(a, request), stop));

            await child.StandardInput.WriteLineAsync("release");
            Check(await child.StandardOutput.ReadLineAsync(stop) == "fencing", "child persisted fencing before retirement");
            pending = a.Read(Config);
            Check(pending.Phase == HaLocalRolePhase.Fencing && File.Exists(effect) && !child.HasExited,
                "interrupted point has a durable intent and a live fixture effect");
            historyBeforeCrash = File.ReadAllBytes(journalPath);
            child.Kill();
            await child.WaitForExitAsync(stop);
            Check(child.ExitCode != 0, "observed abnormal child termination");
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
                child.WaitForExit(5000);
            }
        }

        a = Node(folderA, TopologyA);
        b = Node(folderB, TopologyB);
        Check(a.Read(Config) == pending && historyBeforeCrash.SequenceEqual(File.ReadAllBytes(journalPath)),
            "reopened process sees the exact pending journal");
        await RefuseAsync(() => a.AcquireAsync(Config, (request, _) => Ask(b, request), stop));
        await RefuseAsync(() => b.AcquireAsync(Config, (request, _) => Ask(a, request), stop));
        Refuse(() => a.CompleteRelease(Config, pending.Transfer, EffectExcluded));
        Check(historyBeforeCrash.SequenceEqual(File.ReadAllBytes(journalPath)),
            "refusals after process death do not advance the journal");

        File.Delete(effect);
        var recovery = Stopwatch.StartNew();
        var released = a.CompleteRelease(Config, pending.Transfer, EffectExcluded);
        using var receiver = await b.AcquireAsync(Config, (request, _) => Ask(a, request), stop);
        Check(released.Epoch == pending.Epoch + 1 && receiver.State.Epoch == released.Epoch &&
            receiver.State.Transfer == pending.Transfer && receiver.State.Holder == TopologyB.LocalNode,
            "only the proven successor acquires the next epoch");
        var desired = ProductConfiguration.Empty with { Organizations = [new("fixture-org", "Crash transfer fixture")] };
        Check(receiver.Execute(() =>
            new ConfigurationStore(Path.Combine(fixture, "successor-settings"))
                .Commit(desired, 0, "fixture-admin", "verified crash transfer")).Revision == 1,
            "write resumes under the successor's actual permit");
        await RefuseAsync(() => a.AcquireAsync(Config, (request, _) => Ask(b, request), stop));
        Console.WriteLine($"PASS LAB HA crash: exit {child.ExitCode}, epoch {pending.Epoch} to {receiver.State.Epoch}, " +
            $"journal preserved, fixture exclusion required, successor can write after {recovery.Elapsed.TotalMilliseconds:F0} ms.");
    }

    internal static async Task HoldInterruptedTransferAsync(string root)
    {
        var fixture = Path.GetFullPath(root);
        if (!Path.GetFileName(fixture).StartsWith("ha-crash-transfer-", StringComparison.Ordinal))
            throw new InvalidDataException("A dedicated crash fixture is required.");
        var a = Node(Path.Combine(fixture, "a"), TopologyA);
        var b = Node(Path.Combine(fixture, "b"), TopologyB);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var stop = timeout.Token;
        using var permit = await a.AcquireAsync(Config, (request, _) =>
            Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(request, () => true)), stop);
        using (var marker = File.Open(Path.Combine(fixture, "fixture-effect.active"), FileMode.CreateNew, FileAccess.Write))
        {
            marker.WriteByte(1);
            marker.Flush(true);
        }
        Console.WriteLine("held");
        Check(await Console.In.ReadLineAsync(stop) == "release", "fixture requested the pending handoff");
        permit.BeginRelease();
        Console.WriteLine("fencing");
        await Task.Delay(Timeout.InfiniteTimeSpan, stop);
    }

    private static async Task ContendFromChildAsync(string folder, CancellationToken stop)
    {
        var start = FixtureProcess("--ha-competing-process", folder);
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Fixture process unavailable.");
        try { await child.WaitForExitAsync(stop); }
        catch
        {
            if (!child.HasExited) child.Kill();
            throw;
        }
        Check(child.ExitCode == 0, "exclusive guard survived cross-process contention");
    }

    private static ProcessStartInfo FixtureProcess(string operation, string folder)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(typeof(HaAuthorityTests).Assembly.Location);
        start.ArgumentList.Add(operation);
        start.ArgumentList.Add(folder);
        return start;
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
