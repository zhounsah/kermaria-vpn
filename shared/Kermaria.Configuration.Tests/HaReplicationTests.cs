using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

internal static class HaReplicationTests
{
    private const HaExclusiveRole Role = HaExclusiveRole.Configuration;
    private static readonly HaRoleTopology Topology = new("replication-fixture", 1, "a", "b", "a", "a");

    internal static async Task RunAsync(string root)
    {
        root = Path.GetFullPath(root);
        StorageSecurity.EnsurePrivateDirectory(root);
        string fixture = Path.Combine(root, "replication-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(fixture);
        string sourcePath = Path.Combine(fixture, "source"), targetPath = Path.Combine(fixture, "target"), divergentPath = Path.Combine(fixture, "divergent");
        var source = new ConfigurationStore(sourcePath);
        var target = new ConfigurationStore(targetPath);
        var divergent = new ConfigurationStore(divergentPath);
        var config = ProductConfiguration.Empty with
        {
            Organizations = [new("fixture", "Fixture")],
            TrustAnchors = [new("policy-anchor", "data-policy", "x509-certificate", new string('a', 64))]
        };
        source.Commit(config, 0, "fixture", "source history");
        divergent.Commit(config, 0, "fixture", "different history");
        var a = Enroll(sourcePath, Topology);
        var b = Enroll(targetPath, Topology with { LocalNode = "b", PeerNode = "a" });
        var d = Enroll(divergentPath, Topology with { LocalNode = "b", PeerNode = "a" });
        Refuse<InvalidOperationException>(() => source.ExportRetainedHistory(a, a.Read(Role)), "initial designation is not a cold holder");
        var unenrolled = new ConfigurationStore(Path.Combine(fixture, "unenrolled"));
        Refuse<ConfigurationAuthorityUnavailableException>(() => unenrolled.ExportRetainedHistory(a, a.Read(Role)), "cold export requires enrollment");
        Refuse<ConfigurationAuthorityUnavailableException>(() => unenrolled.ConfirmReplica(b, b.Read(Role), unenrolled.HistorySha256(), 0), "confirmation requires enrollment");
        using var writer = await a.AcquireAsync(Role, (challenge, _) => Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge, () => true)), CancellationToken.None);
        var image = source.ExportForReplication(writer);
        var follower = b.Read(Role);
        string emptyHash = target.HistorySha256();
        Refuse<IOException>(() => source.ExportRetainedHistory(a, writer.State), "cold export refuses live permit");
        Refuse<InvalidOperationException>(() => target.ExportRetainedHistory(b, follower), "follower cannot export as cold holder");
        Refuse<ConfigurationAuthorityUnavailableException>(() => target.ExportRetainedHistory(a, writer.State), "cold export requires own authority");
        Refuse<ConfigurationAuthorityUnavailableException>(() => target.ConfirmReplica(a, follower, emptyHash, 0), "confirmation requires own authority");
        var emptyConfirmation = target.ConfirmReplica(b, follower, emptyHash, 0);
        Check(!emptyConfirmation.Applied && emptyConfirmation.Revision == 0 && emptyConfirmation.Sha256 == emptyHash, "empty follower confirmation");
        Refuse<InvalidOperationException>(() => target.ConfirmReplica(b, follower, new string('0', 64), 0), "confirmation hash CAS");
        Refuse<InvalidOperationException>(() => target.ConfirmReplica(b, follower, emptyHash, 1), "confirmation revision CAS");
        Refuse<InvalidOperationException>(() => target.ConfirmReplica(b, follower with { Epoch = follower.Epoch + 1 }, emptyHash, 0), "confirmation stale follower");
        Refuse<InvalidDataException>(() => target.ConfirmReplica(b, follower, "invalid", 0), "confirmation malformed digest");
        Check(image.Revision == 1 && image.Sha256 == source.HistorySha256(), "export attests full source history");
        Refuse<ConfigurationAuthorityUnavailableException>(() => target.ExportForReplication(writer), "export requires the store's own lease");
        Refuse<ConfigurationAuthorityUnavailableException>(() => target.ApplyReplica(a, follower, emptyHash, image), "apply requires the store's own authority");
        var tampered = (byte[])image.Payload.Clone(); tampered[^1] ^= 1;
        Refuse<InvalidDataException>(() => target.ApplyReplica(b, follower, emptyHash, image with { Payload = tampered }), "tampered payload");
        Refuse<InvalidDataException>(() => target.ApplyReplica(b, follower, emptyHash, image with { Revision = 2 }), "wrong revision");
        byte[] noncanonical = [.. image.Payload, (byte)' '];
        Refuse<InvalidDataException>(() => target.ApplyReplica(b, follower, emptyHash, Image(1, noncanonical)), "noncanonical payload");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower with { Epoch = follower.Epoch + 1 }, emptyHash, image), "stale authority state");
        Refuse<InvalidOperationException>(() => divergent.ApplyReplica(d, d.Read(Role), divergent.HistorySha256(), image), "same revision with different history");
        Check(target.Read().Revision == 0 && target.HistorySha256() == emptyHash, "refusals preserve target history");
        var applied = target.ApplyReplica(b, follower, emptyHash, image);
        Check(applied.Applied && applied.Revision == 1 && applied.Sha256 == image.Sha256 && target.HistorySha256() == image.Sha256, "replication installs exact history");
        var repeated = target.ApplyReplica(b, follower, image.Sha256, image);
        Check(!repeated.Applied && repeated.Revision == 1 && repeated.Sha256 == image.Sha256, "replication is idempotent");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower, emptyHash, image), "stale history CAS even on replay");
        var json = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
        var initial = JsonSerializer.Deserialize<ConfigurationHistory>(image.Payload, json)!;
        var trustRemoved = new ConfigurationHistory([.. initial.Entries, new ConfigurationEntry(
            "fixture", "invalid anchor removal", DateTimeOffset.UnixEpoch, config with { Revision = 2, TrustAnchors = [] })]);
        var invalidExtension = Image(2, JsonSerializer.SerializeToUtf8Bytes(trustRemoved, json));
        Refuse<InvalidDataException>(() => target.ApplyReplica(b, follower, image.Sha256, invalidExtension),
            "same prefix cannot authorize removal of an established trust anchor");
        Check(target.Read().TrustAnchors.SequenceEqual(config.TrustAnchors), "replica keeps the established trust");
        var guarded = new ConfigurationStore(sourcePath, () => writer);
        Guid operationId=Guid.NewGuid();
        var attempts=await Task.WhenAll(Enumerable.Range(0,4).Select(_=>Task.Run(()=>guarded.CommitHaMutation(writer,operationId,1,"fixture","second revision",config,null))));
        Check(attempts.Count(result=>result.Applied)==1 && attempts.All(result=>result.Configuration.Revision==2),"concurrent mutation is applied exactly once");
        Check(!new ConfigurationStore(sourcePath).CommitHaMutation(writer,operationId,1,"fixture","second revision",config with { Revision=99 },null).Applied,"restart and normalized revision replay");
        var concurrent=await Task.WhenAll(Enumerable.Range(0,4).Select(_=>Task.Run(()=>guarded.CommitHaMutation(writer,operationId,1,"fixture","second revision",config,null))));
        Check(concurrent.All(result=>!result.Applied && result.Configuration.Revision==2),"concurrent replays return one historical result");
        Refuse<InvalidOperationException>(()=>guarded.CommitHaMutation(writer,operationId,1,"fixture","changed reason",config,null),"operation ID conflict");
        Refuse<InvalidOperationException>(()=>guarded.CommitHaMutation(writer,operationId,1,"other","second revision",config,null),"actor is fingerprinted");
        Refuse<InvalidOperationException>(()=>guarded.CommitHaMutation(writer,operationId,2,"fixture","second revision",config,null),"expected revision is fingerprinted");
        Refuse<InvalidOperationException>(()=>guarded.CommitHaMutation(writer,operationId,1,"fixture","second revision",config with { Organizations=[] },null),"body is fingerprinted");
        Refuse<InvalidDataException>(()=>guarded.CommitHaMutation(writer,Guid.Empty,2,"fixture","invalid",config,null),"empty operation ID");
        Refuse<InvalidDataException>(()=>guarded.CommitHaMutation(writer,Guid.NewGuid(),2,"fixture","invalid",null,null),"missing mutation");
        Refuse<InvalidDataException>(()=>guarded.CommitHaMutation(writer,Guid.NewGuid(),2,"fixture","invalid",config,1),"ambiguous mutation");
        Refuse<ConfigurationAuthorityUnavailableException>(()=>target.CommitHaMutation(writer,operationId,1,"fixture","second revision",config,null),"replay requires own permit");
        var later = source.ExportForReplication(writer);
        var laterHistory=JsonSerializer.Deserialize<ConfigurationHistory>(later.Payload,json)!;
        var duplicate=new ConfigurationHistory([..laterHistory.Entries,new ConfigurationEntry("fixture","duplicate",DateTimeOffset.UnixEpoch,config with { Revision=3 },laterHistory.Entries[1].Operation)]);
        Refuse<InvalidDataException>(()=>target.ApplyReplica(b,follower,image.Sha256,Image(3,JsonSerializer.SerializeToUtf8Bytes(duplicate,json))),"replica rejects duplicate IDs");
        var invalid=new ConfigurationHistory([laterHistory.Entries[0],laterHistory.Entries[1] with { Operation=new ConfigurationOperation(Guid.Empty,new string('a',64)) }]);
        Refuse<InvalidDataException>(()=>target.ApplyReplica(b,follower,image.Sha256,Image(2,JsonSerializer.SerializeToUtf8Bytes(invalid,json))),"replica rejects invalid metadata");
        string sourceHistory=Path.Combine(sourcePath,"configuration-history.json");
        byte[] sourceBytes=File.ReadAllBytes(sourceHistory);
        File.WriteAllBytes(sourceHistory,JsonSerializer.SerializeToUtf8Bytes(duplicate,json));
        Refuse<InvalidDataException>(()=>source.Read(),"local read rejects duplicate IDs");
        File.WriteAllBytes(sourceHistory,JsonSerializer.SerializeToUtf8Bytes(invalid,json));
        Refuse<InvalidDataException>(()=>source.Read(),"local read rejects invalid metadata");
        File.WriteAllBytes(sourceHistory,sourceBytes);
        Refuse<InvalidOperationException>(() => divergent.ApplyReplica(d, d.Read(Role), divergent.HistorySha256(), later),
            "higher revision cannot replace diverging origin");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower, emptyHash, later), "stale history CAS on advance");
        Check(target.HistorySha256() == image.Sha256, "CAS refusal preserves history");
        Check(target.ApplyReplica(b, follower, image.Sha256, later).Applied, "matching history permits advance");
        var historyFile = Path.Combine(targetPath, "configuration-history.json");
        byte[] confirmedBytes = File.ReadAllBytes(historyFile);
        var confirmedTime = File.GetLastWriteTimeUtc(historyFile);
        using (var blocked = new FileStream(Path.Combine(targetPath, "configuration.lock"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            Refuse<IOException>(() => target.ConfirmReplica(b, follower, later.Sha256, later.Revision), "confirmation requires configuration lock");
        var confirmed = target.ConfirmReplica(b, follower, later.Sha256, later.Revision);
        Check(!confirmed.Applied && confirmed.Revision == later.Revision && confirmed.Sha256 == later.Sha256 &&
            File.ReadAllBytes(historyFile).SequenceEqual(confirmedBytes) && File.GetLastWriteTimeUtc(historyFile) == confirmedTime,
            "confirmation preserves history bytes and timestamp");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower, later.Sha256, image), "history regression");

        foreach (var (label, local) in LocalConfigurations())
        {
            Refuse<InvalidDataException>(() => guarded.Commit(local with { TrustAnchors = config.TrustAnchors },
                2, "fixture", "HA local settings"), "HA commit rejects " + label);
            await CheckHistoricalScopeAsync(fixture, label, local);
        }
        Check(source.Read().Revision == 2, "rejected HA commits preserve history");

        var pending = writer.BeginRelease();
        Refuse<InvalidOperationException>(() => source.ExportRetainedHistory(a, pending), "fencing state is not a cold holder");
        a.CompleteRelease(Role, pending.Transfer, () => true);
        using var newHolder = await b.AcquireAsync(Role, (challenge, _) => Task.FromResult<HaRoleExclusion?>(a.ProveExclusion(challenge, () => true)), CancellationToken.None);
        var replay=target.CommitHaMutation(newHolder,operationId,1,"fixture","second revision",config,null);
        Check(!replay.Applied && replay.Configuration.Revision==2 && target.HistorySha256()==later.Sha256,"replicated replay after promotion");
        using(var blockedReplay=new FileStream(Path.Combine(targetPath,"configuration.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None))
            Refuse<IOException>(()=>target.CommitHaMutation(newHolder,operationId,1,"fixture","second revision",config,null),"replay requires store lock");
        Guid rollbackId=Guid.NewGuid();
        var rollback=target.CommitHaMutation(newHolder,rollbackId,2,"fixture","rollback",null,1);
        Check(rollback.Applied && rollback.Configuration.Revision==3,"HA rollback applied");
        Check(!target.CommitHaMutation(newHolder,rollbackId,2,"fixture","rollback",null,1).Applied,"rollback replay");
        Refuse<InvalidOperationException>(()=>target.CommitHaMutation(newHolder,rollbackId,2,"fixture","rollback",null,0),"rollback ID conflict");
        Refuse<InvalidDataException>(()=>target.CommitHaMutation(newHolder,Guid.NewGuid(),3,"fixture","trust rollback",null,0),"HA rollback preserves trust");
        Check(!target.CommitHaMutation(newHolder,operationId,1,"fixture","second revision",config,null).Applied,"old replay after advance");
        // Restore this fixture's expected history for the remaining cold-export checks.
        File.WriteAllBytes(Path.Combine(targetPath,"configuration-history.json"),later.Payload);
        File.SetLastWriteTimeUtc(Path.Combine(targetPath,"configuration-history.json"),confirmedTime);
        Refuse<IOException>(() => target.ApplyReplica(b, follower, later.Sha256, later), "holder cannot apply a replica while permit is held");
        Refuse<IOException>(() => target.ConfirmReplica(b, follower, later.Sha256, later.Revision), "live holder cannot confirm replica");
        var held = newHolder.State;
        Refuse<IOException>(() => target.ExportRetainedHistory(b, held), "cold export rejects live promoted holder");
        newHolder.Dispose();
        string journal = Path.Combine(ConfigurationStore.AuthorityDirectory(targetPath), "ha-v1-configuration.journal");
        byte[] beforeJournal = File.ReadAllBytes(journal);
        using (var blocked = new FileStream(Path.Combine(targetPath, "configuration.lock"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            Refuse<IOException>(() => target.ExportRetainedHistory(b, held), "cold export requires configuration lock");
        var cold = target.ExportRetainedHistory(b, held);
        Check(cold.Revision == later.Revision && cold.Sha256 == later.Sha256 && cold.Payload.SequenceEqual(later.Payload) &&
            File.ReadAllBytes(journal).SequenceEqual(beforeJournal) && File.ReadAllBytes(historyFile).SequenceEqual(confirmedBytes) &&
            File.GetLastWriteTimeUtc(historyFile) == confirmedTime, "cold export preserves role journal and history");
        Refuse<InvalidOperationException>(() => target.ExportRetainedHistory(b, follower), "cold export rejects stale state");
        Refuse<InvalidOperationException>(() => source.ExportRetainedHistory(a, writer.State), "cold export rejects released state");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower, later.Sha256, later), "old follower state cannot apply after promotion");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, b.Read(Role), later.Sha256, later), "current holder state cannot apply");
        Refuse<InvalidOperationException>(() => target.ConfirmReplica(b, held, later.Sha256, later.Revision), "cold holder cannot confirm replica");
        Check(target.HistorySha256() == later.Sha256, "promotion refusals preserve history");
        Console.WriteLine("PASS HA replication: history, CAS, divergence, tampering, authority and REP-01 local-history restrictions (local fixtures)");
    }

    private static async Task CheckHistoricalScopeAsync(string root, string label, ProductConfiguration local)
    {
        string sourcePath = Path.Combine(root, label + "-source"), targetPath = Path.Combine(root, label + "-target"), cleanPath = Path.Combine(root, label + "-clean");
        var source = new ConfigurationStore(sourcePath);
        var target = new ConfigurationStore(targetPath);
        var clean = new ConfigurationStore(cleanPath);
        foreach (var store in new[] { source, target })
        {
            Check(store.Commit(local, 0, "fixture", "local configuration").Revision == 1, label + " standalone accepts local configuration");
            Check(store.Commit(ProductConfiguration.Empty, 1, "fixture", "clear local configuration").Revision == 2, label + " standalone accepts empty revision");
            Check(store.Read().Transports.Length == 0 && store.Read().Modules.Length == 0 && store.Read().PkiProviders.Length == 0, label + " latest revision is empty");
            Check(store.HistorySha256().Length == 64, label + " standalone history hash allowed");
        }
        byte[] historicBytes = File.ReadAllBytes(Path.Combine(sourcePath, "configuration-history.json"));
        var historicImage = Image(2, historicBytes);
        var a = Enroll(sourcePath, Topology);
        var b = Enroll(targetPath, Topology with { LocalNode = "b", PeerNode = "a" });
        var c = Enroll(cleanPath, Topology with { LocalNode = "b", PeerNode = "a" });
        using var lease = await a.AcquireAsync(Role, (challenge, _) => Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge, () => true)), CancellationToken.None);
        Refuse<InvalidDataException>(() => source.HistorySha256(), label + " HA historical hash");
        Refuse<InvalidDataException>(() => source.ExportForReplication(lease), label + " HA historical export");
        Refuse<InvalidDataException>(() => clean.ApplyReplica(c, c.Read(Role), clean.HistorySha256(), historicImage), label + " incoming historical apply");
        var cleanImage = Image(0, JsonSerializer.SerializeToUtf8Bytes(new ConfigurationHistory([]),
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true }));
        Check(!clean.ApplyReplica(c, c.Read(Role), clean.HistorySha256(), cleanImage).Applied, label + " clean image is valid");
        Refuse<InvalidDataException>(() => target.ApplyReplica(b, b.Read(Role), historicImage.Sha256, cleanImage), label + " local historical apply");
        Refuse<InvalidDataException>(() => target.ConfirmReplica(b, b.Read(Role), historicImage.Sha256, 2), label + " local historical confirmation");
        var held = lease.State;
        lease.Dispose();
        Refuse<InvalidDataException>(() => source.ExportRetainedHistory(a, held), label + " cold historical export");
        Check(File.ReadAllBytes(Path.Combine(sourcePath, "configuration-history.json")).SequenceEqual(historicBytes), label + " source history preserved");
        Check(target.Read().Revision == 2 && clean.Read().Revision == 0, label + " target histories preserved");
    }

    private static IEnumerable<(string, ProductConfiguration)> LocalConfigurations()
    {
        var settings = JsonSerializer.SerializeToElement(new { });
        var module = new ModuleConfiguration("fixture-module", "1", [], false, settings);
        yield return ("transports", ProductConfiguration.Empty with { Modules = [module], Transports = [new("fixture-transport", module.Id, "192.0.2.1", 12345, null, false)] });
        yield return ("modules", ProductConfiguration.Empty with { Modules = [module] });
        yield return ("pki", ProductConfiguration.Empty with { PkiProviders = [new("fixture-pki", "fixture", settings)] });
    }

    private static HaRoleAuthority Enroll(string path, HaRoleTopology topology)
    {
        string directory = ConfigurationStore.AuthorityDirectory(path);
        StorageSecurity.EnsurePrivateDirectory(directory);
        var authority = new HaRoleAuthority(directory, topology, machineOwned: false);
        authority.Initialize(Role);
        return authority;
    }

    private static ConfigurationHistoryImage Image(ulong revision, byte[] payload) =>
        new(revision, Convert.ToHexStringLower(SHA256.HashData(payload)), payload);

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Refuse<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException("Expected refusal: " + message);
    }
}
