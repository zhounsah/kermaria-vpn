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
        await StandaloneMigrationAsync(root);
        await LocalAccountsAsync(root);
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

    private static async Task StandaloneMigrationAsync(string root)
    {
        string fixture=Path.Combine(root,"migration-"+Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(fixture);
        string sourcePath=Path.Combine(fixture,"source"),targetPath=Path.Combine(fixture,"target");
        var source=new ConfigurationStore(sourcePath);var target=new ConfigurationStore(targetPath);
        var product=ProductConfiguration.Empty with { Organizations=[new("tenant","Tenant")], Hubs=[new("hub","tenant","L3")] };
        source.Commit(product,0,"fixture","setup");
        var standalone=new LocalHubAccounts(sourcePath);
        string password=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));
        var change=new LocalHubAccountChange([], [new("alice",true,[],["l3"],[],password)]);
        var before=standalone.Commit("tenant","hub",change,0,source,"admin","create");
        standalone.Commit("tenant","hub",new([], [new("alice",true,[],["l3"],[])]),1,source,"admin","update");
        string subject=before.Accounts[0].SubjectId;
        Refuse<ConfigurationAuthorityUnavailableException>(()=>source.ReviewStandaloneLocalAccounts(),"review requires HA");
        var a=Enroll(sourcePath,Topology);var b=Enroll(targetPath,Topology with { LocalNode="b",PeerNode="a" });
        var plan=source.ReviewStandaloneLocalAccounts();
        Check(plan.ConfigurationRevision==1 && plan.AccountRevision==2,"review preserves existing revisions");
        using var writer=await a.AcquireAsync(Role,(challenge,_)=>Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge,()=>true)),CancellationToken.None);
        string active=Path.Combine(sourcePath,"local-hub-accounts.json");
        var original=System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllBytes(active));
        Refuse<InvalidOperationException>(()=>source.ImportStandaloneLocalAccounts(writer,plan with { AccountSha256=new string('a',64) },"admin","import"),"stale plan");
        string archive=Path.Combine(sourcePath,"local-hub-accounts-pre-ha.json");
        string historyPath=Path.Combine(sourcePath,"configuration-history.json");
        if(OperatingSystem.IsWindows())
        {
            using(var blocked=new FileStream(active,FileMode.Open,FileAccess.Read,FileShare.Read))
                Refuse<IOException>(()=>source.ImportStandaloneLocalAccounts(writer,plan,"admin","import"),"archive sharing failure");
            Check(File.Exists(active) && !File.Exists(archive),"failed archive preserves source");
            Refuse<InvalidDataException>(()=>source.ExportForReplication(writer),"pending archive blocks export");
        }
        else
        {
            var imported=source.ImportStandaloneLocalAccounts(writer,plan,"admin","import");
            Check(!imported.AlreadyCommitted && imported.ConfigurationRevision==2 && imported.AccountRevision==2,"initial import result");
        }
        byte[] committed=File.ReadAllBytes(historyPath);
        Check(!System.Text.Encoding.UTF8.GetString(committed).Contains(password,StringComparison.Ordinal),"no plaintext in publication");
        var document=System.Text.Json.Nodes.JsonNode.Parse(committed)!;
        Check(System.Text.Json.Nodes.JsonNode.DeepEquals(original,document["localHubAccounts"]) &&
            document["entries"]![1]!["localHubAccounts"]!["importedStandalone"]!.GetValue<bool>(),"exact snapshot and import marker");
        var held=writer.State;
        writer.Dispose();
        var reopened=new ConfigurationStore(sourcePath);
        Refuse<InvalidOperationException>(()=>reopened.CompleteStandaloneLocalAccountArchive(a,held,plan with { AccountRevision=3 }),"completion plan mismatch");
        var completed=reopened.CompleteStandaloneLocalAccountArchive(a,held,plan);
        Check(completed is { AlreadyCommitted:true, ConfigurationRevision:2, AccountRevision:2 } &&
            File.Exists(archive) && !File.Exists(active) && File.ReadAllBytes(historyPath).SequenceEqual(committed),"cold completion preserves publication");
        Check(reopened.CompleteStandaloneLocalAccountArchive(a,held,plan) is { AlreadyCommitted:true } &&
            File.ReadAllBytes(historyPath).SequenceEqual(committed),"completion replay does not rewrite history");
        var image=reopened.ExportRetainedHistory(a,held);
        var invalid=System.Text.Json.Nodes.JsonNode.Parse(image.Payload)!;
        invalid["entries"]![1]!["localHubAccounts"]!["importedStandalone"]=false;
        var malformed=JsonSerializer.SerializeToUtf8Bytes(invalid,new JsonSerializerOptions { WriteIndented=true });
        Refuse<InvalidDataException>(()=>target.ApplyReplica(b,b.Read(Role),target.HistorySha256(),Image(image.Revision,malformed),true),"unmarked revision jump refused");
        Check(target.ApplyReplica(b,b.Read(Role),target.HistorySha256(),image,true).Applied,"replicate imported accounts");
        using var resumed=await a.AcquireAsync(Role,(challenge,_)=>Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge,()=>true)),CancellationToken.None);
        var pending=resumed.BeginRelease();
        a.CompleteRelease(Role,pending.Transfer,()=>true);
        using var promoted=await b.AcquireAsync(Role,(challenge,_)=>Task.FromResult<HaRoleExclusion?>(a.ProveExclusion(challenge,()=>true)),CancellationToken.None);
        Check(target.VerifyHaLocalAccount(promoted,"tenant","hub","alice",password,"l3")==subject,"replica retains identity and password");
        var changed=target.CommitHaLocalAccounts(promoted,"tenant","hub",new([], [new("alice",true,[],["l3"],[])]),2,"admin","next version");
        Check(changed.Revision=="3" && changed.Accounts[0].SubjectId==subject,"next account revision and identity preserved");
    }

    private static async Task LocalAccountsAsync(string root)
    {
        string fixture=Path.Combine(Path.GetFullPath(root),"accounts-"+Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(fixture);
        string sourcePath=Path.Combine(fixture,"source"),targetPath=Path.Combine(fixture,"target");
        var source=new ConfigurationStore(sourcePath);var target=new ConfigurationStore(targetPath);
        var config=ProductConfiguration.Empty with { Organizations=[new("tenant","Tenant")], Hubs=[new("hub","tenant","L3")] };
        source.Commit(config,0,"fixture","hub setup");
        var a=Enroll(sourcePath,Topology);var b=Enroll(targetPath,Topology with { LocalNode="b",PeerNode="a" });
        using var writer=await a.AcquireAsync(Role,(challenge,_)=>Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge,()=>true)),CancellationToken.None);
        var initial=source.ExportForReplication(writer);
        Check(!initial.ContainsLocalHubAccounts,"old image has no account snapshot");
        target.ApplyReplica(b,b.Read(Role),target.HistorySha256(),initial);
        var change=new LocalHubAccountChange([], [new("alice",true,[],["l3"],[],"first-password-123")]);
        var view=source.CommitHaLocalAccounts(writer,"tenant","hub",change,0,"admin","create account");
        Check(view.Revision=="1" && source.Read().Revision==2,"account and product revisions advance together");
        Check(source.VerifyHaLocalAccount(writer,"tenant","hub","alice","first-password-123","l3") is not null,"valid account authenticates");
        Check(source.VerifyHaLocalAccount(writer,"tenant","hub","alice","wrong-password","l3") is null &&
            source.VerifyHaLocalAccount(writer,"tenant","hub","alice","first-password-123","l2") is null,"bad password and ungranted mode denied");
        Refuse<InvalidOperationException>(()=>source.CommitHaLocalAccounts(writer,"tenant","hub",change,0,"admin","stale"),"account CAS");
        Refuse<InvalidDataException>(()=>source.CommitHaMutation(writer,Guid.NewGuid(),2,"admin","remove active hub",config with { Hubs=[] },null),"in-use hub cannot be removed");
        Refuse<InvalidOperationException>(()=>source.ExportLegacyHistory(2,"admin","legacy"),"legacy export cannot discard accounts");
        var image=source.ExportForReplication(writer);
        Check(image.ContainsLocalHubAccounts,"account snapshot advertised");
        Refuse<InvalidDataException>(()=>target.ApplyReplica(b,b.Read(Role),initial.Sha256,image),"default replication refuses accounts");
        Check(target.HistorySha256()==initial.Sha256,"rejected image leaves history intact");
        foreach(var mutation in new Action<System.Text.Json.Nodes.JsonObject>[]
        {
            node=>node["localHubAccounts"]=null,
            node=>node["localHubAccounts"]!["revision"]=2,
            node=>node["entries"]![1]!["localHubAccounts"]!["sha256"]=new string('a',64),
            node=>node["entries"]![1]!["localHubAccounts"]!["revision"]=2,
            node=>node["entries"]![1]!["localHubAccounts"]=null,
            node=>node["localHubAccounts"]!["hubs"]![0]!["hubId"]="other"
        })
        {
            var node=System.Text.Json.Nodes.JsonNode.Parse(image.Payload)!.AsObject();mutation(node);
            byte[] invalid=JsonSerializer.SerializeToUtf8Bytes(node,new JsonSerializerOptions { WriteIndented=true });
            Refuse<InvalidDataException>(()=>target.ApplyReplica(b,b.Read(Role),initial.Sha256,Image(image.Revision,invalid),true),"reject invalid account metadata or snapshot");
        }
        Check(target.ApplyReplica(b,b.Read(Role),initial.Sha256,image,true).Applied,"opt-in replication succeeds");
        string historyPath=Path.Combine(sourcePath,"configuration-history.json");
        string oldVerifier;
        using(var doc=JsonDocument.Parse(File.ReadAllBytes(historyPath)))
            oldVerifier=doc.RootElement.GetProperty("localHubAccounts").GetProperty("hubs")[0].GetProperty("accounts")[0].GetProperty("passwordHash").GetString()!;
        source.CommitHaLocalAccounts(writer,"tenant","hub",new([], [new("alice",true,[],["l3"],[],"second-password-123")]),1,"admin","rotate password");
        string history=File.ReadAllText(historyPath);
        Check(!history.Contains("first-password-123") && !history.Contains("second-password-123") && !history.Contains(oldVerifier),"history contains neither plaintext nor obsolete verifier");
        var rotated=source.ExportForReplication(writer);
        File.WriteAllText(Path.Combine(targetPath,"local-hub-accounts.json"),"{}");
        Refuse<InvalidDataException>(()=>target.ApplyReplica(b,b.Read(Role),image.Sha256,rotated,true),"standalone conflict blocks apply");
        Refuse<InvalidDataException>(()=>target.ConfirmReplica(b,b.Read(Role),image.Sha256,image.Revision),"standalone conflict blocks confirmation");
        File.Delete(Path.Combine(targetPath,"local-hub-accounts.json"));
        Check(target.ApplyReplica(b,b.Read(Role),image.Sha256,rotated,true).Applied,"replicate rotated account");
        var pending=writer.BeginRelease();a.CompleteRelease(Role,pending.Transfer,()=>true);
        using var promoted=await b.AcquireAsync(Role,(challenge,_)=>Task.FromResult<HaRoleExclusion?>(a.ProveExclusion(challenge,()=>true)),CancellationToken.None);
        Check(target.VerifyHaLocalAccount(promoted,"tenant","hub","alice","first-password-123","l3") is null &&
            target.VerifyHaLocalAccount(promoted,"tenant","hub","alice","second-password-123","l3") is not null,"promoted node uses current verifier");
        target.CommitHaMutation(promoted,Guid.NewGuid(),3,"admin","rollback product",null,1);
        Check(target.VerifyHaLocalAccount(promoted,"tenant","hub","alice","second-password-123","l3") is not null,"product rollback preserves account policy");
        var concurrent=await Task.WhenAll(Enumerable.Range(0,2).Select(_=>Task.Run(()=>
        {
            try { target.CommitHaLocalAccounts(promoted,"tenant","hub",new([], [new("alice",true,[],["l3"],[])]),2,"admin","concurrent");return true; }
            catch(InvalidOperationException) { return false; }
        })));
        Check(concurrent.Count(success=>success)==1,"concurrent account CAS publishes once");
        File.WriteAllText(Path.Combine(targetPath,"local-hub-accounts.json"),"{}");
        Refuse<InvalidDataException>(()=>target.HistorySha256(),"standalone conflict blocks proof");
        Refuse<InvalidDataException>(()=>target.ExportForReplication(promoted),"standalone conflict blocks export");
        Refuse<InvalidDataException>(()=>target.CommitHaLocalAccounts(promoted,"tenant","hub",change,2,"admin","conflict"),"standalone conflict blocks mutation");
        Refuse<InvalidDataException>(()=>target.VerifyHaLocalAccount(promoted,"tenant","hub","alice","second-password-123","l3"),"standalone conflict blocks authentication");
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
