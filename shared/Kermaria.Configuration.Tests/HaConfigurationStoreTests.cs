using Kermaria.Configuration;

internal static class HaConfigurationStoreTests
{
    internal static async Task RunAsync(string root)
    {
        root=Path.GetFullPath(root);
        StorageSecurity.EnsurePrivateDirectory(root);
        string fixture=Path.Combine(root,"configuration-ha-"+Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(fixture);
        string aPath=Path.Combine(fixture,"a"), bPath=Path.Combine(fixture,"b"), otherPath=Path.Combine(fixture,"other");
        var aStore=new ConfigurationStore(aPath);
        var bStore=new ConfigurationStore(bPath);
        var otherStore=new ConfigurationStore(otherPath);
        var configuration=ProductConfiguration.Empty with { Organizations=[new("fixture-org","Fixture")] };
        Check(!ConfigurationStore.IsHaManaged(aPath),"pristine store is standalone");
        string emptyHash=aStore.HistorySha256();
        Check(!Directory.EnumerateFileSystemEntries(aPath).Any(),"hash creates no artifacts");
        Check(aStore.Commit(configuration,0,"fixture","standalone").Revision==1,"standalone commit");
        string initialHash=aStore.HistorySha256();
        Check(initialHash!=emptyHash && initialHash==new ConfigurationStore(aPath).HistorySha256(),"canonical full history hash");
        using (var pending = new FileStream(Path.Combine(aPath,"configuration.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None))
        {
            bool refused = false;
            try { _ = aStore.HistorySha256(); }
            catch (IOException) { refused = true; }
            Check(refused,"an in-flight writer prevents a history attestation");
        }
        string marker=Path.Combine(aPath,"configuration-ha.json");
        File.WriteAllText(marker,"{}");
        Check(ConfigurationStore.IsHaManaged(aPath),"HA marker detected");
        string[] beforeRefusal=Directory.GetFileSystemEntries(aPath).Order().ToArray();
        Refuse(()=>aStore.Commit(configuration,1,"fixture","no permit"));
        Refuse(()=>aStore.Rollback(0,1,"fixture","no permit"));
        Refuse(()=>new ConfigurationStore(aPath,()=>throw new InvalidOperationException("unavailable")).Commit(configuration,1,"fixture","provider unavailable"));
        Check(beforeRefusal.SequenceEqual(Directory.GetFileSystemEntries(aPath).Order()) && aStore.HistorySha256()==initialHash,"refusal creates no durable artifacts");
        string heldMarker=Path.Combine(aPath,"fixture-held-marker.json");
        File.Move(marker,heldMarker);
        Check(!ConfigurationStore.IsHaManaged(aPath)&&aStore.RequiresAuthority(),"running store retains authority requirement");
        Refuse(()=>aStore.Commit(configuration,1,"fixture","do not fall back when marker disappears"));
        File.Move(heldMarker,marker);
        string aAuthority=ConfigurationStore.AuthorityDirectory(aPath), bAuthority=ConfigurationStore.AuthorityDirectory(bPath), otherAuthority=ConfigurationStore.AuthorityDirectory(otherPath);
        StorageSecurity.EnsurePrivateDirectory(aAuthority);
        StorageSecurity.EnsurePrivateDirectory(bAuthority);
        StorageSecurity.EnsurePrivateDirectory(otherAuthority);
        File.Delete(marker);
        Check(ConfigurationStore.IsHaManaged(aPath),"authority directory preserves enrollment after marker removal");
        var ta=new HaRoleTopology("fixture-cluster",1,"a","b","a","a");
        var tb=ta with { LocalNode="b",PeerNode="a" };
        var a=new HaRoleAuthority(aAuthority,ta,false);
        var b=new HaRoleAuthority(bAuthority,tb,false);
        var other=new HaRoleAuthority(otherAuthority,ta,false);
        foreach(var role in new[]{HaExclusiveRole.Configuration,HaExclusiveRole.IngressVip}) { a.Initialize(role); b.Initialize(role); other.Initialize(role); }
        Task<HaRoleExclusion?> Ask(HaRoleChallenge challenge,CancellationToken _) => Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge,()=>true));
        using var wrong=await other.AcquireAsync(HaExclusiveRole.Configuration,Ask,CancellationToken.None);
        using var vip=await a.AcquireAsync(HaExclusiveRole.IngressVip,Ask,CancellationToken.None);
        var wrongStore=new ConfigurationStore(aPath,()=>wrong);
        var vipStore=new ConfigurationStore(aPath,()=>vip);
        Refuse(()=>wrongStore.Commit(configuration,1,"fixture","other store"));
        Refuse(()=>vipStore.Commit(configuration,1,"fixture","other role"));
        Refuse(()=>wrongStore.Rollback(0,1,"fixture","other store"));
        Refuse(()=>vipStore.Rollback(0,1,"fixture","other role"));
        using var writer=await a.AcquireAsync(HaExclusiveRole.Configuration,Ask,CancellationToken.None);
        var guarded=new ConfigurationStore(aPath,()=>writer);
        Check(guarded.Commit(configuration,1,"fixture","authorized").Revision==2,"local lease appends");
        string nextHash=guarded.HistorySha256();
        Check(nextHash!=initialHash,"history hash changes after append");
        Check(guarded.Rollback(0,2,"fixture","authorized rollback").Revision==3,"rollback uses commit guard");
        Check(guarded.HistorySha256()!=nextHash,"rollback changes full history hash");
        try { writer.BeginRelease(()=>guarded.HistorySha256()==nextHash); throw new Exception("Stale history proof accepted"); }
        catch(InvalidOperationException) { }
        Check(writer.Execute(()=>guarded.Read().Revision)==3,"failed release retains live permit");
        string releaseHash=guarded.HistorySha256();
        Check(writer.BeginRelease(()=>guarded.HistorySha256()==releaseHash).Phase==HaLocalRolePhase.Fencing,"matching history permits release");
        Refuse(()=>guarded.Commit(configuration,3,"fixture","disposed permit"));
        Refuse(()=>guarded.Rollback(0,3,"fixture","disposed permit"));
        Check(aStore.Read().Revision==3,"refusals did not mutate history");
        string history=Path.Combine(aPath,"configuration-history.json");
        string valid=File.ReadAllText(history);
        string broken=valid.Replace("\"revision\": 2","\"revision\": 7");
        Check(broken!=valid,"fixture changes a revision");
        File.WriteAllText(history,broken);
        try { guarded.HistorySha256(); throw new Exception("Discontinuous history accepted"); }
        catch(InvalidDataException) { }
        Console.WriteLine("PASS HA configuration store: standalone, enrollment, scoped live permits, rollback and full-history hashes (local fixture)");
    }

    private static void Check(bool condition,string message) { if(!condition)throw new Exception(message); }
    private static void Refuse(Action action)
    {
        try { action(); }
        catch(ConfigurationAuthorityUnavailableException) { return; }
        throw new Exception("Expected explicit configuration authority refusal");
    }
}
