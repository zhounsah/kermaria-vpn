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
        using var writer = await a.AcquireAsync(Role, (challenge, _) => Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge, () => true)), CancellationToken.None);
        var image = source.ExportForReplication(writer);
        var follower = b.Read(Role);
        string emptyHash = target.HistorySha256();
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
        guarded.Commit(config, 1, "fixture", "second revision");
        var later = source.ExportForReplication(writer);
        Refuse<InvalidOperationException>(() => divergent.ApplyReplica(d, d.Read(Role), divergent.HistorySha256(), later),
            "higher revision cannot replace diverging origin");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower, emptyHash, later), "stale history CAS on advance");
        Check(target.HistorySha256() == image.Sha256, "CAS refusal preserves history");
        Check(target.ApplyReplica(b, follower, image.Sha256, later).Applied, "matching history permits advance");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower, later.Sha256, image), "history regression");

        foreach (var (label, local) in LocalConfigurations())
        {
            Refuse<InvalidDataException>(() => guarded.Commit(local with { TrustAnchors = config.TrustAnchors },
                2, "fixture", "HA local settings"), "HA commit rejects " + label);
            await CheckHistoricalScopeAsync(fixture, label, local);
        }
        Check(source.Read().Revision == 2, "rejected HA commits preserve history");

        var pending = writer.BeginRelease();
        a.CompleteRelease(Role, pending.Transfer, () => true);
        using var newHolder = await b.AcquireAsync(Role, (challenge, _) => Task.FromResult<HaRoleExclusion?>(a.ProveExclusion(challenge, () => true)), CancellationToken.None);
        Refuse<IOException>(() => target.ApplyReplica(b, follower, later.Sha256, later), "holder cannot apply a replica while permit is held");
        newHolder.Dispose();
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, follower, later.Sha256, later), "old follower state cannot apply after promotion");
        Refuse<InvalidOperationException>(() => target.ApplyReplica(b, b.Read(Role), later.Sha256, later), "current holder state cannot apply");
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
