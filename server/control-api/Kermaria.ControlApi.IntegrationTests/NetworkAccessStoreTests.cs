using System.Security.Cryptography;

// Fixtures only: these checks exercise the store, not a gateway or a real VPN.
public static class NetworkAccessStoreTests
{
    public static void Run()
    {
        static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
        static void Throws<T>(Action action) where T : Exception { try { action(); } catch (T) { return; } throw new Exception("Exception attendue : " + typeof(T).Name); }
        string dir = Path.Combine(Path.GetTempPath(), "kvp-network-access-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var admin = new Principal("actor", "admin", "org-test");
        var auditor = new Principal("reader", "auditor", "org-test");
        var foreign = new Principal("actor", "admin", "other-org");
        string reason = Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("motif fixture")));
        string certA = new('a', 64), certB = new('b', 64);
        var now = DateTimeOffset.UtcNow;
        var key = Guid.NewGuid();
        var initial = new NetworkAccessConfiguration(0, [new("one", "Un", 1, "10.4.0.0/16")],
            [new("all", "Tous", true, []), new("one-only", "Un", false, ["one"])],
            [new("client-a", certA, "all"), new("client-b", certB, "one-only")]);
        try {
            using (var store = new NetworkAccessStore(dir, "org-test", _ => { }, _ => { })) {
                Check(store.Read().Revision == 0 && store.Resolve("client-a", certA, now).Prefixes.Length == 0, "Défaut non fermé");
                Throws<InvalidDataException>(() => store.Put(auditor, Guid.NewGuid(), reason, initial, now));
                Throws<InvalidDataException>(() => store.Put(foreign, Guid.NewGuid(), reason, initial, now));
                Throws<ArgumentException>(() => store.Put(admin, Guid.NewGuid(), reason, initial with { Networks = [.. initial.Networks, new("overlap", "Deux", 2, "10.4.8.0/24")] }, now));
                Throws<ArgumentException>(() => store.Put(admin, Guid.NewGuid(), reason, initial with { Networks = [new("bad", "Bad", 2, "0.0.0.0/0")] }, now));
                Throws<ArgumentException>(() => store.Put(admin, Guid.NewGuid(), reason, initial with { Networks = [new("bad", "Bad", 2, "10.4.0.1/16")] }, now));
                var first = store.Put(admin, key, reason, initial, now);
                Check(first.Created && first.Configuration.Revision == 1, "Première révision");
                Check(!store.Put(admin, key, reason, initial, now).Created, "Rejeu identique");
                Throws<InvalidDataException>(() => store.Put(admin, key, new string('f', 64), initial, now));
                Throws<InvalidDataException>(() => store.Put(admin, Guid.NewGuid(), reason, initial, now));
                Check(store.Resolve("client-a", certB, now).Prefixes.Length == 0, "Certificat croisé accepté");
                Check(store.Resolve("client-b", certA, now).Prefixes.Length == 0, "Client croisé accepté");
                Check(store.Resolve("absent", certA, now).Prefixes.Length == 0, "Client inconnu accepté");
                var updated = first.Configuration with { Networks = [.. first.Configuration.Networks, new("two", "Deux", 2, "172.20.0.0/16")] };
                Check(store.Put(admin, Guid.NewGuid(), reason, updated, now).Configuration.Revision == 2, "Révision suivante");
                Check(store.Resolve("client-a", certA, now).Prefixes.Length == 2, "Tous ne suit pas le catalogue");
                Check(store.Resolve("client-b", certB, now).Prefixes.Length == 1, "Profil limité élargi");
            }
            using (var reopened = new NetworkAccessStore(dir, "org-test", _ => { }, _ => { })) {
                Check(reopened.Read().Revision == 2 && reopened.Resolve("client-a", certA, now).Prefixes.Length == 2, "Rechargement");
                Check(!reopened.Put(admin, key, reason, initial, now).Created, "Rejeu après rechargement");
            }
            File.Delete(Path.Combine(dir, "network-access.v1.json"));
            Throws<InvalidDataException>(() => { using var _ = new NetworkAccessStore(dir, "org-test", _ => { }, _ => { }); });
        } finally { Directory.Delete(dir, true); }
    }
}
