extern alias commercial;
using System.Security.Cryptography;
using Kermaria.Configuration;
using CommercialIdentity = commercial::UpdateIdentity;
using CommercialStore = commercial::UpdateStore;
using CommercialPrincipal = commercial::Principal;
using CommercialPackage = commercial::UpdatePackage;
using CommercialCatalog = commercial::UpdateCatalog;
using CommercialAuthority = commercial::UpdateAuthority;

static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
static void Reject(Action action) { try { action(); } catch (InvalidDataException) { return; } throw new Exception("Invalid actor or organization accepted"); }

string[] actors = ["admin", "admin.nom", "a" + new string('b', 127), "a_b-c.d", "", ".admin", "admin@nom", new string('a', 129), "admin\n"];
foreach (string actor in actors)
    Check(CommercialIdentity.ValidActor(actor) == ProductConfiguration.Id(actor), "Commercial identity differs: " + actor.Length);
Check(!UpdateIdentity.ValidActor("admin.nom") && !UpdateIdentity.ValidActor(new string('a', 65)) && UpdateIdentity.ValidActor("admin_1"), "LAB actor rules changed");
Check(!CommercialIdentity.ValidId("org.example") && !CommercialIdentity.ValidId(new string('o', 65)), "Organization rules changed");

string dir = Path.Combine(Path.GetTempPath(), "kvp-commercial-update-actor-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(dir);
try {
    using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    byte[] payload = "isolated update fixture"u8.ToArray(), hash = SHA256.HashData(payload);
    var package = new CommercialPackage("1.0.0", 1, Convert.ToHexStringLower(hash), payload.Length,
        Convert.ToBase64String(packageKey.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
    var now = DateTimeOffset.UtcNow;
    var envelope = CommercialAuthority.Sign(new CommercialCatalog("org-test", 1, now.AddHours(1), [package]), catalogKey, now);
    var actor = new CommercialPrincipal("admin.nom", "admin", "org-test");
    var catalogKeyId = Guid.NewGuid(); var packageKeyId = Guid.NewGuid();
    using (var store = new CommercialStore(dir, catalogKey, packageKey, true)) {
        Reject(() => store.StoreCatalog(actor with { Name = ".invalid" }, Guid.NewGuid(), envelope, now));
        Reject(() => store.StoreCatalog(actor with { Organization = "org.test" }, Guid.NewGuid(), envelope, now));
        Reject(() => store.StoreCatalog(actor with { Role = "auditor" }, Guid.NewGuid(), envelope, now));
        Check(store.StoreCatalog(actor, catalogKeyId, envelope, now), "Catalog not stored");
        Check(store.StorePackage(actor with { Name = new string('a', 128) }, packageKeyId, package.Version, new MemoryStream(payload), now), "Package not stored");
    }
    using (var reopened = new CommercialStore(dir, catalogKey, packageKey)) {
        Check(reopened.Audit("org-test").Length == 2, "Audit replay failed");
        Check(!reopened.StoreCatalog(actor, catalogKeyId, envelope, now), "Catalog retry not idempotent");
        Check(!reopened.StorePackage(actor with { Name = new string('a', 128) }, packageKeyId, package.Version, new MemoryStream(payload), now), "Package retry not idempotent");
    }
    Console.WriteLine("PASS commercial actor parity, legacy and organization constraints, catalog/package audit replay and idempotency (isolated local fixture)");
} finally { Directory.Delete(dir, true); }
