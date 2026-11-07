using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

// LAB_ONLY: all keys, identities, packages and results below are ephemeral fixtures.
if (args.Length != 4) throw new ArgumentException("phase, fixture directory, expected assembly SHA256 and DEV journal copy required");
var phase = args[0]; var dir = Path.GetFullPath(args[1]);
var assemblyPath = typeof(UpdateStore).Assembly.Location;
var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(assemblyPath)));
if (!actual.Equals(args[2], StringComparison.OrdinalIgnoreCase)) throw new Exception("Loaded API assembly hash mismatch");
Console.WriteLine($"phase={phase} pid={Environment.ProcessId} assembly={assemblyPath} sha256={actual}");
static void Check(bool value, string message) { if (!value) throw new Exception(message); }
static void Reject(Action action, string message) { try { action(); } catch (Exception e) when (e is InvalidDataException or PublicationPolicyUnavailableException) { return; } throw new Exception(message); }
var devPath = Path.GetFullPath(args[3]);
var devBefore = SHA256.HashData(File.ReadAllBytes(devPath));
Check(Convert.ToHexString(devBefore) == "A157968107312585FF000EF055C8B34F7866E08E53B430C6230B11335276E842", "DEV evidence hash mismatch");
using (var dev = new UpdateEnrollmentStore(devPath, null)) {
    var entries = dev.Read("org-lab");
    Check(entries.Any(e => e.RequestId == Guid.Parse("d2e3b737-f5aa-405d-8841-8064c8b9bb7f") && e.State == "requested"), "DEV pending request not readable");
}
Check(SHA256.HashData(File.ReadAllBytes(devPath)).SequenceEqual(devBefore), "DEV evidence copy changed");
Console.WriteLine("DEV enrollment copy: pending request read, bytes unchanged");

var now = DateTimeOffset.UtcNow; var actor = new Principal("admin", "admin", "org-a");
var keyPath = Path.Combine(dir, "fixture-key.pk8");
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
if (phase == "normal-create") File.WriteAllBytes(keyPath, key.ExportPkcs8PrivateKey());
else key.ImportPkcs8PrivateKey(File.ReadAllBytes(keyPath), out _);
SignedUpdateCatalog Sign<T>(T value) {
    var bytes = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
    return new(Convert.ToBase64String(bytes), Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
}
var content = Encoding.UTF8.GetBytes("fixture sans MSI"); var digest = SHA256.HashData(content);
var package = new UpdatePackage("0.1.2", 1, Convert.ToHexStringLower(digest), content.Length, Convert.ToBase64String(key.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
var origin = new Uri("https://updates.example:5443/");
var planId = Guid.Parse("10000000-0000-4000-8000-000000000001");
var closeKey = Guid.Parse("10000000-0000-4000-8000-000000000002");
Action<string, FileStream, string> fixtureAuthenticode = (_, _, _) => { };
using var state = new LabState(Path.Combine(dir, "audit.jsonl"), validateUpdateClientCertificate: _ => true);
using var store = new UpdateStore(dir, key, key, phase == "normal-create", null, null, new string('c', 64), fixtureAuthenticode);
using var journal = new UpdateMachineJournal(dir, key, phase == "normal-create", _ => { }, _ => { });
var delivery = new MachineUpdateDelivery(store, journal, _ => new FixtureSigner(key));

void Request(string client, bool approve) {
    using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = new CertificateRequest("CN=fixture", clientKey, HashAlgorithmName.SHA256);
    var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri($"urn:kermaria:update:LAB_ONLY:org-a:{client}"));
    request.CertificateExtensions.Add(san.Build());
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, false));
    var id = Guid.NewGuid();
    Check(state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "fixture", client, id, request.CreateSigningRequest(), now).Created, "enrollment request failed");
    if (approve) {
        using var cert = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
        Check(state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "fixture", id, cert.RawData, now).Created, "enrollment approval failed");
    }
}
string Cert(string client) => state.UpdateEnrollments.Read("org-a").Single(e => e.ClientId == client && e.State == "approved").CertificateSha256!;

if (phase == "normal-create") {
    Request("client-a", true); Request("pending-a", false);
    var groups = new UpdateGroupPolicy("kermaria-update-groups-v1", "org-a", 1, now.AddMinutes(12), [new("pilotes", ["client-a"])]);
    var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-a", 1, now.AddMinutes(12), [new("client-a", Cert("client-a"))]);
    store.StoreCatalog(actor, Guid.NewGuid(), UpdateAuthority.Sign(new UpdateCatalog("org-a", 1, now.AddHours(1), [package]), key, now), now);
    store.StoreMachinePolicy(actor, Guid.NewGuid(), Sign(policy), now);
    store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(groups), now);
    using (var source = new MemoryStream(content)) store.StorePackage(actor, Guid.NewGuid(), package.Version, source, now);
    store.ApprovePackage(actor, Guid.NewGuid(), package.Version, 1, now);
    store.PublishPackage(actor, Guid.NewGuid(), package.Version, 1, TimeProvider.System);
    Check(store.StoreAuthorizedGroupRollout(actor, planId, package.Version, "pilotes", 1, now.AddMinutes(-1), 1, 1, state, TimeProvider.System, 1, null, journal), "group plan failed");
    Check(delivery.Poll(state, "org-a", "client-a", Cert("client-a"), origin, now) is not null, "normal order missing");
    using var file = delivery.OpenPackage(state, "org-a", "client-a", Cert("client-a"), origin, 1, package.Version, package.Sha256, now);
    Check(file.Length == content.Length, "normal package missing");
} else if (phase == "rollback-write") {
    Check(state.UpdateEnrollments.Read("org-a").Any(e => e.ClientId == "pending-a" && e.State == "requested"), "pending entry lost");
    Check(store.Audit("org-a").Any(e => e.Key == planId && e.Group is not null), "group plan lost");
    try { delivery.Poll(state, "org-a", "client-a", Cert("client-a"), origin, now); throw new Exception("rollback poll accepted"); }
    catch (InvalidDataException e) when (e.Message == "Livraison de groupe suspendue en repli.") { }
    try { delivery.OpenPackage(state, "org-a", "client-a", Cert("client-a"), origin, 1, package.Version, package.Sha256, now).Dispose(); throw new Exception("rollback download accepted"); }
    catch (InvalidDataException e) when (e.Message == "Livraison de groupe suspendue en repli.") { }
    Reject(() => store.StoreAuthorizedGroupRollout(actor, Guid.NewGuid(), package.Version, "pilotes", 1, now, 1, 1, state, TimeProvider.System, 1, null, journal), "rollback group plan accepted");
    Request("pending-b", false);
    var binding = journal.Read("org-a").Single(e => e.Kind == "issued").Binding;
    var resultId = Guid.NewGuid().ToString("D");
    var bytes = JsonSerializer.SerializeToUtf8Bytes(new UpdateMachineResult(binding.DeploymentId, binding.Sequence, resultId, "installed", binding.Version), new JsonSerializerOptions(JsonSerializerDefaults.Web));
    Check(store.RecordAuthorizedResult(journal, "org-a", "client-a", Cert("client-a"), bytes, resultId, now), "rollback result failed");
    Check(store.CloseGroupRollout(actor, closeKey, planId, now), "rollback close failed");
    Check(!store.CloseGroupRollout(actor, closeKey, planId, now), "close replay failed");
} else if (phase == "normal-verify") {
    Check(state.UpdateEnrollments.Read("org-a").Count(e => e.State == "requested") == 2, "rollback enrollment missing");
    Check(store.Audit("org-a").Any(e => e.Operation == "group-rollout.close" && e.ClosedRolloutId == planId), "rollback closure missing");
    Check(journal.Read("org-a").Any(e => e.Kind == "result" && e.Binding.ClientId == "client-a"), "rollback result missing");
    Check(delivery.Poll(state, "org-a", "client-a", Cert("client-a"), origin, now) is null, "closed group reactivated");
    Reject(() => delivery.OpenPackage(state, "org-a", "client-a", Cert("client-a"), origin, 1, package.Version, package.Sha256, now).Dispose(), "closed download accepted");
    Request("pending-c", false);
    store.StoreGroupPolicy(actor, Guid.NewGuid(), Sign(new UpdateGroupPolicy("kermaria-update-groups-v1", "org-a", 2, now.AddMinutes(12), [new("pilotes", ["client-a"])])), now);
} else if (phase == "rollback-verify") {
    Check(state.UpdateEnrollments.Read("org-a").Count(e => e.State == "requested") == 3, "normal enrollment missing");
    Check(store.ReadGroupPolicy("org-a", now).Revision == 2, "normal group update missing");
    Check(store.Audit("org-a").Any(e => e.Operation == "group-rollout.close" && e.ClosedRolloutId == planId), "close lost");
    Check(journal.Read("org-a").Any(e => e.Kind == "result"), "result lost");
    Check(!store.CloseGroupRollout(actor, closeKey, planId, now), "close replay after switching failed");
} else throw new ArgumentException("unknown phase");
Console.WriteLine($"phase={phase} PASS");

sealed class FixtureSigner(ECDsa key) : IUpdateOrderSigner {
    public SignedUpdateCatalog Sign(UpdateCatalog catalog, UpdateRollout rollout, string client, long installedSequence,
        long orderSequence, Guid deploymentId, Uri packageUri, DateTimeOffset now, DateTimeOffset expiresAt) =>
        UpdateAuthority.CreateDeployment(catalog, rollout, client, installedSequence, orderSequence, deploymentId, packageUri, now, expiresAt, key);
    public void Dispose() { }
}
